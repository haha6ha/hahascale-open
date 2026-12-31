#ifndef HAHASCALE_EXIT_WIRE_H
#define HAHASCALE_EXIT_WIRE_H
/* Internal ExitWire v1 codec for both ends. The caller must use the
 * authenticated relay and check peer identity and authorization separately. */
#include <string.h>
#include <stdint.h>
#include "exit_client.h"
#include "direct.h"
#include "wire.h"

enum { HX_FIND=1, HX_OFFER, HX_HELLO, HX_READY, HX_UP, HX_DOWN };
enum { HEADER=48, PORT=48373, DIRECTORY_MS=90000, FLOW_MAX=512 };
typedef unsigned char Byte;
typedef ExitSelection Identity;
typedef struct {
    uint32_t remote;
    uint16_t localPort, remotePort;
    DWORD seen;
} Flow;

static unsigned word(const Byte *b) { return b[0]*256u+b[1]; }
static unsigned ip(const Byte *b) { return (word(b)<<16)|word(b+2); }
static void put(Byte *b, unsigned n) { b[0]=(Byte)(n>>8);b[1]=(Byte)n; }
static unsigned checksum(const Byte *b,int n,unsigned sum) {
    for (;n>=2;n-=2,b+=2) sum+=word(b);
    if (n) sum+=(unsigned)*b<<8;
    while (sum>>16) sum=(sum>>16)+(sum&65535);
    return (~sum)&65535;
}
static int valid_slot(int n) { return n>0 && n<65534; }
static int valid_id(const char *id) {
    return id && strlen(id)==24 && strspn(id,"0123456789abcdef")==24;
}
/* The server and the other clients exclude the same addresses. */
static int public_ip(unsigned addr) {
    unsigned a=addr>>24,b=(addr>>16)&255,net=addr>>8;
    return a>0 && a<224 && a!=10 && a!=127 &&
        !(a==100 && b>=64 && b<=127) && !(a==169 && b==254) &&
        !(a==172 && b>=16 && b<=31) && !(a==192 && b==168) &&
        !(a==198 && (b==18 || b==19)) &&
        net!=0xc00000 && net!=0xc00002 && net!=0xc05863 && net!=0xc63364 &&
        net!=0xcb0071 && addr!=0xa83f8110;
}
static int ip_header(const Byte *p,int len) {
    return p[0]==0x45 && word(p+2)==(unsigned)len && !(word(p+6)&0xbfff) &&
           p[8] && !checksum(p,20,0);
}
static int inner_valid(const Byte *p,int len,int self,int up) {
    if (!p || len<28 || len>EXIT_CLIENT_MTU || !ip_header(p,len) ||
        ip(p+(up?12:16))!=(0x0acb0000u|(unsigned)self) ||
        !public_ip(ip(p+(up?16:12))) || !word(p+20) || !word(p+22)) return 0;
    if (p[9]==6) {
        if (len<40 || (p[32]>>4)<5 || 20+4*(p[32]>>4)>len) return 0;
    } else if (p[9]==17) {
        if (word(p+24)!=(unsigned)len-20) return 0;
        if (!word(p+26)) return 1; /* RFC 768: zero optional on inner IPv4 only */
    } else return 0;
    return checksum(p+12,len-12,p[9]+len-20)==0;
}
static int kind(const Byte *p,int len,int self) {
    if (!p || len<HEADER || len>HEADER+EXIT_CLIENT_MTU || !ip_header(p,len) ||
        p[9]!=17 || word(p+12)!=0x0acb || !valid_slot(word(p+14)) ||
        word(p+14)==(unsigned)self || ip(p+16)!=(0x0acb0000u|(unsigned)self) ||
        word(p+20)!=PORT || word(p+22)!=PORT || word(p+24)!=(unsigned)len-20 ||
        !word(p+26) || checksum(p+12,len-12,17+len-20) ||
        p[28]!='H' || p[29]!='X' || p[30]!=1 || p[31]<HX_FIND || p[31]>HX_DOWN ||
        ((p[31]<=HX_READY)!=(len==HEADER))) return 0;
    return p[31];
}
static int wrap(Byte *out,int self,int to,int which,const Byte *token,const Byte *packet,int n) {
    if (!valid_slot(self) || !valid_slot(to) || self==to || !token || n<0 || n>EXIT_CLIENT_MTU ||
        which<HX_FIND || which>HX_DOWN || (which<=HX_READY)!=(n==0) || (n && !packet)) return 0;
    int len=HEADER+n;
    memset(out,0,HEADER);
    out[0]=0x45; put(out+2,len); out[6]=0x40; out[8]=64; out[9]=17;
    put(out+12,0x0acb); put(out+14,self); put(out+16,0x0acb); put(out+18,to);
    put(out+10,checksum(out,20,0));
    put(out+20,PORT); put(out+22,PORT); put(out+24,len-20);
    out[28]='H'; out[29]='X'; out[30]=1; out[31]=(Byte)which;
    memcpy(out+32,token,16);
    if (n) memcpy(out+HEADER,packet,n);
    unsigned sum=checksum(out+12,len-12,17+len-20);
    put(out+26,sum?sum:65535);
    return len;
}
static void send_frame(int self,int to,int which,const Byte *token,const Byte *packet,int n) {
    Byte envelope[HEADER+EXIT_CLIENT_MTU];
    int len=wrap(envelope,self,to,which,token,packet,n);
    if (len) classic_exit(envelope,len);
    SecureZeroMemory(envelope,sizeof(envelope));
}

static uint64_t timestamp(FILETIME value) {
    return ((uint64_t)value.dwHighDateTime<<32)|value.dwLowDateTime;
}
static uint64_t wall_time(void) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return timestamp(ft);
}
static int digits(const char *s,int n) {
    int value=0;
    for (int i=0;i<n;i++) {
        if (s[i]<'0' || s[i]>'9') return -1;
        value=value*10+s[i]-'0';
    }
    return value;
}
static int parse_until(cJSON *field,uint64_t *until) {
    if (cJSON_IsNull(field)) { *until=UINT64_MAX; return 1; }
    const char *s=cJSON_GetStringValue(field);
    if (!s) return 0;
    size_t len=strlen(s);
    if ((len!=20 && len!=24) || s[4]!='-' || s[7]!='-' || s[10]!='T' ||
        s[13]!=':' || s[16]!=':' || s[len-1]!='Z' || (len==24 && s[19]!='.')) return 0;
    SYSTEMTIME when={0};
    when.wYear=(WORD)digits(s,4);
    when.wMonth=(WORD)digits(s+5,2);
    when.wDay=(WORD)digits(s+8,2);
    when.wHour=(WORD)digits(s+11,2);
    when.wMinute=(WORD)digits(s+14,2);
    when.wSecond=(WORD)digits(s+17,2);
    when.wMilliseconds=(WORD)(len==24?digits(s+20,3):0);
    FILETIME ft;
    if (when.wYear>9999 || when.wMilliseconds>999 || !SystemTimeToFileTime(&when,&ft)) return 0;
    *until=timestamp(ft);
    return 1;
}
static int address(const char *s) {
    if (!s || strncmp(s,"10.203.",7)) return 0;
    s+=7;
    const char *dot=strchr(s,'.');
    if (!dot || dot==s || dot-s>3 || (dot-s>1 && *s=='0')) return 0;
    size_t len=strlen(dot+1);
    if (len<1 || len>3 || (len>1 && dot[1]=='0')) return 0;
    int a=digits(s,(int)(dot-s)),b=digits(dot+1,(int)len);
    return a<0 || a>255 || b<0 || b>255 ? 0 : a*256+b;
}
static int same(const Identity *a,const Identity *b) {
    return a->slot==b->slot && a->shared==b->shared && !strcmp(a->id,b->id) &&
           !strcmp(a->share,b->share) && a->version==b->version && a->until==b->until;
}
#define FIELD(f,k) cJSON_GetObjectItemCaseSensitive((f),(k))
static int parse_grant(cJSON *entry,int self,Byte seen[8192],Identity *id) {
    int slot=address(cJSON_GetStringValue(FIELD(entry,"ip")));
    const char *share=cJSON_GetStringValue(FIELD(entry,"shareId"));
    double revision=cJSON_GetNumberValue(FIELD(entry,"version"));
    uint64_t until;
    if (!valid_slot(slot) || slot==self || !valid_id(share) ||
        (seen[slot>>3] & (1u<<(slot&7))) || !(revision>=1 && revision<=9007199254740991.0) ||
        revision!=(uint64_t)revision || !parse_until(FIELD(entry,"accessUntil"),&until)) return 0;
    seen[slot>>3]|=(Byte)(1u<<(slot&7));
    id->slot=slot;
    id->shared=1;
    memcpy(id->share,share,25);
    id->version=(uint64_t)revision;
    id->until=until;
    return 1;
}
/* Separate bounded return-flow tables. A grant or an exit handshake alone
 * can never introduce an inbound flow. */
static Flow *remember_flow(Flow *list,const Byte *p,int up,DWORD now) {
    DWORD lifetime=p[9]==6?300000:35000;
    Flow key={ip(p+(up?16:12)),(uint16_t)word(p+(up?20:22)),(uint16_t)word(p+(up?22:20)),now};
    Flow *oldest=list;
    for (int i=0;i<FLOW_MAX;i++) {
        Flow *item=list+i;
        if (!item->remote || now-item->seen>lifetime) { oldest=item;continue; }
        if (item->remote==key.remote && item->localPort==key.localPort && item->remotePort==key.remotePort) {
            item->seen=now;
            return item;
        }
        if (oldest->remote && now-item->seen>now-oldest->seen) oldest=item;
    }
    if (!up) return NULL;
    *oldest=key;
    return oldest;
}
#endif
