/* See nets.h. */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nets.h"
#include "hosts.h"
#include "tap.h"
#include "wire.h"

static struct {
    char revision[129],state[8];
    int known; /* the server has something to forget */
    Net shared[LAN_SHARED];
    LanVia via[LAN_USED];
    int shared_count,via_count,adapter;
    char refused[64];
} net;

/* Punycode, RFC 3492. Names are short, so the numbers cannot overflow. */
static int encode(char *out,int limit,const unsigned *in,int count) {
    int at=0,basic=0;
    for (int i=0;i<count;i++) if (in[i]<128) { if (at>=limit) return 0; out[at++]=(char)in[i]; }
    if (at==count) return at;
    basic=at;
    if (limit<at+5) return 0;
    memmove(out+4,out,at); memcpy(out,"xn--",4); at+=4;
    if (basic) out[at++]='-';
    unsigned n=128,delta=0,bias=72,done=basic;
    while ((int)done<count) {
        unsigned next=~0u;
        for (int i=0;i<count;i++) if (in[i]>=n && in[i]<next) next=in[i];
        delta+=(next-n)*(done+1); n=next;
        for (int i=0;i<count;i++) {
            if (in[i]<n) delta++;
            if (in[i]!=n) continue;
            unsigned q=delta;
            for (unsigned k=36;;k+=36) {
                unsigned t=k<=bias?1:k>=bias+26?26:k-bias,digit=q<t?q:t+(q-t)%(36-t);
                if (at>=limit) return 0;
                out[at++]=(char)(digit<26?'a'+digit:'0'+digit-26);
                if (q<t) break;
                q=(q-t)/(36-t);
            }
            delta=(int)done==basic?delta/700:delta/2;
            delta+=delta/(done+1);
            unsigned k=0;
            for (;delta>455;k+=36) delta/=35;
            bias=k+36*delta/(delta+38);
            delta=0; done++;
        }
        delta++; n++;
    }
    return at;
}
int nets_name(char out[80],const WCHAR *name) {
    WCHAR low[129];
    unsigned points[129];
    int count=0,gap=0,letter=0;
    wcsncpy(low,name,128); low[128]=0;
    CharLowerW(low);
    for (WCHAR *p=low;*p;p++) {
        unsigned c=*p;
        if (!IsCharAlphaNumericW(*p) && !(c>=0xd800 && c<0xe000)) { gap=count>0; continue; }
        if (c>=0xd800 && c<0xdc00 && p[1]>=0xdc00 && p[1]<0xe000) c=0x10000+((c-0xd800)<<10)+(*++p-0xdc00);
        else if (c>=0xd800 && c<0xe000) continue;
        if (gap) points[count++]='-';
        gap=0;
        letter|=c<'0' || c>'9';
        points[count++]=c;
        if (count>=127) break;
    }
    int n=0;
    while (count && !(n=encode(out,63,points,count))) count--;
    while (count && points[count-1]=='-') n=encode(out,63,points,--count);
    if (!count || !letter) return 0;
    out[n]=0;
    if (!strcmp(out,"localhost")) return 0;
    strcpy(out+n,".haha.internal");
    return 1;
}
static void names(const ClassicSnapshot *s,int on) {
    char *text=NULL,(*all)[80]=NULL;
    int n=0;
    if (on && s->adapter && (text=malloc(112*CLASSIC_MAX)) && (all=calloc(CLASSIC_MAX,80))) {
        for (int i=0;i<s->count;i++) if (!nets_name(all[i],s->devices[i].name)) all[i][0]=0;
        text[0]=0;
        for (int i=0;i<s->count;i++) {
            int twice=!all[i][0];
            /* Two devices with the same name both go without it. They get one made of
             * the address, so that asking for the name of an address never waits. */
            for (int j=0;j<s->count;j++) twice|=j!=i && !strcmp(all[i],all[j]);
            int a=s->devices[i].slot>>8,b=s->devices[i].slot&255;
            if (twice) n+=sprintf(text+n,"10.203.%d.%d 10-203-%d-%d.haha.internal\n",a,b,a,b);
            else n+=sprintf(text+n,"10.203.%d.%d %s\n",a,b,all[i]);
        }
    }
    hosts_write(n?text:NULL);
    free(text); free(all);
}
static int own;
static int use(ClassicSnapshot *s,const ClassicNet *set) {
    unsigned long to[LAN_USED],mask[LAN_USED];
    int n=0;
    provider_doors(own,set->doors,set->shields?0:set->doorCount,set->listener);
    lan_rules(set->shields,net.shared,net.shared_count,net.via,net.via_count);
    for (int i=0;i<net.via_count;i++) {
        int twice=0;
        for (int j=0;j<i;j++) twice|=!memcmp(&net.via[i].net,&net.via[j].net,sizeof(Net));
        if (twice) continue;
        to[n]=htonl(net.via[i].net.net); mask[n]=htonl(~0u<<(32-net.via[i].net.bits));
        s->netWays[n++]=net.via[i].net;
    }
    s->netWayCount=n;
    s->netSharedCount=net.shared_count;
    memcpy(s->netShared,net.shared,sizeof(net.shared));
    s->netRefused=net.refused[0]!=0;
    s->netFailed=s->adapter && !tap_nets(to,mask,n);
    names(s,set->names);
    return n;
}

/* The number on the case, if the maker stored one. Vista and later. */
static int serial_in(const unsigned char *p,int n,char out[101]) {
    static const char *const filler[]={"none","0","default string","not specified","system serial number","to be filled by o.e.m.","not applicable"};
    while (n>4 && p[1]>=4 && p[1]<n) {
        int end=p[1],index=p[0]==1 && p[1]>7?p[7]:0;
        const char *found=NULL;
        for (int k=1,start=end;;end++) {
            if (end+1>=n) return 0;
            if (p[end]) continue;
            if (k++==index) found=(const char*)p+start;
            start=end+1;
            if (!p[end+1]) break;
        }
        if (p[0]==1) {
            if (!found) return 0;
            while (*found==' ') found++;
            int length=(int)strlen(found);
            while (length && found[length-1]==' ') length--;
            if (!length || length>100) return 0;
            memcpy(out,found,length); out[length]=0;
            for (char *c=out;*c;c++) if (*c<' ' || *c>'~') return 0;
            for (unsigned i=0;i<sizeof(filler)/sizeof(*filler);i++) if (!stricmp(out,filler[i])) return 0;
            return 1;
        }
        p+=end+2; n-=end+2;
    }
    return 0;
}
static int serial(char out[101]) {
    typedef UINT (WINAPI *Get)(DWORD,DWORD,PVOID,DWORD);
    Get get=(Get)(void*)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"GetSystemFirmwareTable");
    enum { SIZE=256*1024 };
    unsigned char *data=get?malloc(SIZE):NULL;
    UINT n=data?get('R'<<24|'S'<<16|'M'<<8|'B',0,data,SIZE):0;
    int ok=n>8 && n<=SIZE && serial_in(data+8,n-8,out);
    free(data);
    return ok;
}

static const char *str(const cJSON *o,const char *k) {
    const char *s=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o,k));
    return s?s:"";
}
static int offered(const ClassicNet *set,Net n) {
    for (int i=0;i<set->count;i++) if (!memcmp(&set->nets[i],&n,sizeof(n))) return 1;
    return 0;
}
/* 1 when the server should hear about the result at once. */
static int answered(const cJSON *reply,const ClassicNet *set) {
    const cJSON *v;
    char revision[129],*state;
    Net n;
    unsigned a,b;
    net.shared_count=net.via_count=0;
    cJSON_ArrayForEach(v,cJSON_GetObjectItemCaseSensitive(reply,"subnets"))
        if (!set->shields && net.shared_count<LAN_SHARED && net_parse(cJSON_GetStringValue(v),&n) && offered(set,n)) net.shared[net.shared_count++]=n;
    /* Our own network needs no way through another device. */
    cJSON_ArrayForEach(v,cJSON_GetObjectItemCaseSensitive(reply,"peers"))
        if (set->routes && net.via_count<LAN_USED && net_parse(str(v,"cidr"),&n) && !offered(set,n) &&
            sscanf(str(v,"ip"),"10.203.%3u.%3u",&a,&b)==2 && a<256 && b<256) net.via[net.via_count++]=(LanVia){n,(int)(a*256+b)};
    v=cJSON_GetObjectItemCaseSensitive(reply,"refused");
    snprintf(net.refused,sizeof(net.refused),"%s",cJSON_GetArraySize(v) && cJSON_GetStringValue(v->child)?v->child->valuestring:"");
    state=set->shields || !set->count?"off":net.shared_count?"on":"waiting";
    snprintf(revision,sizeof(revision),"%s",str(reply,"revision"));
    int same=!strcmp(revision,net.revision) && !strcmp(state,net.state);
    strcpy(net.revision,revision); strcpy(net.state,state);
    net.known=revision[0]!=0;
    return !same;
}
static void forget(void) { memset(&net,0,sizeof(net)); strcpy(net.state,"off"); }
void nets_begin(int self) { forget(); own=self; lan_begin(self); hosts_write(NULL); }
void nets_end(void) { provider_doors(0,NULL,0,0); hosts_write(NULL); lan_end(); forget(); }
void nets_sync(ClassicSnapshot *s,const ClassicNet *set,const char *self) {
    char number[101]="";
    int posture=set->posture && serial(number);
    int idle=!set->count && !set->routes && !posture;
    use(s,set);
    for (int round=0;round<2 && !(idle && !net.known) && !classic_cancelled();round++) {
        char text[20];
        cJSON *body=cJSON_CreateObject(),*list;
        cJSON_AddStringToObject(body,"deviceId",self);
        if (net.known) cJSON_AddStringToObject(body,"revision",net.revision);
        else cJSON_AddNullToObject(body,"revision");
        cJSON_AddFalseToObject(body,"exitSupported");
        cJSON_AddTrueToObject(body,"subnetSupported");
        cJSON_AddStringToObject(body,"exitState","unsupported");
        cJSON_AddStringToObject(body,"subnetState",set->shields || idle?"off":net.state);
        list=cJSON_AddArrayToObject(body,"advertise");
        for (int i=0;i<set->count;i++) { net_text(text,set->nets[i]); cJSON_AddItemToArray(list,cJSON_CreateString(text)); }
        if (posture) cJSON_AddStringToObject(body,"posture",number);
        else cJSON_AddNullToObject(body,"posture");
        cJSON_AddArrayToObject(body,"apps");
        char *json=cJSON_PrintUnformatted(body);
        cJSON *reply=json?wire_api("tunnel/routes",json):NULL;
        cJSON_free(json); cJSON_Delete(body);
        /* The last answer stays in use. Approvals end with the connection anyway. */
        if (!reply) return;
        int more=answered(reply,set);
        cJSON_Delete(reply);
        if (idle) forget();
        use(s,set);
        if (!more || idle) return;
    }
}
int nets_selftest(void) {
    static const unsigned char table[]={0,4,0,0,'x',0,0, 1,8,0,0,1,2,3,2,'m',0,'S','N','1',0,0, 127,4,0,0,0,0};
    char out[101];
    return nets_name(out,L"My NAS (2)") && !strcmp(out,"my-nas-2.haha.internal") && !nets_name(out,L"123") && !nets_name(out,L"!") &&
        nets_name(out,L"\x5ba2\x5385") && !strcmp(out,"xn--imrr2q.haha.internal") &&
        serial_in(table,sizeof(table),out) && !strcmp(out,"SN1");
}
