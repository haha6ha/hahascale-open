/* See lan.h. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "lan.h"
#include "packets.h"
#include "provider.h"

typedef unsigned char Byte;
enum { WAYS=4096, TRIES=8, WAY_MS=180000 };
static struct {
    int self,shields,shared_count,via_count;
    Net shared[LAN_SHARED];
    LanVia via[LAN_USED];
} lan;
/* UDP that this computer sent: peer address, own port, peer port. */
static struct { uint32_t ip,ports; DWORD at; } ways[WAYS];

static unsigned word(const Byte *p) { return p[0]<<8|p[1]; }
static uint32_t ip(const Byte *p) { return (uint32_t)word(p)<<16|word(p+2); }
static void put(Byte *p,unsigned v) { p[0]=(Byte)(v>>8); p[1]=(Byte)v; }
static unsigned sum(const Byte *p,int n,unsigned s) {
    for (;n>1;n-=2,p+=2) s+=word(p);
    if (n) s+=*p<<8;
    while (s>>16) s=(s&65535)+(s>>16);
    return ~s&65535;
}
static uint32_t mask(int bits) { return bits?~0u<<(32-bits):0; }
int net_has(Net net,uint32_t at) { return !((at^net.net)&mask(net.bits)); }
int net_parse(const char *text,Net *net) {
    static const Net inside[]={{0x0a000000,8},{0xac100000,12},{0xc0a80000,16}},mesh={0x0acb0000,16};
    unsigned a,b,c,d,bits;
    int end=0;
    char again[20];
    if (!text || strlen(text)>18 || sscanf(text,"%3u.%3u.%3u.%3u/%2u%n",&a,&b,&c,&d,&bits,&end)!=5 || text[end] ||
        a>255 || b>255 || c>255 || d>255 || !bits || bits>32) return 0;
    *net=(Net){a<<24|b<<16|c<<8|d,(int)bits};
    net_text(again,*net);
    if (strcmp(again,text) || net->net&~mask(net->bits) || net_has(*net,mesh.net) || net_has(mesh,net->net)) return 0;
    for (int i=0;i<3;i++) if (net->bits>=inside[i].bits && net_has(inside[i],net->net)) return 1;
    return 0;
}
void net_text(char out[20],Net n) {
    snprintf(out,20,"%u.%u.%u.%u/%d",(unsigned)(n.net>>24),(unsigned)(n.net>>16&255),(unsigned)(n.net>>8&255),(unsigned)(n.net&255),n.bits);
}

void lan_begin(int self) {
    memset(&lan,0,sizeof(lan));
    memset(ways,0,sizeof(ways));
    lan.self=self;
}
void lan_end(void) { provider_lan(NULL,0); lan_begin(0); }
void lan_rules(int shields,const Net *shared,int shared_count,const LanVia *via,int via_count) {
    lan.shields=shields;
    lan.shared_count=shields?0:min(shared_count,LAN_SHARED);
    lan.via_count=min(via_count,LAN_USED);
    if (lan.shared_count) memcpy(lan.shared,shared,lan.shared_count*sizeof(*shared));
    if (lan.via_count) memcpy(lan.via,via,lan.via_count*sizeof(*via));
    /* Without the interfaces of this computer nothing can be shared safely. */
    if (!provider_lan(lan.shared,lan.shared_count)) lan.shared_count=0;
}
int lan_sharing(void) { return lan.shared_count>0; }

static int place(uint32_t at,uint32_t ports) { return (int)((at*2654435761u^ports*2246822519u)>>20); }
void lan_note(const Byte *p,int n) {
    if (n<28 || p[9]!=17) return;
    uint32_t at=ip(p+16),ports=ip(p+20);
    int start=place(at,ports),use=start;
    DWORD now=GetTickCount();
    for (int i=0;i<TRIES;i++) {
        int k=(start+i)%WAYS;
        if (ways[k].ip==at && ways[k].ports==ports) { use=k; break; }
        if (!ways[k].ip || now-ways[k].at>now-ways[use].at) use=k;
        if (!ways[use].ip) break;
    }
    ways[use].ip=at; ways[use].ports=ports; ways[use].at=now;
}
int lan_open(const Byte *p,int n) {
    if (!lan.shields || n<28 || (p[9]!=6 && p[9]!=17)) return 1;
    if (p[9]==6) return n>=40 && (p[33]&0x12)!=2;
    uint32_t at=ip(p+12),ports=(uint32_t)word(p+22)<<16|word(p+20);
    int start=place(at,ports);
    for (int i=0;i<TRIES;i++) {
        int k=(start+i)%WAYS;
        if (ways[k].ip==at && ways[k].ports==ports) return GetTickCount()-ways[k].at<WAY_MS;
    }
    return 0;
}

static const LanVia *route(uint32_t at) {
    const LanVia *best=NULL;
    for (int i=0;i<lan.via_count;i++)
        if (net_has(lan.via[i].net,at) && (!best || lan.via[i].net.bits>best->net.bits)) best=lan.via+i;
    return best;
}
/* Only the address of the other side may be a private one. */
static int inner(const Byte *p,int n,int slot,int from_slot) {
    if (n>HS_IP_MTU || !packet_lan(p,n)) return 0;
    const Byte *mesh=p+(from_slot?12:16);
    return ip(mesh)==(0x0acb0000u|(unsigned)slot);
}
static int wrap(Byte *out,int slot,const Byte *p,int n) {
    if (n>LAN_LARGEST) return 0;
    memset(out,0,28);
    out[0]=0x45; put(out+2,n+28); out[6]=0x40; out[8]=64; out[9]=17;
    put(out+12,0x0acb); put(out+14,lan.self); put(out+16,0x0acb); put(out+18,slot);
    put(out+20,LAN_PORT); put(out+22,LAN_PORT); put(out+24,n+8);
    memcpy(out+28,p,n);
    put(out+10,sum(out,20,0));
    unsigned udp=sum(out+12,n+16,17+n+8);
    put(out+26,udp?udp:65535);
    return n+28;
}
static void send_to(int slot,Byte *p,int n) {
    Byte out[HS_IP_MTU];
    if (packet_clamp(p,n,LAN_LARGEST-40) && (n=wrap(out,slot,p,n))) classic_send(out,n);
}
int lan_leave(Byte *p,int n,int (*own)(int)) {
    uint32_t to=ip(p+16);
    if (!lan.self || n<28 || to>>16==0x0acb) return 0;
    const LanVia *via=route(to);
    if (!via) return 0;
    if (!packet_lan(p,n) || ip(p+12)!=(0x0acb0000u|(unsigned)lan.self) || !own(via->slot)) return 1;
    if (n>LAN_LARGEST) {
        Byte out[56]={0x45};
        if (!(p[6]&0x40) || p[9]==1) return 1;
        put(out+2,56); out[8]=64; out[9]=1;
        memcpy(out+12,p+16,4); memcpy(out+16,p+12,4);
        out[20]=3; out[21]=4; put(out+26,LAN_LARGEST); memcpy(out+28,p,28);
        put(out+10,sum(out,20,0)); put(out+22,sum(out+20,36,0));
        network_deliver(out,56);
        return 1;
    }
    lan_note(p,n);
    send_to(via->slot,p,n);
    return 1;
}
void lan_arrive(int slot,const Byte *p,int n) {
    Byte copy[HS_IP_MTU];
    if (!lan.self) return;
    if (inner(p,n,slot,1)) {
        for (int i=0;i<lan.shared_count;i++) if (p[9]!=1 && net_has(lan.shared[i],ip(p+16))) {
            provider_lan_send(slot,p,n);
            return;
        }
        return;
    }
    if (!inner(p,n,lan.self,0) || !lan_open(p,n)) return;
    const LanVia *via=route(ip(p+12));
    if (!via || via->slot!=slot) return;
    memcpy(copy,p,n);
    if (packet_clamp(copy,n,LAN_LARGEST-40)) network_deliver(copy,n);
}
void lan_reply(int slot,const Byte *p,int n) {
    Byte copy[HS_IP_MTU];
    if (n>LAN_LARGEST || !inner(p,n,slot,0)) return;
    memcpy(copy,p,n);
    send_to(slot,copy,n);
}

int lan_selftest(void) {
    static const char *const good[]={"10.0.0.0/8","192.168.1.0/24","172.16.0.0/12","172.31.255.7/32"},
        *const bad[]={"10.203.0.0/16","10.203.4.0/24","10.0.0.0/7","192.168.1.1/24","8.8.8.0/24","172.32.0.0/16",
                      "192.168.01.0/24","192.168.1.0/33","192.168.1.0","192.168.1.0/24 ","0.0.0.0/0"};
    Net net;
    /* 10.0.0.0/8 contains the mesh and is refused like in the other clients. */
    if (net_parse(good[0],&net)) return 0;
    for (int i=1;i<4;i++) if (!net_parse(good[i],&net)) return 0;
    for (unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++) if (net_parse(bad[i],&net)) return 0;
    Byte p[40]={0x45,0,0,28,0,0,0x40,0,64,17,0,0,10,203,0,1,10,203,0,2,0x10,1,0x20,2,0,8};
    Byte back[40]={0x45,0,0,28,0,0,0x40,0,64,17,0,0,10,203,0,2,10,203,0,1,0x20,2,0x10,1,0,8};
    lan_begin(1);
    lan.shields=1;
    int ok=!lan_open(back,28);
    lan_note(p,28);
    ok=ok && lan_open(back,28);
    back[23]=2;
    ok=ok && !lan_open(back,28);
    back[9]=6; back[33]=2; ok=ok && !lan_open(back,40);
    back[33]=0x12; ok=ok && lan_open(back,40);
    back[9]=1; ok=ok && lan_open(back,28);
    lan.via[0]=(LanVia){{0xc0a80000,16},5}; lan.via[1]=(LanVia){{0xc0a80100,24},6}; lan.via_count=2;
    ok=ok && route(0xc0a80105)->slot==6 && route(0xc0a80205)->slot==5 && !route(0xac100001);
    Byte out[HS_IP_MTU],big[LAN_LARGEST+1]={0};
    ok=ok && wrap(out,6,p,28)==56 && packet_valid(out,56,1,1) && !wrap(out,6,big,LAN_LARGEST+1);
    memset(&lan,0,sizeof(lan)); memset(ways,0,sizeof(ways));
    return ok;
}
