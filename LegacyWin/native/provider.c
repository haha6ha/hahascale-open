/* No listener. A validated, metered ExitWire UP opens a connected socket
 * for exactly one approved peer and public endpoint. All state is owned
 * by the tunnel worker, and is discarded when the provider is stopped. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdlib.h>
#include <string.h>
#include "provider.h"
#include "provider_tcp.h"
#include "exit_host.h"
#include "packets.h"
#include "wire.h"

typedef unsigned char Byte;
enum { MAX_UDP=128, PER_CLIENT=32, UDP_TTL=30000 };
typedef struct {
    SOCKET socket;
    int slot;
    DWORD touched;
    Byte key[12]; /* source, destination and both ports */
} Datagram;
static Datagram flows[MAX_UDP];
static int active;
static Net shared[LAN_SHARED];
static int shared_count;
static DWORD last;
static MIB_IPADDRTABLE *interfaces;
static int u16(const Byte *b){return (b[0]<<8)+b[1];}
static void put(Byte *b,unsigned v){b[0]=(Byte)(v>>8);b[1]=(Byte)v;}
static unsigned checksum(const Byte *b,int n,unsigned s){
    while(n>=2){s+=u16(b);b+=2;n-=2;}
    if(n)s+=b[0]<<8;
    while(s>>16)s=(s>>16)+(s&65535);
    return (~s)&65535;
}
static int routable(const Byte *p){
    int a=p[0],b=p[1],c=p[2];
    return a>0 && a<224 && a!=10 && a!=127 && !(a==100 && b>=64 && b<=127) &&
        !(a==169 && b==254) && !(a==172 && b>=16 && b<=31) && !(a==192 && b==168) &&
        !(a==192 && ((b==0 && (c==0 || c==2)) || (b==88 && c==99))) &&
        !(a==198 && (b==18 || b==19 || (b==51 && c==100))) &&
        !(a==203 && b==0 && c==113) && !(a==168 && b==63 && c==129 && p[3]==16);
}
static int refresh_interfaces(void){
    ULONG size=16384;
    for(int i=0;i<3 && size>0 && size<=1048576;i++){
        MIB_IPADDRTABLE *t=malloc(size);
        if(!t)return 0;
        DWORD status=GetIpAddrTable(t,&size,FALSE);
        if(!status && t->dwNumEntries){
            free(interfaces);interfaces=t;last=GetTickCount();return 1;
        }
        free(t);
        if(status!=ERROR_INSUFFICIENT_BUFFER)break;
    }
    return 0;
}
static int allowed(const Byte *p,const MIB_IPADDRTABLE *t){
    if(!p || !routable(p) || !t || !t->dwNumEntries)return 0;
    DWORD dest;
    memcpy(&dest,p,4);
    for(DWORD i=0;i<t->dwNumEntries;i++){
        const MIB_IPADDRROW *row=t->table+i;
        if(dest==row->dwAddr || (row->dwMask && row->dwAddr &&
           !((dest^row->dwAddr)&row->dwMask)))return 0;
    }
    return 1;
}
int provider_public(const Byte *p){
    if(!active || classic_cancelled() || !allowed(p,interfaces))return 0;
    DWORD dest;MIB_IPFORWARDROW route;
    memcpy(&dest,p,4);
    return !GetBestRoute(dest,0,&route) && route.dwForwardType==MIB_IPROUTE_TYPE_INDIRECT &&
           route.dwForwardNextHop!=dest;
}
int provider_private(const Byte *p){
    return p[0]==10 || (p[0]==172 && p[1]>=16 && p[1]<=31) || (p[0]==192 && p[1]==168);
}
/* Never this computer itself, nor everyone in a network at once. */
static int lan_allowed(const Byte *p,const MIB_IPADDRTABLE *t){
    DWORD dest;
    uint32_t at=(uint32_t)u16(p)<<16|u16(p+2);
    int inside=0;
    memcpy(&dest,p,4);
    for(int i=0;i<shared_count;i++)inside|=net_has(shared[i],at);
    if(!inside || !provider_private(p) || !t)return 0;
    for(DWORD i=0;i<t->dwNumEntries;i++){
        const MIB_IPADDRROW *row=t->table+i;
        if(dest==row->dwAddr)return 0;
        if(row->dwAddr && ntohl(row->dwMask)<0xfffffffeUL && !((dest^row->dwAddr)&row->dwMask) &&
           (dest==(row->dwAddr&row->dwMask) || dest==(row->dwAddr|~row->dwMask)))return 0;
    }
    return 1;
}
int provider_open(const Byte *p){
    return provider_private(p)?!classic_cancelled() && lan_allowed(p,interfaces):provider_public(p);
}
static void release_flow(Datagram *f){
    if(f->slot)closesocket(f->socket);
    memset(f,0,sizeof(*f));
}
void provider_drop(int slot){
    for(int i=0;i<MAX_UDP;i++)if(flows[i].slot==slot)release_flow(flows+i);
    provider_tcp_drop(slot);
}
static void sweep(int lan){
    for(int i=0;i<MAX_UDP;i++)if(flows[i].slot && provider_private(flows[i].key+4)==lan)release_flow(flows+i);
    provider_tcp_sweep(lan);
    if(active || shared_count)return;
    free(interfaces);interfaces=NULL;
}
void provider_close(void){active=0;sweep(0);}
int provider_lan(const Net *nets,int count){
    if(count==shared_count && (!count || !memcmp(nets,shared,count*sizeof(*nets))))return 1;
    shared_count=0;sweep(1);
    if(!count)return 1;
    if(!refresh_interfaces())return 0;
    memcpy(shared,nets,count*sizeof(*nets));shared_count=count;
    return 1;
}
int provider_begin(void){
    provider_close();
    if(classic_cancelled() || !refresh_interfaces())return 0;
    active=1;
    return 1;
}
void provider_reply(int slot,const Byte *p,int n){
    if(provider_private(p+12)){if(provider_open(p+12))lan_reply(slot,p,n);return;}
    if(active && !classic_cancelled() && n<=HS_IP_MTU && packet_valid(p,n,slot,0) &&
       provider_public(p+12))exit_host_reply(slot,p,n);
}
static Datagram *find_flow(int slot,const Byte *p,DWORD now){
    Datagram *empty=NULL;
    int count=0;
    for(int i=0;i<MAX_UDP;i++){
        Datagram *f=flows+i;
        if(f->slot && now-f->touched>=UDP_TTL)release_flow(f);
        if(!f->slot){if(!empty)empty=f;continue;}
        if(f->slot!=slot)continue;
        if(!memcmp(f->key,p+12,12))return f;
        count++;
    }
    if(!empty || count>=PER_CLIENT)return NULL;
    struct sockaddr_in remote={0};
    remote.sin_family=AF_INET;
    memcpy(&remote.sin_addr.s_addr,p+16,4);
    memcpy(&remote.sin_port,p+22,2);
    SOCKET fd=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    if(fd==INVALID_SOCKET)return NULL;
    u_long nonblocking=1;
    if(ioctlsocket(fd,FIONBIO,&nonblocking) || connect(fd,(struct sockaddr *)&remote,sizeof(remote))){
        closesocket(fd);return NULL;
    }
    empty->slot=slot;empty->socket=fd;empty->touched=now;memcpy(empty->key,p+12,12);
    return empty;
}
static int forward(int slot,const Byte *p,int n){
    if(p[9]==6)return provider_tcp_send(slot,p,n);
    if(p[9]!=17)return 0;
    DWORD now=GetTickCount();
    Datagram *f=find_flow(slot,p,now);
    if(!f)return 0;
    if(send(f->socket,(const char*)p+28,n-28,0)!=n-28){
        if(WSAGetLastError()!=WSAEWOULDBLOCK)release_flow(f);
        return 0;
    }
    f->touched=now;
    return 1;
}
int provider_send(int slot,const Byte *p,int n){
    return n<=HS_IP_MTU && packet_valid(p,n,slot,1) && provider_public(p+16) && forward(slot,p,n);
}
int provider_lan_send(int slot,const Byte *p,int n){
    return provider_private(p+16) && provider_open(p+16) && forward(slot,p,n);
}
static void header(Byte *p,const Byte *key,int n){
    memset(p,0,28);p[0]=0x45;p[6]=64;p[8]=64;p[9]=17;
    put(p+2,n+28);memcpy(p+12,key+4,4);memcpy(p+16,key,4);
    memcpy(p+20,key+10,2);memcpy(p+22,key+8,2);put(p+24,n+8);
    put(p+10,checksum(p,20,0));unsigned udp=checksum(p+12,n+16,17+n+8);
    put(p+26,udp?udp:65535);
}
int provider_tick(void){
    if((!active && !shared_count) || classic_cancelled())return 0;
    DWORD now=GetTickCount();
    if(now-last>=1000 && !refresh_interfaces()){provider_close();provider_lan(NULL,0);return 0;}
    provider_tcp_tick();
    int budget=64;
    for(int i=0;i<MAX_UDP && budget && !classic_cancelled();i++){
        Datagram *f=flows+i;
        if(!f->slot)continue;
        if(now-f->touched>=UDP_TTL){release_flow(f);continue;}
        for(int count=0;count<4 && budget && f->slot;count++){
            Byte buf[HS_IP_MTU+1];
            int n=recv(f->socket,(char*)buf+28,sizeof(buf)-28,0);
            if(n<0){
                int err=WSAGetLastError();
                if(err!=WSAEWOULDBLOCK && err!=WSAEMSGSIZE)release_flow(f);
                break;
            }
            budget--;
            if(n>HS_IP_MTU-28)continue;
            header(buf,f->key,n);
            provider_reply(f->slot,buf,n+28);
        }
    }
    return 1;
}
int provider_selftest(void){
    static const Byte blocked[][4]={{0},{10},{127},{100,64},{169,254,169,254},{172,16},
        {192,168},{224},{198,18},{192,0,2},{203,0,113},{168,63,129,16},{255,255,255,255}};
    for(unsigned i=0;i<sizeof(blocked)/4;i++)if(routable(blocked[i]))return 0;
    Byte key[12]={10,203,0,4,8,8,8,8,0xc0,0x11,0,53},p[HS_IP_MTU]={0};
    MIB_IPADDRTABLE t={0};t.dwNumEntries=1;
    memcpy(&t.table[0].dwAddr,key+4,4);
    if(allowed(key+4,&t))return 0;
    ((Byte *)&t.table[0].dwAddr)[3]=1;
    memset(&t.table[0].dwMask,255,3);
    if(allowed(key+4,&t))return 0;
    ((Byte *)&t.table[0].dwAddr)[0]=10;
    if(!allowed(key+4,&t))return 0;
    for(int n=0;n<=HS_IP_MTU-28;n+=7){
        header(p,key,n);
        if(!packet_valid(p,n+28,4,0) || packet_valid(p,n+28,3,0) || u16(p+20)!=53 ||
           u16(p+22)!=0xc011 || !u16(p+26))return 0;
    }
    static const Byte host[4]={192,168,1,20},router[4]={192,168,1,1},all[4]={192,168,1,255},other[4]={192,168,2,1};
    t.table[0].dwAddr=inet_addr("192.168.1.20");t.table[0].dwMask=inet_addr("255.255.255.0");
    shared[0]=(Net){0xc0a80100,24};shared_count=1;
    int lan=lan_allowed(router,&t) && !lan_allowed(host,&t) && !lan_allowed(all,&t) && !lan_allowed(other,&t);
    shared_count=0;
    return lan && !active && !provider_send(4,p,28) && provider_tcp_selftest();
}
