/* Purely in-memory tests of provider.c with production packets.c. No
 * Winsock, IP Helper, device or time source is linked for these operations. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../provider.h"
#include "../provider_tcp.h"
#include "../exit_host.h"
#include "../packets.h"

typedef unsigned char Octet;
/* Address bytes are used only in in-memory fixtures. No OS connect exists. */
static const Octet internet[4]={8,8,8,8}, local[4]={9,8,7,6}, nextHop[4]={10,0,0,1};
enum { ROUTE_GATEWAY, ROUTE_FAILED, ROUTE_DIRECT, ROUTE_INVALID, ROUTE_PEER, ROUTE_OTHER };
static struct {
    DWORD now;
    int cancelled,route,lookups,adapters,tableError,resize,moveLocal;
    int creates,closes,nonblock,connects,sends,replies,err;
    int connectError,sendError,recvError,failOpen;
    int tcpClose,tcpDrop,tcpTicks,tcpSend;
    int rxSocket,rxLength,rxCount,replySlot,replyLength,txLength;
    Octet tx[HS_IP_MTU],reply[HS_IP_MTU];
    struct { int open,configured,connected; Octet ip[4],port[2]; } fd[300];
} fake;

int classic_cancelled(void) { return fake.cancelled; }
int provider_tcp_send(int slot,const Octet *p,int n) {
    assert(slot>0 && p[9]==6 && n>=40);fake.tcpSend++;return 1;
}
void provider_tcp_drop(int slot) { fake.tcpDrop=slot; }
void provider_tcp_sweep(int lan) { (void)lan; fake.tcpClose++; }
int net_has(Net net,uint32_t at) { return !((at^net.net)&(net.bits?~0u<<(32-net.bits):0)); } /* as lan.c */
void lan_reply(int slot,const unsigned char *p,int n) { (void)slot;(void)p;(void)n; assert(0); } /* no shared network here */
static unsigned long parse_ip(const char *s) {
    unsigned a,b,c,d;
    assert(sscanf(s,"%u.%u.%u.%u",&a,&b,&c,&d)==4);
    return a|b<<8|c<<16|(unsigned long)d<<24;
}
void provider_tcp_tick(void) { fake.tcpTicks++; }
int provider_tcp_selftest(void) { return 1; }
void exit_host_reply(int slot,const Octet *p,int n) {
    assert(slot>0 && n>=28 && n<=HS_IP_MTU);
    fake.replySlot=slot;fake.replyLength=n;fake.replies++;
    memcpy(fake.reply,p,(size_t)n);
}

static DWORD addresses(MIB_IPADDRTABLE *t,PULONG size,BOOL sorting) {
    assert(!sorting && *size>=sizeof(*t));
    fake.adapters++;
    if (fake.tableError) return ERROR_NOT_SUPPORTED;
    if (fake.resize && *size<32768) { *size=32768;return ERROR_INSUFFICIENT_BUFFER; }
    memset(t,0,sizeof(*t));
    t->dwNumEntries=1;
    memcpy(&t->table[0].dwAddr,fake.moveLocal?internet:local,4);
    memset(&t->table[0].dwMask,255,3);
    return 0;
}
static DWORD lookup(DWORD dest,DWORD src,MIB_IPFORWARDROW *out) {
    assert(src==0 && !memcmp(&dest,internet,4));
    fake.lookups++;
    if (fake.route==ROUTE_FAILED) return ERROR_NOT_FOUND;
    memset(out,0,sizeof(*out));
    out->dwForwardIfIndex=19;
    out->dwForwardType=fake.route==ROUTE_DIRECT?MIB_IPROUTE_TYPE_DIRECT:
        fake.route==ROUTE_INVALID?MIB_IPROUTE_TYPE_INVALID:
        fake.route==ROUTE_OTHER?MIB_IPROUTE_TYPE_OTHER:MIB_IPROUTE_TYPE_INDIRECT;
    memcpy(&out->dwForwardNextHop,fake.route==ROUTE_PEER?internet:nextHop,4);
    return 0;
}
static SOCKET udp_socket(int family,int type,int proto) {
    assert(family==AF_INET && type==SOCK_DGRAM && proto==IPPROTO_UDP);
    if (fake.failOpen) return INVALID_SOCKET;
    fake.creates++;assert(fake.creates<300);
    fake.fd[fake.creates].open=1;
    return (SOCKET)fake.creates;
}
static int udp_nonblocking(SOCKET s,long command,u_long *value) {
    assert(fake.fd[s].open && (unsigned long)command==FIONBIO && *value==1);
    fake.fd[s].configured=1;
    fake.nonblock++;
    return 0;
}
static int udp_connect(SOCKET s,const struct sockaddr *address,int len) {
    const struct sockaddr_in *remote=(const struct sockaddr_in *)address;
    assert(fake.fd[s].open && fake.fd[s].configured && !fake.fd[s].connected);
    assert(len==sizeof(*remote) && remote->sin_family==AF_INET && !memcmp(&remote->sin_addr,internet,4));
    if (fake.connectError) return SOCKET_ERROR;
    fake.connects++;
    fake.fd[s].connected=1;
    memcpy(fake.fd[s].ip,&remote->sin_addr,4);
    memcpy(fake.fd[s].port,&remote->sin_port,2);
    return 0;
}
static int udp_send(SOCKET s,const char *data,int n,int flags) {
    assert(fake.fd[s].open && fake.fd[s].connected && n>=0 && n<=HS_IP_MTU-28 && !flags);
    if (fake.sendError) { fake.err=fake.sendError;return SOCKET_ERROR; }
    fake.sends++;fake.txLength=n;
    memcpy(fake.tx,data,(size_t)n);
    return n;
}
static int udp_recv(SOCKET s,char *data,int n,int flags) {
    assert(fake.fd[s].open && fake.fd[s].connected && !flags);
    if (fake.recvError) { fake.err=fake.recvError;return SOCKET_ERROR; }
    if ((int)s!=fake.rxSocket || !fake.rxCount) { fake.err=WSAEWOULDBLOCK;return SOCKET_ERROR; }
    fake.rxCount--;
    if (fake.rxLength>n) { fake.err=WSAEMSGSIZE;return SOCKET_ERROR; }
    for (int i=0;i<fake.rxLength;i++) data[i]=(char)(i+5);
    return fake.rxLength;
}
static int udp_close(SOCKET s) {
    assert(fake.fd[s].open);fake.fd[s].open=0;fake.closes++;
    return 0;
}
#define GetIpAddrTable addresses
#define GetBestRoute lookup
#define GetTickCount() (fake.now)
#define WSAGetLastError() (fake.err)
#define ntohl(x) _byteswap_ulong(x)
#define inet_addr parse_ip
#define socket udp_socket
#define ioctlsocket udp_nonblocking
#define connect udp_connect
#define send udp_send
#define recv udp_recv
#define closesocket udp_close
#include "../provider.c"

static unsigned sum16(const Octet *p,int n) {
    unsigned sum=0;
    for (int i=0;i<n;i++) sum+=(unsigned)p[i]<<((i&1)?0:8);
    while (sum>65535) sum=(sum&65535)+(sum>>16);
    return 65535-sum;
}
static unsigned transport(const Octet *p,int n) {
    Octet pseudo[HS_IP_MTU+1]={0};
    memcpy(pseudo,p+12,8);pseudo[9]=p[9];put(pseudo+10,(unsigned)n-20);
    memcpy(pseudo+12,p+20,(size_t)n-20);
    return sum16(pseudo,n-8);
}
static void seal(Octet *p,int n) {
    int offset=p[9]==6?36:26;
    put(p+10,0);put(p+offset,0);
    put(p+10,sum16(p,20));
    unsigned value=transport(p,n);
    put(p+offset,value?value:65535);
}
static int datagram(Octet *p,int slot,unsigned port,const Octet *destination,int payload) {
    int len=payload+28;
    assert(len<=HS_IP_MTU+1);
    memset(p,0,28);
    p[0]=0x45;put(p+2,(unsigned)len);p[8]=64;p[9]=17;
    put(p+12,0x0acb);put(p+14,(unsigned)slot);
    memcpy(p+16,destination,4);
    put(p+20,port);put(p+22,5000);
    put(p+24,(unsigned)payload+8);
    for (int i=0;i<payload;i++) p[28+i]=(Octet)(i+2);
    seal(p,len);
    return len;
}
static int relay(int slot,unsigned port,int payload) {
    Octet p[HS_IP_MTU+1];
    int len=datagram(p,slot,port,internet,payload);
    return provider_send(slot,p,len);
}
static void begin(void) {
    provider_close();
    assert(fake.closes==fake.creates);
    memset(&fake,0,sizeof(fake));
    fake.now=0xfffffff0u;
    fake.resize=1;
    assert(provider_begin() && fake.adapters==2);
    assert(provider_public(internet));
}
static void rx(int socketNumber,int size,int count) {
    fake.rxSocket=socketNumber;fake.rxLength=size;fake.rxCount=count;
    assert(provider_tick());
}
static void verify(int slot,int port,int payload) {
    const Octet *p=fake.reply;
    int n=fake.replyLength;
    assert(n==payload+28 && fake.replySlot==slot && p[9]==17 && u16(p+2)==n);
    assert(!memcmp(p+12,internet,4) && u16(p+16)==0x0acb && u16(p+18)==slot);
    assert(u16(p+20)==5000 && u16(p+22)==port && u16(p+24)==payload+8);
    assert(u16(p+26) && !sum16(p,20) && !transport(p,n));
    for (int i=0;i<payload;i++) assert(p[i+28]==(Octet)(i+5));
}
static void roundtrip(void) {
    begin();
    assert(relay(1,2000,37));
    assert(fake.creates==1 && fake.txLength==37 && !memcmp(fake.fd[1].ip,internet,4));
    assert(u16(fake.fd[1].port)==5000 && fake.sends==1 && fake.nonblock==1);
    for (int i=0;i<37;i++) assert(fake.tx[i]==(Octet)(i+2));
    assert(relay(1,2000,0) && fake.creates==1 && !fake.txLength);
    assert(relay(2,2000,HS_IP_MTU-28) && fake.creates==2 && fake.txLength==HS_IP_MTU-28);
    assert(relay(1,2001,8) && fake.creates==3);
    rx(1,71,1);verify(1,2000,71);
    rx(2,HS_IP_MTU-28,1);verify(2,2000,HS_IP_MTU-28);
    rx(3,0,1);verify(1,2001,0);
    assert(fake.replies==3 && fake.tcpTicks==3);
    rx(1,HS_IP_MTU-27,1); /* one byte beyond the inner MTU */
    rx(1,4096,1); /* Winsock WSAEMSGSIZE */
    assert(fake.replies==3 && !fake.closes);
    rx(1,12,5);
    assert(fake.replies==7 && fake.rxCount==1);
    assert(provider_tick() && fake.replies==8);
    verify(1,2000,12);
    provider_drop(1);
    assert(fake.tcpDrop==1 && fake.closes==2 && fake.fd[2].open && !fake.fd[1].open && !fake.fd[3].open);
    provider_drop(1);assert(fake.closes==2);
    provider_close();
    assert(!provider_tick() && fake.closes==3 && !relay(2,2000,8));
    assert(!provider_public(internet));
}
static void restrictions(void) {
    static const Octet denied[][4]={
        {0,1,2,3},{10,203,0,1},{127,0,0,1},{169,254,169,254},{168,63,129,16},
        {172,16,0,1},{172,31,25,1},{192,168,0,1},{100,64,0,2},{100,127,0,1},
        {198,18,0,2},{198,19,0,2},{192,0,0,1},{192,0,2,9},{192,88,99,9},
        {198,51,100,2},{203,0,113,9},{224,0,0,1},{255,255,255,255},
        {9,8,7,6},{9,8,7,1},{9,8,7,255}
    };
    begin();
    Octet p[HS_IP_MTU+1];
    int before=fake.lookups;
    assert(!provider_public(NULL));
    for (unsigned i=0;i<sizeof(denied)/sizeof(denied[0]);i++) {
        int n=datagram(p,1,2000,denied[i],7);
        assert(!provider_public(denied[i]) && !provider_send(1,p,n));
    }
    assert(fake.lookups==before && !fake.creates);
    for (int type=ROUTE_FAILED;type<=ROUTE_OTHER;type++) {
        fake.route=type;
        assert(!provider_public(internet) && !relay(1,2000,7));
    }
    assert(!fake.creates);
    fake.route=ROUTE_GATEWAY;
    int n=datagram(p,1,2000,internet,9);
    assert(!provider_send(2,p,n) && !provider_send(0,p,n) && !provider_send(1,p,n-1));
    p[28]^=1;assert(!provider_send(1,p,n));
    p[6]=0x20;seal(p,n);assert(!provider_send(1,p,n));
    assert(!relay(1,2000,HS_IP_MTU-27) && !relay(1,0,9) && !fake.creates);
    assert(relay(3,2001,4));
    rx(1,5,1);verify(3,2001,5);
    const int length=fake.replyLength;
    memcpy(p,fake.reply,(size_t)length);
    provider_reply(4,p,length); /* cannot return to another slot */
    put(p+18,4);seal(p,length);provider_reply(3,p,length);
    put(p+18,3);
    memcpy(p+12,local,4);seal(p,length);provider_reply(3,p,length);
    memcpy(p+12,denied[3],4);seal(p,length);provider_reply(3,p,length);
    fake.route=ROUTE_DIRECT;rx(1,4,1);
    assert(fake.replies==1 && !relay(3,2001,4));
    fake.route=ROUTE_GATEWAY;fake.moveLocal=1;fake.now+=1000;
    rx(1,2,1);
    assert(!provider_public(internet) && fake.replies==1 && !relay(3,2001,4));
    fake.tableError=1;fake.now+=1000;
    assert(!provider_tick() && fake.closes==1 && !provider_public(internet));
    assert(!provider_begin());
    begin();
    fake.cancelled=1;
    assert(!provider_begin() && !provider_tick() && !provider_public(internet));
}
static void limits(void) {
    begin();
    for (int slot=1;slot<=4;slot++) {
        for (int i=0;i<32;i++) assert(relay(slot,3000u+(unsigned)i,1));
        assert(!relay(slot,4000,1));
        assert(relay(slot,3000,2));
    }
    assert(fake.creates==128 && !relay(5,3000,3));
    provider_drop(3);
    assert(fake.closes==32 && relay(5,3000,3) && fake.creates==129);
    provider_close();assert(fake.closes==129);
    begin();
    assert(relay(1,2000,1));
    fake.now+=29999;
    rx(1,9,1);
    assert(fake.replies==1 && !fake.closes);
    fake.now++;assert(provider_tick() && fake.closes==1); /* replies don't extend lifetime */
    assert(relay(1,2000,1));
    fake.now+=20000;assert(relay(1,2000,1) && fake.creates==2);
    fake.now+=10000;assert(provider_tick() && fake.closes==1);
    fake.now+=20000;assert(relay(1,2000,1) && fake.creates==3 && fake.closes==2);
}
static void errors(void) {
    begin();
    fake.failOpen=1;assert(!relay(1,2000,8));
    fake.failOpen=0;fake.connectError=1;
    assert(!relay(1,2000,8) && fake.closes==1);
    fake.connectError=0;fake.sendError=WSAEWOULDBLOCK;
    assert(!relay(1,2000,8) && fake.closes==1);
    fake.sendError=0;
    assert(relay(1,2000,8) && fake.creates==2);
    fake.sendError=WSAENETDOWN;
    assert(!relay(1,2000,8) && fake.closes==2);
    fake.sendError=0;
    assert(relay(1,2000,8));
    fake.recvError=WSAECONNRESET;
    assert(provider_tick() && fake.closes==3);
    provider_close();provider_close();
    assert(fake.creates==fake.closes && !fake.replies);
}
int main(void) {
    assert(provider_selftest());
    roundtrip();restrictions();limits();errors();
    puts("Provider UDP offline fixtures passed: flow limits, public routes, reply validation, errors and expiry.");
    return 0;
}
