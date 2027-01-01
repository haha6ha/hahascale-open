/* No network or clock access. The mock allows just a TEST-NET address.
 * Build without ws2_32 and inspect imports before running this fixture. */
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <assert.h>
#include <string.h>
#include "../provider_tcp.h"

typedef unsigned char Octet;
static const Octet remote[4]={192,0,2,9};
static struct {
    DWORD clock;
    int door,error,immediate,ready,refuse,self,sendError,readError,randomFail;
    int opens,closes,ended,connected,readyChecks,nonblocking;
    int eof,up,down,offset,budget;
    unsigned char outgoing[65536],incoming[4096],active[128];
} sim;
static struct {
    Octet bytes[1280];
    int len,slot;
} replies[256];
static int head,tail;
static uint32_t isn=0xfffffffEu;

static SOCKET mock_socket(int family,int type,int protocol) {
    assert(family==AF_INET && type==SOCK_STREAM && protocol==IPPROTO_TCP);
    assert(sim.opens<126);
    sim.active[++sim.opens]=1;
    return (SOCKET)sim.opens;
}
static int mock_nonblock(SOCKET s,long code,u_long *value) {
    assert(sim.active[s] && (unsigned long)code==FIONBIO && *value==1);
    sim.nonblocking++;
    return 0;
}
static int mock_set(SOCKET s,int level,int opt,const char *value,int len) {
    assert(sim.active[s] && level==IPPROTO_TCP && opt==TCP_NODELAY && len==sizeof(BOOL) && *value);
    return 0;
}
static int mock_connect(SOCKET s,const struct sockaddr *p,int n) {
    const struct sockaddr_in *dest=(const struct sockaddr_in *)p;
    const Octet *port=(const Octet *)&dest->sin_port;
    assert(sim.active[s] && sim.nonblocking==sim.opens && dest->sin_family==AF_INET);
    if (sim.door) assert(dest->sin_addr.s_addr==0x0100007f && port[0]*256+port[1]==5555);
    else assert(n==sizeof(*dest) && !memcmp(&dest->sin_addr,remote,4) && port[0]==1 && port[1]==187);
    ++sim.connected;
    if (sim.immediate) return 0;
    sim.error=WSAEWOULDBLOCK;
    return SOCKET_ERROR;
}
static int mock_select(int nfds,fd_set *reads,fd_set *writes,fd_set *exceptions,struct timeval *tv) {
    assert(!nfds && !reads && writes->fd_count==1 && exceptions->fd_count==1);
    assert(tv && !tv->tv_sec && !tv->tv_usec && writes->fd_array[0]==exceptions->fd_array[0]);
    ++sim.readyChecks;
    writes->fd_count=sim.ready && !sim.refuse;
    exceptions->fd_count=sim.refuse;
    return sim.ready || sim.refuse;
}
static int mock_get(SOCKET s,int level,int opt,char *value,int *n) {
    assert(sim.active[s] && level==SOL_SOCKET && opt==SO_ERROR && *n==sizeof(int));
    memset(value,0,sizeof(int));return 0;
}
static int mock_local(SOCKET s,struct sockaddr *addr,int *n) {
    struct sockaddr_in *local=(struct sockaddr_in *)addr;
    assert(sim.active[s] && *n==sizeof(*local));
    local->sin_family=AF_INET;
    local->sin_port=0x3412;
    if (sim.self) memcpy(&local->sin_addr,remote,4);
    else local->sin_addr.s_addr=0x0100007f;
    return 0;
}
static int mock_send(SOCKET s,const char *p,int n,int flags) {
    assert(sim.active[s] && !flags && n>0 && n<=32768);
    if (sim.sendError) { sim.error=WSAECONNRESET;return SOCKET_ERROR; }
    if (!sim.budget) { sim.error=WSAEWOULDBLOCK;return SOCKET_ERROR; }
    if (n>sim.budget) n=sim.budget;
    assert(sim.up+n<=(int)sizeof(sim.outgoing));
    memcpy(sim.outgoing+sim.up,p,(size_t)n);sim.up+=n;sim.budget-=n;return n;
}
static int mock_recv(SOCKET s,char *p,int n,int flags) {
    assert(sim.active[s] && !flags && n>0 && n<=1160);
    if (sim.readError) { sim.error=WSAECONNRESET;return SOCKET_ERROR; }
    if (sim.offset==sim.down) {
        if (sim.eof) return 0;
        sim.error=WSAEWOULDBLOCK;return SOCKET_ERROR;
    }
    if (n>sim.down-sim.offset) n=sim.down-sim.offset;
    memcpy(p,sim.incoming+sim.offset,(size_t)n);sim.offset+=n;return n;
}
static int mock_shutdown(SOCKET s,int how) {
    assert(sim.active[s] && how==SD_SEND);++sim.ended;return 0;
}
static int mock_close(SOCKET s) {
    assert(sim.active[s]);sim.active[s]=0;++sim.closes;return 0;
}
int classic_random(Octet *buf,int n) {
    assert(n==4);
    memcpy(buf,&isn,4);
    return !sim.randomFail;
}
int provider_public(const Octet *addr) {
    return !memcmp(addr,remote,4);
}
int provider_private(const Octet *addr) { (void)addr; return 0; }
int provider_open(const Octet *addr) { return provider_public(addr); }
static Octet doorReply[1280];
static int doorReplies;
void classic_send(const unsigned char *ip,int len) { assert(len>=40 && len<=1280); memcpy(doorReply,ip,(size_t)len); doorReplies++; }
static int mock_bind(SOCKET s,const struct sockaddr *p,int n) {
    const struct sockaddr_in *at=(const struct sockaddr_in *)p;
    assert(sim.active[s] && n==sizeof(*at) && at->sin_addr.s_addr==0x0100007f && !at->sin_port);
    return 0;
}
static unsigned independent_sum(const Octet *p,int length,unsigned seed) {
    for (int i=0;i<length;i++) seed+=(unsigned)p[i]<<((i&1)?0:8);
    while (seed>>16) seed=(seed&65535)+(seed>>16);
    return 65535-seed;
}
static unsigned tcp_sum(const Octet *p,int n) {
    Octet pseudo[1250];
    memcpy(pseudo,p+12,8);
    pseudo[8]=0;pseudo[9]=6;pseudo[10]=(Octet)((n-20)>>8);pseudo[11]=(Octet)(n-20);
    memcpy(pseudo+12,p+20,(size_t)n-20);
    return independent_sum(pseudo,n-8,0);
}
void provider_reply(int slot,const Octet *ip,int len) {
    assert(slot>0 && slot<65534 && len>=40 && len<=1280 && tail<256);
    assert(ip[0]==0x45 && ip[9]==6 && ip[2]*256+ip[3]==len && !independent_sum(ip,20,0));
    assert(!tcp_sum(ip,len) && !memcmp(ip+12,remote,4));
    assert(ip[16]==10 && ip[17]==203 && ip[18]*256+ip[19]==slot);
    assert(ip[20]*256+ip[21]==443 && ip[22]*256+ip[23]==43210);
    replies[tail].slot=slot;replies[tail].len=len;
    memcpy(replies[tail++].bytes,ip,(size_t)len);
}

#define socket mock_socket
#define ioctlsocket mock_nonblock
#define connect mock_connect
#define select mock_select
#define getsockname mock_local
#define getsockopt mock_get
#define setsockopt mock_set
#define send mock_send
#define recv mock_recv
#define shutdown mock_shutdown
#define bind mock_bind
#undef htons
#undef ntohs
#undef htonl
#define htons(x) _byteswap_ushort(x)
#define ntohs(x) _byteswap_ushort(x)
#define htonl(x) _byteswap_ulong(x)
#define closesocket mock_close
#define WSAGetLastError() (sim.error)
#define GetTickCount() (sim.clock)
#include "../provider_tcp.c"

static void provider_tcp_close(void) { for (int i=0;i<MAX_FLOWS;i++) stop(&flows[i]); }
static void init(void) {
    provider_tcp_close();
    assert(sim.opens==sim.closes && head==tail);
    head=tail=0;
    memset(&sim,0,sizeof(sim));
    sim.immediate=1;sim.budget=65536;sim.clock=0xffffff00u;
    for (int i=0;i<(int)sizeof(sim.incoming);i++) sim.incoming[i]=(Byte)i;
}
static void seal(Byte *p,int len) {
    put(p+10,0);put(p+36,0);
    put(p+10,independent_sum(p,20,0));put(p+36,tcp_sum(p,len));
}
static int build(Byte p[MTU],int slot,uint32_t seq,uint32_t ack,unsigned flags,
                 unsigned window,const Byte *data,unsigned n) {
    int header=(flags&SYN)?44:40;
    int length=header+(int)n;
    assert(length<=MTU);
    memset(p,0,(size_t)length);
    p[0]=0x45;put(p+2,(unsigned)length);p[6]=0x40;p[8]=64;p[9]=6;
    put(p+12,0x0acb);put(p+14,(unsigned)slot);memcpy(p+16,remote,4);
    put(p+20,43210);put(p+22,443);put32(p+24,seq);put32(p+28,ack);
    p[32]=(Byte)((header-20)<<2);p[33]=(Byte)flags;put(p+34,window);
    if (flags&SYN) { p[40]=2;p[41]=4;put(p+42,256); }
    if (n) memcpy(p+header,data,n);
    seal(p,length);
    return length;
}
static void input(int slot,uint32_t seq,uint32_t ack,unsigned flags,unsigned window,const Byte *data,unsigned n) {
    Byte p[MTU];
    int len=build(p,slot,seq,ack,flags,window,data,n);
    assert(provider_tcp_send(slot,p,len)==1);
}
static const Byte *take(int slot,int flags) {
    assert(head<tail && replies[head].slot==slot && replies[head].bytes[33]==flags);
    return replies[head++].bytes;
}
static void advance(DWORD ms) {
    sim.clock+=ms;provider_tcp_tick();
}
static uint32_t handshake(uint32_t seq,unsigned window) {
    input(1,seq-1,0,SYN,window,NULL,0);
    const Byte *p=take(1,SYN|ACK);
    assert(word(p+2)==44 && number(p+28)==seq && word(p+34)==32768 && word(p+42)==1160);
    uint32_t next=number(p+24)+1;
    input(1,seq,next,ACK,window,NULL,0);
    return next;
}
static void streams(void) {
    init();
    uint32_t seq=0xfffffffeu,server=handshake(seq,800);
    const Byte data[]={1,2,3,4,5,6};
    input(1,seq+1,server,ACK|PSH,800,data,1);
    assert(number(take(1,ACK)+28)==seq && !sim.up);
    input(1,seq,server,ACK|PSH,800,data,5);
    assert(number(take(1,ACK)+28)==seq+5);
    input(1,seq,server,ACK|PSH,800,data,5);
    assert(number(take(1,ACK)+28)==seq+5 && sim.up==5);
    input(1,seq+3,server,ACK|PSH,800,data+3,3);
    seq+=6;
    assert(number(take(1,ACK)+28)==seq && sim.up==6 && !memcmp(sim.outgoing,data,6));
    sim.down=777;
    advance(1);
    for (int offset=0;offset<sim.down;) {
        const Byte *p=take(1,ACK|PSH);
        int count=(int)word(p+2)-40;
        assert(count>0 && count<=256 && number(p+24)==server+(unsigned)offset && number(p+28)==seq);
        assert(!memcmp(p+40,sim.incoming+offset,(size_t)count));
        offset+=count;
    }
    advance(899);assert(tail==head);
    advance(1);
    const Byte *retry=take(1,ACK|PSH);
    assert(number(retry+24)==server && !memcmp(retry+40,sim.incoming,256));
    for (int i=0;i<3;i++) input(1,seq,server,ACK,800,NULL,0);
    assert(number(take(1,ACK|PSH)+24)==server);
    server+=777;
    input(1,seq,server,FIN|ACK,800,NULL,0);
    seq++;
    assert(number(take(1,ACK)+28)==seq && sim.ended==1);
    sim.eof=1;advance(10);
    assert(number(take(1,FIN|ACK)+24)==server);
    advance(900);assert(number(take(1,FIN|ACK)+24)==server);
    input(1,seq,server+1,ACK,800,NULL,0);
    input(1,seq-1,server+1,FIN|ACK,800,NULL,0);
    assert(number(take(1,ACK)+28)==seq);
    advance(4999);assert(!sim.closes);
    advance(1);assert(sim.closes==1);
}
static void windows(void) {
    init();
    uint32_t seq=1234,server=handshake(seq,0);
    sim.down=4;
    advance(2999);assert(!sim.offset && head==tail);
    advance(1);assert(number(take(1,ACK)+24)==server-1);
    input(1,seq,server,ACK,2,NULL,0);advance(5);
    assert(sim.offset==2);
    while (head<tail) take(1,ACK|PSH);
    input(1,seq,server+2,ACK,2,NULL,0);advance(5);
    assert(sim.offset==4);take(1,ACK|PSH);
    sim.budget=2;
    input(1,seq,server+4,ACK,32,sim.incoming,5);
    assert(sim.up==2 && word(take(1,ACK)+34)==CAPACITY-3);
    advance(1);assert(sim.up==2 && head==tail);
    sim.budget=30;
    advance(1);assert(sim.up==5 && word(take(1,ACK)+34)==CAPACITY);
    sim.budget=0;
    input(1,seq+5,server+4,ACK|FIN,32,sim.incoming+5,6);
    assert(!sim.ended && word(take(1,ACK)+34)==0);
    sim.budget=6;advance(1);take(1,ACK);
    assert(sim.ended==1 && sim.up==11 && !memcmp(sim.incoming,sim.outgoing,11));
    advance(60001);take(1,RST|ACK);assert(sim.closes==1);
}
static void timers(void) {
    init();sim.immediate=0;
    input(1,123,0,SYN,512,NULL,0);
    advance(10);assert(head==tail && sim.readyChecks==1);
    sim.ready=1;advance(10);take(1,SYN|ACK);
    advance(900);take(1,SYN|ACK);
    input(1,123,0,SYN,512,NULL,0);take(1,SYN|ACK);
    assert(sim.opens==1);
    advance(25001);take(1,RST|ACK);assert(sim.closes==1);
    init();sim.immediate=0;
    input(1,123,0,SYN,512,NULL,0);
    advance(10001);take(1,RST|ACK);assert(sim.closes==1);
    init();sim.immediate=0;sim.refuse=1;
    input(1,123,0,SYN,512,NULL,0);
    advance(1);take(1,RST|ACK);assert(sim.closes==1);
    init();sim.self=1;
    input(1,123,0,SYN,512,NULL,0);take(1,RST|ACK);assert(sim.closes==1);
    init();sim.randomFail=1;
    input(1,123,0,SYN,512,NULL,0);take(1,RST|ACK);assert(!sim.opens);
    init();handshake(55,256);
    advance(180001);take(1,RST|ACK);assert(sim.closes==1);
    init();handshake(55,256);
    input(1,54,0,RST,0,NULL,0);take(1,ACK);assert(!sim.closes);
    input(1,55,0,RST,0,NULL,0);assert(sim.closes==1);
    init();handshake(55,256);
    sim.readError=1;advance(1);take(1,RST|ACK);assert(sim.closes==1);
    init();uint32_t server=handshake(55,256);
    sim.sendError=1;input(1,55,server,ACK,256,sim.incoming,3);take(1,RST|ACK);
    assert(sim.closes==1);
    init();handshake(55,256);
    sim.down=1;advance(1);take(1,PSH|ACK);
    for (int attempts=0;attempts<7;attempts++) {
        advance(8000);take(1,PSH|ACK);
    }
    advance(8000);take(1,RST|ACK);assert(sim.closes==1);
}
static void limits(void) {
    Byte p[MTU];
    init();
    int n=build(p,1,123,0,SYN,128,NULL,0);
    assert(!provider_tcp_send(2,p,n) && !provider_tcp_send(1,p,39) && !provider_tcp_send(1,p,MTU+1));
    p[36]^=1;assert(!provider_tcp_send(1,p,n));
    p[6]=0x20;seal(p,n);assert(!provider_tcp_send(1,p,n));
    p[6]=0;p[41]=8;seal(p,n);assert(!provider_tcp_send(1,p,n));
    p[41]=4;put(p+42,8);seal(p,n);assert(!provider_tcp_send(1,p,n));
    put(p+42,256);
    const Byte denied[][4]={{127,0,0,1},{10,0,0,1},{169,254,169,254},{168,63,129,16},{192,168,0,1}};
    for (int i=0;i<(int)(sizeof(denied)/4);i++) {
        memcpy(p+16,denied[i],4);seal(p,n);assert(!provider_tcp_send(1,p,n));
    }
    assert(!sim.opens);
    for (int i=1;i<=64;i++) {
        input(i,100,0,SYN,2048,NULL,0);
        take(i,SYN|ACK);
    }
    input(65,100,0,SYN,2048,NULL,0);
    take(65,ACK|RST);
    assert(sim.opens==64 && !sim.closes);
    provider_tcp_drop(7);assert(sim.closes==1);
    input(65,100,0,SYN,2048,NULL,0);take(65,SYN|ACK);
    provider_tcp_drop(7);assert(sim.closes==1);
    provider_tcp_close();assert(sim.closes==65);
    input(1,1,100,ACK,0,NULL,0);assert(number(take(1,RST)+24)==100);
    assert(sim.opens==65);
}
/* A port of this computer, which only the other device of the packet can reach. */
static void door(void) {
    static const unsigned short ports[]={80};
    Byte p[MTU];
    int slot,port;
    init();sim.door=1;
    int n=build(p,7,1,0,SYN,512,NULL,0);
    put(p+16,0x0acb);put(p+18,5);put(p+22,80);seal(p,n);
    assert(!provider_door(p) && !provider_tcp_send(7,p,n) && !provider_door_send(7,p,n));
    provider_doors(5,ports,1,5555);
    assert(provider_door(p) && provider_serving() && !provider_tcp_send(7,p,n) && !provider_door_send(8,p,n));
    assert(provider_door_send(7,p,n) && doorReplies==1 && doorReply[33]==(SYN|ACK) && word(doorReply+20)==80);
    assert(provider_who(0x1234,&slot,&port) && slot==7 && port==80 && !provider_who(0x1235,&slot,&port));
    provider_tcp_sweep(0);provider_tcp_sweep(1);assert(!sim.closes);
    put(p+22,81);seal(p,n);assert(!provider_door(p) && !provider_door_send(7,p,n));
    provider_doors(5,ports,0,5555);
    assert(sim.closes==1 && doorReply[33]==(RST|ACK) && !provider_who(0x1234,&slot,&port) && !provider_serving());
    provider_doors(0,ports,0,0);
}
int main(void) {
    assert(provider_tcp_selftest());
    streams();windows();timers();limits();door();init();
    puts("Provider TCP offline fixtures passed: handshake, checksums, loss, wrap, windows, close and limits.");
    return 0;
}
