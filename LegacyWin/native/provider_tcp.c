/* TCP side of the authorized ExitWire provider. The tunnel uses IPv4
 * segments. Only outbound, nonblocking Winsock streams reach the internet.
 * All flow operations run on the existing network worker. */
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <string.h>
#include "provider_tcp.h"
extern int classic_random(unsigned char *buf,int n);

typedef unsigned char Byte;
enum { FIN=1, SYN=2, RST=4, PSH=8, ACK=16 };
enum { MTU=1280, MSS=1160, CAPACITY=32768, MAX_FLOWS=64 };
typedef struct {
    int slot;
    Byte endpoint[8]; /* destination IPv4, client port, server port, all in network order */
} Key;
typedef struct {
    Key key; /* slot zero denotes unused */
    SOCKET socket;
    uint32_t first,expected,base,next;
    DWORD last,due,probe,lingerStart;
    int connected,established,clientFin,outputEnded,ourFin,lingering;
    unsigned mss,window,attempts,duplicates,uploaded;
    Byte upload[CAPACITY],unacked[CAPACITY];
} Flow;
static Flow flows[MAX_FLOWS];
static struct { int self,count; unsigned short port[DOORS],listener; } doors;
/* Of each flow to a door: local port and slot, and the port it came to. */
static volatile LONG caller[MAX_FLOWS],called[MAX_FLOWS];

static unsigned word(const Byte *p) { return (unsigned)p[0]*256+p[1]; }
static uint32_t number(const Byte *p) { return (uint32_t)word(p)<<16 | word(p+2); }
static void put(Byte *p,unsigned x) { p[0]=(Byte)(x>>8); p[1]=(Byte)x; }
static void put32(Byte *p,uint32_t x) { put(p,x>>16); put(p+2,x); }
static unsigned smaller(unsigned x,unsigned y) { return x<y?x:y; }
static unsigned checksum(const Byte *p,int n,unsigned sum) {
    while (n>=2) { sum+=word(p); p+=2; n-=2; }
    if (n) sum+=(unsigned)*p<<8;
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return ~sum&65535;
}
static unsigned transport(const Byte *p,int n) {
    return checksum(p+12,n-12,(unsigned)(6+n-20));
}
static unsigned offered_mss(const Byte *p,int end) {
    unsigned size=536,seen=0;
    for (int i=40;i<end;) {
        unsigned kind=p[i++];
        if (!kind) break;
        if (kind==1) continue;
        if (i>=end) return 0;
        int length=p[i++];
        if (length<2 || i+length-2>end) return 0;
        if (kind==2) {
            if (seen++ || length!=4) return 0;
            size=smaller(MSS,word(p+i));
        }
        i+=length-2;
    }
    return size;
}
static int valid_input(int slot,const Byte *p,int n) {
    if (!p || slot<=0 || slot>=65534 || n<40 || n>MTU || p[0]!=0x45 ||
        word(p+2)!=(unsigned)n || (word(p+6)&0xbfff) || !p[8] || p[9]!=6 ||
        word(p+12)!=0x0acb || word(p+14)!=(unsigned)slot || !word(p+20) || !word(p+22) ||
        (p[32]>>4)<5 || 20+4*(p[32]>>4)>n || checksum(p,20,0) || transport(p,n)) return 0;
    return 1;
}
static int mine(const Byte *address) { return doors.self && word(address)==0x0acb && word(address+2)==(unsigned)doors.self; }
static void emit(const Key *key,uint32_t seq,uint32_t ack,unsigned flags,
                 unsigned window,const Byte *ring,unsigned count) {
    Byte p[MTU]={0};
    unsigned header=(flags&SYN)?44:40;
    if (!key->slot || count>MSS || (count && !ring)) return;
    unsigned n=header+count;
    p[0]=0x45;put(p+2,n);p[6]=0x40;p[8]=64;p[9]=6;
    memcpy(p+12,key->endpoint,4);put(p+16,0x0acb);put(p+18,(unsigned)key->slot);
    memcpy(p+20,key->endpoint+6,2);memcpy(p+22,key->endpoint+4,2);
    put32(p+24,seq);put32(p+28,ack);
    p[32]=(Byte)((header-20)<<2);p[33]=(Byte)flags;put(p+34,window);
    if (flags&SYN) { p[40]=2;p[41]=4;put(p+42,MSS); }
    if (count) {
        unsigned offset=seq&(CAPACITY-1),first=smaller(count,CAPACITY-offset);
        memcpy(p+header,ring+offset,first);
        if (count>first) memcpy(p+header+first,ring,count-first);
    }
    put(p+10,checksum(p,20,0));put(p+36,transport(p,(int)n));
    if (mine(key->endpoint)) classic_send(p,(int)n); else provider_reply(key->slot,p,(int)n);
    SecureZeroMemory(p,n);
}
static void stop(Flow *f) {
    if (!f->key.slot) return;
    InterlockedExchange(&caller[f-flows],0); /* before another program can get the port */
    if (f->socket!=INVALID_SOCKET) closesocket(f->socket);
    SecureZeroMemory(f,sizeof(*f));
}
static void reset_flow(Flow *f) {
    if (f->key.slot) {
        emit(&f->key,f->established?f->next:0,f->expected,RST|ACK,0,NULL,0);
        stop(f);
    }
}
static void transmit(Flow *f,uint32_t seq,unsigned flags,unsigned n) {
    emit(&f->key,seq,f->expected,flags|ACK,f->clientFin?0:CAPACITY-f->uploaded,f->unacked,n);
}
static unsigned room(const Flow *f) {
    unsigned limit=smaller(CAPACITY,f->window),pending=f->next-f->base;
    return pending<limit?limit-pending:0;
}
static void linger_if_done(Flow *f,DWORD now) {
    if (!f->lingering && f->ourFin && f->outputEnded && f->base==f->next) {
        f->lingering=1;f->lingerStart=now;
    }
}
static void repeat(Flow *f) {
    unsigned pending=f->next-f->base;
    if (!f->established) transmit(f,f->base,SYN,0);
    else if (pending>(unsigned)f->ourFin) {
        unsigned n=smaller(f->mss,pending-(unsigned)f->ourFin);
        transmit(f,f->base,PSH,smaller(n,f->window?f->window:1));
    } else if (f->ourFin && pending) transmit(f,f->base,FIN,0);
}
static int flush(Flow *f) {
    if (f->uploaded) {
        int result=send(f->socket,(const char *)f->upload,(int)f->uploaded,0);
        if (result==SOCKET_ERROR) return WSAGetLastError()==WSAEWOULDBLOCK;
        if (result<=0 || (unsigned)result>f->uploaded) return 0;
        f->uploaded-=(unsigned)result;
        if (f->uploaded) memmove(f->upload,f->upload+result,f->uploaded);
    }
    if (f->clientFin && !f->outputEnded && !f->uploaded) {
        if (shutdown(f->socket,SD_SEND)==SOCKET_ERROR) return 0;
        f->outputEnded=1;
    }
    return 1;
}
static int download(Flow *f,DWORD now) {
    for (int count=0;count<8 && f->key.slot && !f->ourFin && room(f);count++) {
        unsigned offset=f->next&(CAPACITY-1);
        unsigned capacity=smaller(smaller(f->mss,room(f)),CAPACITY-offset);
        int n=recv(f->socket,(char *)f->unacked+offset,(int)capacity,0);
        if (n==SOCKET_ERROR) return WSAGetLastError()==WSAEWOULDBLOCK;
        if (n<0 || (unsigned)n>capacity) return 0;
        f->last=now;
        if (f->next==f->base) f->due=now+900;
        uint32_t seq=f->next;
        if (!n) { f->ourFin=1; f->next++; transmit(f,seq,FIN,0); }
        else { f->next+=(unsigned)n; transmit(f,seq,PSH,(unsigned)n); }
    }
    return 1;
}
static void segment(Flow *f,const Byte *p,unsigned start,unsigned n,DWORD now) {
    uint32_t seq=number(p+24),ack=number(p+28);
    unsigned flags=p[33],window=word(p+34);
    if (flags&RST) {
        if (seq==f->expected) stop(f);
        else if (f->established) transmit(f,f->next,0,0);
        return;
    }
    if (!f->connected) return;
    if (flags&SYN) {
        if (!f->established && seq==f->first) transmit(f,f->base,SYN,0);
        else if (f->established) transmit(f,f->next,0,0);
        return;
    }
    if (!(flags&ACK)) return;
    /* The outstanding data and the accepted segment are both much smaller
     * than half the sequence space. Unsigned differences also handle wrap. */
    unsigned length=n-start,skip=f->expected-seq;
    int fin=!!(flags&FIN);
    if (skip>length || ack-f->base>f->next-f->base) {
        if (f->established) transmit(f,f->next,0,0);
        return;
    }
    if (!f->established) {
        if (ack!=f->next || seq!=f->expected) return;
        f->established=1;
    }
    if (ack!=f->base) {
        f->base=ack;f->attempts=f->duplicates=0;
        f->last=now;f->due=now+900;
    } else if (!length && !fin && f->base!=f->next && window==f->window && ++f->duplicates==3) {
        repeat(f);
    }
    if (!window && !f->probe) f->probe=now+3000;
    if (window) f->probe=0;
    f->window=window;
    if (length || fin) {
        if (!f->clientFin) {
            unsigned count=smaller(length-skip,CAPACITY-f->uploaded);
            memcpy(f->upload+f->uploaded,p+start+skip,count);
            f->uploaded+=count;f->expected+=count;
            if (fin && count==length-skip) { f->clientFin=1;f->expected++; }
            if (count || f->clientFin) f->last=now;
            if (!flush(f)) { reset_flow(f); return; }
        }
        transmit(f,f->next,0,0);
    }
    linger_if_done(f,now);
}

/* select() with a zero timeout is available in XP. Winsock indicates a
 * refused connect in the exception set. Always confirm SO_ERROR as well. */
static int connected(Flow *f,int immediate,DWORD now) {
    if (!immediate) {
        fd_set writes,errors;
        FD_ZERO(&writes);FD_ZERO(&errors);
        FD_SET(f->socket,&writes);FD_SET(f->socket,&errors);
        struct timeval zero={0,0};
        int r=select(0,NULL,&writes,&errors,&zero);
        if (r==SOCKET_ERROR || errors.fd_count) return 0;
        if (!r || !writes.fd_count) return 1;
    }
    int error=0,length=sizeof(error);
    struct sockaddr_in local={0};
    int localSize=sizeof(local);
    if (getsockopt(f->socket,SOL_SOCKET,SO_ERROR,(char *)&error,&length) || error ||
            getsockname(f->socket,(struct sockaddr *)&local,&localSize) || localSize!=(int)sizeof(local) ||
            local.sin_family!=AF_INET || !memcmp(&local.sin_addr,f->key.endpoint,4) ||
            (!mine(f->key.endpoint) && !provider_open(f->key.endpoint))) return 0;
    f->connected=1;
    f->next++;f->due=now+900;
    transmit(f,f->base,SYN,0);
    return 1;
}
static int dial(Flow *f,DWORD now) {
    if (!classic_random((Byte *)&f->base,sizeof(f->base))) return 0;
    f->next=f->base;
    f->socket=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if (f->socket==INVALID_SOCKET) return 0;
    u_long nonblocking=1;
    BOOL on=TRUE;
    if (ioctlsocket(f->socket,FIONBIO,&nonblocking) ||
        setsockopt(f->socket,IPPROTO_TCP,TCP_NODELAY,(const char *)&on,sizeof(on))) return 0;
    struct sockaddr_in dest={0};
    dest.sin_family=AF_INET;
    memcpy(&dest.sin_addr,f->key.endpoint,4);
    memcpy(&dest.sin_port,f->key.endpoint+6,2);
    if (mine(f->key.endpoint)) {
        struct sockaddr_in from={0};
        int size=sizeof(from);
        from.sin_family=AF_INET;
        from.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        if (bind(f->socket,(struct sockaddr *)&from,sizeof(from)) || getsockname(f->socket,(struct sockaddr *)&from,&size)) return 0;
        InterlockedExchange(&called[f-flows],(LONG)word(f->key.endpoint+6));
        InterlockedExchange(&caller[f-flows],(LONG)((unsigned)ntohs(from.sin_port)<<16|(unsigned)f->key.slot));
        dest.sin_addr=from.sin_addr;
        dest.sin_port=htons(doors.listener);
    }
    if (!connect(f->socket,(const struct sockaddr *)&dest,sizeof(dest))) return connected(f,1,now);
    int error=WSAGetLastError();
    return error==WSAEWOULDBLOCK || error==WSAEINPROGRESS;
}
static int come(int slot,const Byte *p,int n) {
    Key key;
    key.slot=slot;
    memcpy(key.endpoint,p+16,8);
    Flow *available=NULL;
    DWORD now=GetTickCount();
    unsigned start=20+4*(p[32]>>4),flags=p[33];
    for (int i=0;i<MAX_FLOWS;i++) {
        Flow *f=&flows[i];
        if (!f->key.slot) { if (!available) available=f; continue; }
        if (f->key.slot==slot && !memcmp(f->key.endpoint,key.endpoint,8)) {
            segment(f,p,start,(unsigned)n,now);
            return 1;
        }
    }
    if (flags&RST) return 0;
    if ((flags&(SYN|ACK|FIN))==SYN && available) {
        unsigned mss=offered_mss(p,(int)start);
        if (mss<64) return 0;
        Flow *f=available;
        f->key=key;
        f->last=now;f->mss=mss;
        f->first=number(p+24);f->expected=f->first+1;
        f->socket=INVALID_SOCKET;
        if (!dial(f,now)) reset_flow(f);
    } else if (flags&ACK) emit(&key,number(p+28),0,RST,0,NULL,0);
    else emit(&key,0,number(p+24)+(unsigned)n-start+!!(flags&SYN)+!!(flags&FIN),RST|ACK,0,NULL,0);
    return 1;
}
int provider_tcp_send(int slot,const Byte *p,int n) {
    return valid_input(slot,p,n) && !mine(p+16) && provider_open(p+16) && come(slot,p,n);
}
int provider_door_send(int slot,const Byte *p,int n) {
    return valid_input(slot,p,n) && provider_door(p) && come(slot,p,n);
}
int provider_door(const Byte *p) {
    if (!mine(p+16)) return 0;
    for (int i=0;i<doors.count;i++) if (word(p+22)==doors.port[i]) return 1;
    return 0;
}
int provider_serving(void) { return doors.count>0; }
void provider_doors(int self,const unsigned short *ports,int count,unsigned short listener) {
    Byte p[24]={0};
    int moved=self!=doors.self || listener!=doors.listener;
    for (int i=0;moved && i<MAX_FLOWS;i++) if (flows[i].key.slot && mine(flows[i].key.endpoint)) stop(&flows[i]);
    doors.self=self;doors.count=count;doors.listener=listener;
    if (count) memcpy(doors.port,ports,(size_t)count*sizeof(*ports));
    for (int i=0;i<MAX_FLOWS;i++) if (flows[i].key.slot && mine(flows[i].key.endpoint)) {
        memcpy(p+16,flows[i].key.endpoint,4);memcpy(p+22,flows[i].key.endpoint+6,2);
        if (!provider_door(p)) reset_flow(&flows[i]);
    }
}
int provider_who(unsigned short source,int *slot,int *port) {
    for (int i=0;source && i<MAX_FLOWS;i++) {
        unsigned now=(unsigned)InterlockedCompareExchange(&caller[i],0,0);
        if (now>>16!=source) continue;
        *slot=(int)(now&65535);*port=(int)InterlockedCompareExchange(&called[i],0,0);
        return (unsigned)InterlockedCompareExchange(&caller[i],0,0)==now;
    }
    return 0;
}
static void service(Flow *f,DWORD now) {
    if (f->lingering) {
        if (now-f->lingerStart>=5000) stop(f);
        return;
    }
    DWORD timeout=!f->connected?10000:!f->established?25000:
        f->clientFin || f->ourFin?60000:180000;
    if (f->established && mine(f->key.endpoint)) timeout=f->clientFin || f->ourFin?300000:7200000; /* a terminal may rest for long */
    if (now-f->last>timeout) { reset_flow(f); return; }
    if (!f->connected) {
        if (!connected(f,0,now)) reset_flow(f);
        return;
    }
    if (f->established) {
        unsigned queued=f->uploaded;
        if (queued && !flush(f)) { reset_flow(f); return; }
        if (queued!=f->uploaded) transmit(f,f->next,0,0);
        if (!download(f,now)) { reset_flow(f);return; }
        linger_if_done(f,now);
    }
    if (f->established && !f->window) {
        if ((int32_t)(now-f->probe)>=0) {
            if (f->base==f->next) transmit(f,f->next-1,0,0);
            else repeat(f);
            f->probe=now+3000;
        }
    } else if (f->base!=f->next && (int32_t)(now-f->due)>=0) {
        if (++f->attempts>7) { reset_flow(f);return; }
        repeat(f);
        f->due=now+smaller(8000,900u<<f->attempts);
    }
}
void provider_tcp_tick(void) {
    DWORD now=GetTickCount();
    for (int i=0;i<MAX_FLOWS;i++) if (flows[i].key.slot) service(&flows[i],now);
}
void provider_tcp_drop(int slot) {
    if (slot<=0 || slot>=65534) return;
    for (int i=0;i<MAX_FLOWS;i++) if (flows[i].key.slot==slot) stop(&flows[i]);
}
void provider_tcp_sweep(int lan) {
    for (int i=0;i<MAX_FLOWS;i++) if (flows[i].key.slot && !mine(flows[i].key.endpoint) && provider_private(flows[i].key.endpoint)==lan) stop(&flows[i]);
}
int provider_tcp_selftest(void) {
    /* Pure parsing test. No dialer, system clock, provider callbacks or live state. */
    Byte p[44]={0x45,0,0,44,0,0,0x40,0,64,6,0,0,10,203,0,7,192,0,2,2,0xfa,1,1,187};
    p[32]=0x60;p[33]=SYN;p[40]=2;p[41]=4;put(p+42,1460);
    put(p+10,checksum(p,20,0));put(p+36,transport(p,44));
    if (!valid_input(7,p,44) || valid_input(8,p,44) || offered_mss(p,44)!=MSS) return 0;
    p[41]=5;
    return !offered_mss(p,44) && !valid_input(7,p,44);
}
