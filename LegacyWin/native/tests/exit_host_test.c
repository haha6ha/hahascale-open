/* Simulated clock, relay, directory and upstream. Only cJSON is linked from
 * the dependency archive. No Winsock, device, route, credential or real TLS. */
#include "../classic.h"
#include <stdio.h>
#include <stdlib.h>
static DWORD tick;
static FILETIME utc;
static DWORD elapsed(void) { return tick; }
static void wall(FILETIME *out) { *out=utc; }
#define GetTickCount elapsed
#define GetSystemTimeAsFileTime wall
#include "../exit_host.c"
#include "../exit_client.c"

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"exit host test failed at %d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define A "111111111111111111111111"
#define B "222222222222222222222222"
#define C "333333333333333333333333"
#define GRANT "{\"ip\":\"10.203.0.2\",\"shareId\":\"" C "\",\"version\":"
#define ENTRY GRANT "1,\"accessUntil\":null}"
#define CLIENTS(x) "{\"exits\":[],\"clients\":[" x "]}"
#define EMPTY CLIENTS("")
static ClassicDevice devices[8];
static const char *response;
static int sent,length,sends,closes,drops,lastDrop,answer,refuse;
static Byte frame[1328], up[1280], down[1280], scratch[1280];
static int randomNext;
static void year(int y) {
    SYSTEMTIME st={0};
    st.wYear=(WORD)y;st.wMonth=1;st.wDay=1;
    CHECK(SystemTimeToFileTime(&st,&utc));
}
int classic_random(Byte *buf,int n) {
    memset(buf,++randomNext,n);
    return 1;
}
cJSON *wire_api(const char *path,const char *post) {
    CHECK(!post);
    if (!strcmp(path,"tunnel/exit-peers?deviceId=" B))
        return cJSON_Parse("{\"clients\":[],\"exits\":[{\"ip\":\"10.203.0.1\",\"shareId\":\"" C "\",\"version\":1,\"accessUntil\":null}]}");
    CHECK(!strcmp(path,"tunnel/exit-peers?deviceId=" A));
    return response ? cJSON_Parse(response) : NULL;
}
void classic_exit(const Byte *p,int n) {
    CHECK(n>=48 && n<=1328);
    memcpy(frame,p,n);
    length=n;
    sent++;
}
void provider_close(void) { closes++; }
void provider_drop(int slot) { lastDrop=slot;drops++; }
int provider_send(int slot,const Byte *p,int n) {
    CHECK(slot==2 && inner_valid(p,n,slot,1));
    sends++;
    if (refuse) return 0;
    if (answer) exit_host_reply(slot,down,n);
    return 1;
}
static void packet(Byte *p,int n,int tcp,int outgoing,unsigned remote,int port) {
    memset(p,0,n);
    p[0]=0x45;put(p+2,n);p[6]=0x40;p[8]=64;p[9]=tcp?6:17;
    Byte *local=p+(outgoing?12:16), *public=p+(outgoing?16:12);
    put(local,0x0acb);put(local+2,2);put(public,remote>>16);put(public+2,remote);
    put(p+10,checksum(p,20,0));
    put(p+20,outgoing?33333:port);put(p+22,outgoing?port:33333);
    if (tcp) { p[32]=0x50;p[33]=outgoing?2:18; }
    else put(p+24,n-20);
    unsigned check=checksum(p+12,n-12,n-20+p[9]);
    put(p+(tcp?36:26),!tcp && !check?65535:check);
}
static void start(int guest) {
    exit_host_close();exit_client_close();
    sent=length=sends=closes=drops=answer=refuse=0;
    tick=0xffffff00;year(2030);
    memset(devices,0,sizeof(devices));
    for (int i=0;i<8;i++) {
        devices[i].slot=i+1;devices[i].online=1;
        memset(devices[i].id,'1'+i,24);
    }
    response=guest?CLIENTS(ENTRY):EMPTY;
    CHECK(exit_host_open(1,A));
    CHECK(exit_host_refresh(devices,guest?1:8));
    CHECK(!exit_host_count() && !sent && !sends);
}
static void relay_consumer(int guest) {
    start(guest);
    ClassicDevice clientRows[]={devices[0],devices[1]};
    clientRows[0].shared=clientRows[0].exitNode=guest;
    CHECK(exit_client_open(2,B) && exit_client_refresh(clientRows,2));
    exit_client_discover();exit_client_tick();
    CHECK(kind(frame,length,1)==HX_FIND);
    exit_host_receive(frame,length);
    CHECK(kind(frame,length,2)==HX_OFFER && !exit_host_count());
    CHECK(!exit_client_receive(frame,length,scratch) && exit_client_offered(1,A));
    CHECK(exit_client_select(1,A));exit_client_tick();
    CHECK(kind(frame,length,1)==HX_HELLO);
    exit_host_receive(frame,length);
    CHECK(kind(frame,length,2)==HX_READY && exit_host_count()==1);
    CHECK(!exit_client_receive(frame,length,scratch) && exit_client_state()==LEASE_READY);
    for (int tcp=0;tcp<=1;tcp++) {
        int n=tcp?41:1280;
        packet(up,n,tcp,1,0x08080808,443);packet(down,n,tcp,0,0x08080808,443);
        int before=sent;
        exit_host_reply(2,down,n);
        CHECK(sent==before && exit_client_send(up,n));
        CHECK(kind(frame,length,1)==HX_UP);
        answer=tcp;
        exit_host_receive(frame,length);
        if (!tcp) exit_host_reply(2,down,n);
        CHECK(kind(frame,length,2)==HX_DOWN && sends==tcp+1);
        CHECK(exit_client_receive(frame,length,scratch)==n && !memcmp(scratch,down,n));
        exit_host_reply(3,down,n);exit_host_reply(2,up,n);
        packet(down,n,tcp,0,0x08080808,444);exit_host_reply(2,down,n);
        CHECK(sent==before+2);
    }
    tick+=4000;exit_client_tick();exit_host_receive(frame,length);
    CHECK(kind(frame,length,2)==HX_READY && !drops);
    CHECK(exit_host_refresh(devices,guest?1:8) && exit_host_count()==1 && !drops);
    exit_host_close();
    CHECK(closes==1 && !exit_host_count());
}
static int submit(int slot,int type,int nonce,const Byte *p,int n) {
    int before=sent;
    Byte token[16]={0}, wire[1328];
    token[8]=(Byte)nonce;
    int len=wrap(wire,slot,1,type,token,p,n);
    CHECK(len);
    exit_host_receive(wire,len);
    if (sent==before) return 0;
    CHECK(before+1==sent && !memcmp(frame+32,token,16));
    return kind(frame,length,slot);
}
static void validation(void) {
    start(0);
    packet(up,33,0,1,0x08080808,53);packet(down,33,0,0,0x08080808,53);
    CHECK(!submit(2,HX_UP,1,up,33) && !sends);
    CHECK(!submit(9,HX_FIND,1,NULL,0) && !submit(9,HX_HELLO,1,NULL,0));
    CHECK(submit(2,HX_HELLO,1,NULL,0)==HX_READY && exit_host_count()==1);
    CHECK(!submit(2,HX_UP,2,up,33) && !submit(3,HX_UP,1,up,33));
    CHECK(!submit(2,HX_UP,1,down,33) && !submit(2,HX_DOWN,1,up,33));
    up[32]^=1;
    CHECK(!submit(2,HX_UP,1,up,33));
    packet(up,33,0,1,0xc0a80001,53);
    CHECK(!submit(2,HX_UP,1,up,33) && !sends);
    packet(up,33,0,1,0x08080808,53);
    Byte broken[1328],token[16]={0};token[8]=1;
    int len=wrap(broken,2,1,HX_UP,token,up,33);
    broken[26]=broken[27]=0;
    exit_host_receive(broken,len);exit_host_receive(NULL,0);exit_host_receive(broken,32);
    CHECK(!sends && sent==1);
    refuse=1;CHECK(!submit(2,HX_UP,1,up,33) && sends==1);
    exit_host_reply(2,down,33);CHECK(sent==1);
    refuse=0;CHECK(!submit(2,HX_UP,1,up,33) && sends==2);
    CHECK(submit(2,HX_HELLO,2,NULL,0)==HX_READY && lastDrop==2 && drops==1);
    exit_host_reply(2,down,33);
    CHECK(!submit(2,HX_UP,1,up,33) && sends==2 && sent==2);
    for (int slot=3;slot<=5;slot++) CHECK(submit(slot,HX_HELLO,1,NULL,0)==HX_READY);
    CHECK(!submit(6,HX_HELLO,1,NULL,0) && exit_host_count()==4);
    tick+=19999;exit_host_tick();CHECK(exit_host_count()==4);
    tick++;exit_host_tick();CHECK(!exit_host_count() && drops==5);
    CHECK(submit(6,HX_HELLO,1,NULL,0)==HX_READY);
    tick+=90000;exit_host_tick();CHECK(!submit(6,HX_FIND,1,NULL,0) && drops==6);
}
static void grants_and_expiry(void) {
    const char *changes[]={ EMPTY, CLIENTS(GRANT "2,\"accessUntil\":null}"),
        "{\"exits\":[" ENTRY "],\"clients\":[]}",
        CLIENTS(GRANT "1,\"accessUntil\":\"2031-01-01T00:00:00.000Z\"}") };
    for (unsigned i=0;i<sizeof(changes)/sizeof(*changes);i++) {
        start(1);CHECK(submit(2,HX_HELLO,1,NULL,0)==HX_READY);
        response=changes[i];CHECK(exit_host_refresh(devices,1));
        CHECK(drops==1 && lastDrop==2 && !exit_host_count());
    }
    const char *bad[]={NULL,"{}","{\"clients\":[]}",CLIENTS(ENTRY "," ENTRY),
        CLIENTS(GRANT "1}"), CLIENTS(GRANT "0,\"accessUntil\":null}"),
        CLIENTS(GRANT "1,\"accessUntil\":\"2031-02-29T00:00:00Z\"}")};
    for (unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++) {
        start(1);CHECK(submit(2,HX_HELLO,1,NULL,0)==HX_READY);
        response=bad[i];CHECK(!exit_host_refresh(devices,1) && closes==1 && !exit_host_count());
        CHECK(!submit(2,HX_HELLO,1,NULL,0));
    }
    start(1);response=changes[3];CHECK(exit_host_refresh(devices,1));
    CHECK(submit(2,HX_HELLO,1,NULL,0)==HX_READY);
    year(2031);exit_host_tick();
    CHECK(!exit_host_count() && drops==1 && !submit(2,HX_FIND,1,NULL,0));
    start(0);CHECK(submit(2,HX_HELLO,1,NULL,0)==HX_READY);
    strcpy(devices[1].id,C);CHECK(exit_host_refresh(devices,2) && drops==1 && !exit_host_count());
    devices[1].shared=devices[1].exitNode=1;
    CHECK(exit_host_refresh(devices,2) && !submit(2,HX_HELLO,1,NULL,0));
    strcpy(devices[0].id,B);CHECK(!exit_host_refresh(devices,2) && closes==1);
}
int main(void) {
    CHECK(exit_host_selftest() && !exit_host_open(65534,A) && !exit_host_open(1,"bad"));
    relay_consumer(0);relay_consumer(1);validation();grants_and_expiry();
    exit_host_close();exit_client_close();
    return 0;
}
