/* Standalone fixture. Time, authenticated directory and WSS are simulated.
 * This executable does not link the production network implementation. */
#include "../classic.h"
#include <stdio.h>
#include <stdlib.h>
static DWORD tick;
static FILETIME utc;
static DWORD elapsed(void) { return tick; }
static void wall(FILETIME *out) { *out=utc; }
#define GetTickCount elapsed
#define GetSystemTimeAsFileTime wall
#include "../exit_client.c"

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"exit test failed at line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define SELF "111111111111111111111111"
#define PEER "222222222222222222222222"
#define GUEST "333333333333333333333333"
#define SHARE "444444444444444444444444"
#define AUTH "\"ip\":\"10.203.0.3\",\"shareId\":\"" SHARE "\",\"version\":"
#define ENTRY "{" AUTH "1,\"accessUntil\":null}"
#define GRANTED "{\"clients\":[],\"exits\":[" ENTRY "]}"
static ClassicDevice rows[3];
static unsigned randomNo;
static int calls, countSent, sentLen, noRandom;
static const char *directory;
static Byte sent[1328], output[1280];
static void set_time(int year) {
    SYSTEMTIME st={0};
    st.wYear=(WORD)year;st.wMonth=1;st.wDay=1;
    CHECK(SystemTimeToFileTime(&st,&utc));
}
int classic_random(Byte *buf, int n) {
    CHECK(n==16);
    if (noRandom) return 0;
    memset(buf,(int)++randomNo,n);
    return 1;
}
void classic_exit(const Byte *p,int n) {
    CHECK(n>=48 && n<=1328);
    memcpy(sent,p,n);
    sentLen=n;
    countSent++;
}
cJSON *wire_api(const char *path,const char *post) {
    CHECK(!post && !strcmp(path,"tunnel/exit-peers?deviceId=" SELF));
    calls++;
    return directory?cJSON_Parse(directory):NULL;
}
static void init(int shared) {
    memset(rows,0,sizeof(rows));
    for (int i=0;i<3;i++) { rows[i].slot=i+1; rows[i].online=1; }
    strcpy(rows[0].id,SELF);strcpy(rows[1].id,PEER);strcpy(rows[2].id,GUEST);
    rows[2].shared=rows[2].exitNode=1;
    rows[1].online=!shared;
    rows[2].online=shared;
    tick=0xffffff00;
    set_time(2030);
    directory=GRANTED;
    calls=countSent=sentLen=noRandom=0;
    CHECK(exit_client_open(1,SELF));
    CHECK(exit_client_refresh(rows,3));
    CHECK(calls==shared);
    exit_client_tick();
    CHECK(!countSent && !exit_client_searching());
}
static void offer(int slot) {
    Byte reply[1328], fake[16]={0};
    const char *id=slot==2?PEER:GUEST;
    exit_client_discover();
    CHECK(exit_client_searching());
    exit_client_tick();
    CHECK(kind(sent,sentLen,slot)==HX_FIND);
    int n=wrap(reply,slot,1,HX_OFFER,fake,NULL,0);
    CHECK(exit_client_receive(reply,n,output)==0 && !exit_client_offered(slot,id));
    n=wrap(reply,slot==2?3:2,1,HX_OFFER,sent+32,NULL,0);
    CHECK(exit_client_receive(reply,n,output)==0 && !exit_client_offered(slot,id));
    n=wrap(reply,slot,1,HX_OFFER,sent+32,NULL,0);
    CHECK(exit_client_receive(reply,n,output)==0 && exit_client_offered(slot,id));
    CHECK(!exit_client_offered(slot,SHARE));
    CHECK(!exit_client_searching());
}
static void hello(int slot,Byte *reply) {
    CHECK(exit_client_select(slot,slot==2?PEER:GUEST));
    CHECK(exit_client_target()==slot && exit_client_state()==LEASE_WAIT);
    exit_client_tick();
    CHECK(kind(sent,sentLen,slot)==HX_HELLO);
    Byte nonce[16];memcpy(nonce,sent+32,16);
    nonce[9]^=1;
    int n=wrap(reply,slot,1,HX_READY,nonce,NULL,0);
    CHECK(!exit_client_receive(reply,n,output) && exit_client_state()==LEASE_WAIT);
    n=wrap(reply,slot==2?3:2,1,HX_READY,sent+32,NULL,0);
    CHECK(!exit_client_receive(reply,n,output) && exit_client_state()==LEASE_WAIT);
    n=wrap(reply,slot,1,HX_READY,sent+32,NULL,0);
    CHECK(!exit_client_receive(reply,n,output) && exit_client_state()==LEASE_READY);
}
static void packet(Byte *p,int len,int up,int tcp,unsigned remote,unsigned port) {
    memset(p,0,len);
    p[0]=0x45;put(p+2,len);p[6]=0x40;p[8]=64;p[9]=tcp?6:17;
    Byte *self=p+(up?12:16), *peer=p+(up?16:12);
    put(self,0x0acb);put(self+2,1);
    put(peer,remote>>16);put(peer+2,remote);
    put(p+10,checksum(p,20,0));
    put(p+20,up?48000:port);put(p+22,up?port:48000);
    if (tcp) {p[32]=0x50;p[33]=up?2:18;put(p+34,8192);}
    else put(p+24,len-20);
    unsigned sum=checksum(p+12,len-12,p[9]+len-20);
    put(p+(tcp?36:26),!tcp && !sum?65535:sum);
}
static void print_hex(const Byte *p,int len) {
    for (int i=0;i<len;i++) printf("%02x",(unsigned)p[i]);
    putchar('\n');
}
static void vectors(void) {
    Byte frame[1328],p[1280],token[16];
    for(int i=0;i<16;i++) token[i]=(Byte)i;
    for(int type=HX_FIND;type<=HX_READY;type++) {
        int from=(type&1)?1:2;
        int n=wrap(frame,from,3-from,type,token,NULL,0);
        CHECK(kind(frame,n,3-from)==type);
        print_hex(frame,n);
    }
    for(int tcp=0;tcp<=1;tcp++) for(int up=1;up>=0;up--) {
        int len=tcp?40:33;
        packet(p,len,up,tcp,0x08080808,443);
        CHECK(inner_valid(p,len,1,up));
        int n=wrap(frame,up?1:2,up?2:1,up?HX_UP:HX_DOWN,token,p,len);
        print_hex(frame,n);
    }
}
static void traffic(int slot) {
    init(slot==3);
    Byte reply[1328], req[1328], down[1328], token[16];
    offer(slot);
    packet(req,32,1,0,0x08080808,53);
    CHECK(!exit_client_send(req,32));
    hello(slot,reply);
    memcpy(token,reply+32,16);
    for(int tcp=0;tcp<=1;tcp++) {
        int len=tcp?40:33;
        packet(req,len,1,tcp,0x08080808,443);
        packet(down,len,0,tcp,0x08080808,443);
        int n=wrap(reply,slot,1,HX_DOWN,token,down,len);
        CHECK(!exit_client_receive(reply,n,output));
        CHECK(!exit_client_send(down,len));
        CHECK(exit_client_send(req,len) && kind(sent,sentLen,slot)==HX_UP);
        CHECK(!memcmp(sent+48,req,len) && !memcmp(sent+32,token,16));
        CHECK(exit_client_receive(reply,n,output)==len && !memcmp(output,down,len));
        reply[26]=reply[27]=0;
        CHECK(!exit_client_receive(reply,n,output));
        reply[32]^=1;
        CHECK(!exit_client_receive(reply,n,output));
        token[4]^=1;
        n=wrap(reply,slot,1,HX_DOWN,token,down,len);
        CHECK(!exit_client_receive(reply,n,output));
        token[4]^=1;
        n=wrap(reply,slot,1,HX_UP,token,down,len);
        CHECK(!exit_client_receive(reply,n,output));
        n=wrap(reply,slot,1,HX_DOWN,token,req,len);
        CHECK(!exit_client_receive(reply,n,output));
        n=wrap(reply,slot==2?3:2,1,HX_DOWN,token,down,len);
        CHECK(!exit_client_receive(reply,n,output));
        packet(down,len,0,tcp,0x08080808,444);
        n=wrap(reply,slot,1,HX_DOWN,token,down,len);
        CHECK(!exit_client_receive(reply,n,output));
        req[len-1]^=1;
        CHECK(!exit_client_send(req,len));
    }
    static const unsigned denied[]={0,0x0a000001,0x7f000001,0xc0a80101,0xac100001,0xac1f0001,0x64400001,
        0x647fffff,0xa9fea9fe,0xc6120001,0xc6130001,0xc0000001,0xc0000201,0xc0586301,0xc6336401,
        0xcb007101,0xa83f8110,0xe0000001,0xffffffff};
    for (unsigned i=0;i<sizeof(denied)/sizeof(*denied);i++) {
        packet(req,36,1,0,denied[i],53);
        CHECK(!exit_client_send(req,36));
    }
    packet(req,1281,1,0,0x08080808,53);
    CHECK(!exit_client_send(req,1281));
    packet(req,1280,1,0,0x08080808,53);
    CHECK(exit_client_send(req,1280) && sentLen==1328);
    put(req+6,0x2000);put(req+10,0);put(req+10,checksum(req,20,0));
    CHECK(!exit_client_send(req,1280));
    CHECK(exit_client_receive(req,1280,output)==-1);
    CHECK(exit_client_select(0,NULL) && exit_client_state()==LEASE_NONE);
    packet(req,32,1,0,0x08080808,53);
    CHECK(!exit_client_send(req,32));
    exit_client_close();
    CHECK(!exit_client_target() && !exit_client_offered(slot,rows[slot-1].id));
}
static void timing(void) {
    Byte reply[1328], old[16], p[40];
    init(0);
    offer(2);
    tick+=30000;
    CHECK(!exit_client_select(2,PEER));
    offer(2);
    CHECK(!exit_client_select(2,GUEST));
    CHECK(exit_client_select(2,PEER));
    exit_client_tick(); tick+=6000;
    CHECK(exit_client_state()==LEASE_PAUSED);
    exit_client_tick();
    CHECK(kind(sent,sentLen,2)==HX_HELLO);
    CHECK(exit_client_select(0,NULL));
    offer(2);hello(2,reply);
    memcpy(old,reply+32,16);
    tick+=3999;
    int n=countSent;
    exit_client_tick(); CHECK(countSent==n);
    tick++;
    exit_client_tick(); CHECK(countSent==n+1 && kind(sent,48,2)==HX_HELLO);
    CHECK(!exit_client_receive(reply,48,output)); /* renewed */
    tick+=11000;
    CHECK(!exit_client_receive(reply,48,output)); /* duplicate must not renew */
    tick+=1000;
    CHECK(exit_client_state()==LEASE_PAUSED);
    exit_client_tick();
    CHECK(memcmp(old,sent+32,16));
    CHECK(!exit_client_receive(reply,48,output) && exit_client_state()==LEASE_PAUSED);
    wrap(reply,2,1,HX_READY,sent+32,NULL,0);
    CHECK(!exit_client_receive(reply,48,output) && exit_client_state()==LEASE_READY);
    for(int tcp=0;tcp<=1;tcp++) {
        DWORD now=12345, ttl=tcp?300000:35000;
        packet(p,40,1,tcp,0x08080808,53);
        CHECK(flow(p,1,now));
        packet(p,40,0,tcp,0x08080808,53);
        CHECK(!flow(p,0,now+ttl+1));
    }
    tick+=90000; exit_client_tick();
    CHECK(exit_client_state()==LEASE_FAILED && exit_client_target()==2);
    init(0);offer(2);noRandom=1;
    CHECK(!exit_client_select(2,PEER) && exit_client_state()==LEASE_FAILED);
    init(0);offer(2);hello(2,reply);
    strcpy(rows[1].id,SHARE);
    CHECK(exit_client_refresh(rows,3) && exit_client_state()==LEASE_FAILED);
    init(0);offer(2);hello(2,reply);
    strcpy(rows[0].id,GUEST);
    CHECK(!exit_client_refresh(rows,3) && exit_client_state()==LEASE_FAILED);
}
static void authorization(void) {
    Byte reply[1328];
    const char *bad[]={NULL,"{}","{\"clients\":[],\"exits\":[" ENTRY "," ENTRY "]}",
        "{\"clients\":[],\"exits\":[{" AUTH "0,\"accessUntil\":null}]}",
        "{\"clients\":[],\"exits\":[{" AUTH "1,\"accessUntil\":\"2030-02-30T00:00:00.000Z\"}]}",
        "{\"clients\":[],\"exits\":[{" AUTH "1}]}",
        "{\"clients\":[],\"exits\":[{" AUTH "2,\"accessUntil\":null}]}",
        "{\"clients\":[" ENTRY "],\"exits\":[]}"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++) {
        init(1);offer(3);hello(3,reply);
        directory=bad[i];exit_client_refresh(rows,3);
        int state=bad[i]?LEASE_FAILED:LEASE_RECHECK;
        CHECK(exit_client_state()==state && exit_client_target()==3 && !exit_client_offered(3,GUEST));
        CHECK(!exit_client_receive(reply,48,output) && exit_client_state()==state);
    }
    init(1);offer(3);hello(3,reply);
    rows[2].exitNode=0;
    CHECK(exit_client_refresh(rows,3) && exit_client_state()==LEASE_FAILED);
    init(1);
    directory="{\"clients\":[],\"exits\":[{" AUTH "1,\"accessUntil\":\"2031-01-01T00:00:00.000Z\"}]}";
    CHECK(exit_client_refresh(rows,3));
    offer(3);hello(3,reply);
    set_time(2031);
    CHECK(exit_client_state()==LEASE_FAILED && !exit_client_offered(3,GUEST));
    init(1);offer(3);hello(3,reply);
    rows[2].online=0;
    CHECK(exit_client_refresh(rows,3) && exit_client_state()==LEASE_RECHECK);
}
static void reconnect(int slot) {
    Byte old[1328],reply[1328];
    ExitSelection choice;
    init(slot==3);offer(slot);hello(slot,old);
    exit_client_remember(&choice);
    CHECK(choice.slot==slot && choice.shared==(slot==3));
    exit_client_close();
    CHECK(exit_client_open(1,SELF));
    exit_client_restore(&choice);
    CHECK(exit_client_state()==LEASE_RECHECK && exit_client_target()==slot);
    int before=countSent;
    exit_client_tick();
    CHECK(countSent==before && !exit_client_receive(old,48,output));
    rows[slot-1].online=0;
    CHECK(exit_client_refresh(rows,3) && exit_client_state()==LEASE_RECHECK);
    rows[slot-1].online=1;
    CHECK(exit_client_refresh(rows,3) && exit_client_state()==LEASE_WAIT);
    exit_client_tick();
    CHECK(countSent==before+1 && kind(sent,sentLen,slot)==HX_HELLO && memcmp(sent+32,old+32,16));
    CHECK(!exit_client_receive(old,48,output) && exit_client_state()==LEASE_WAIT);
    int n=wrap(reply,slot,1,HX_READY,sent+32,NULL,0);
    CHECK(!exit_client_receive(reply,n,output) && exit_client_state()==LEASE_READY);
    CHECK(exit_client_open(1,SELF));
    exit_client_restore(&choice);
    if (slot==3) directory="{\"clients\":[],\"exits\":[{" AUTH "2,\"accessUntil\":null}]}";
    else strcpy(rows[1].id,SHARE);
    CHECK(exit_client_refresh(rows,3) && exit_client_state()==LEASE_FAILED);
    exit_client_remember(&choice);
    CHECK(!choice.slot);
    CHECK(exit_client_select(0,NULL));
    exit_client_remember(&choice);
    CHECK(!choice.slot);
}
int main(void) {
    CHECK(exit_client_selftest());
    CHECK(!exit_client_open(65534,SELF) && !exit_client_open(1,"bad"));
    vectors();traffic(2);traffic(3);timing();authorization();reconnect(2);reconnect(3);exit_client_close();
    return 0;
}
