/* Keys, rules and tunnels of the other devices. See secure.h. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function" /* only the codec is needed */
#include "exit_wire.h"
#pragma GCC diagnostic pop
#include "secure.h"

enum { RELAY=0x10, PEER=1, PEERS=1024, KNOWN=2048, FLOWS=2048 };
enum { GRANT=30, GONE=31, GRANT_HEAD=58 };
enum { TCP_MS=7200000, UDP_MS=35000 };

typedef struct { uint64_t end; uint16_t own,peer; Byte proto; } Way;
typedef struct {
    int slot;
    Byte id[12],key[32];
    Wg *tunnel;
    int all,ping,exit,port_count,grant_size;
    Byte *grant;      /* for a later lock */
    Byte *ports;      /* protocol, port */
    Way *ways;
    int way_count,way_room;
} Link;
typedef struct { Byte id[12],key[32]; int fresh; } Known;
typedef struct { int slot,n; Byte *grant; } Refused;
struct Secure {
    int local;
    Byte secret[32],own[32];
    Link *links[PEERS];
    int link_count;
    Known *known;
    int known_count;
    Refused refused[PEERS],unsigned_[PEERS];
    int refused_count,unsigned_count;
    Byte *signed_; /* id, key */
    int signed_count;
    uint32_t index;
    uint64_t next;
};

static int find_link(const Secure *s,int slot) {
    for (int i=0;i<s->link_count;i++) if (s->links[i]->slot==slot) return i;
    return -1;
}
static void free_link(Link *l) {
    wg_free(l->tunnel);
    free(l->ports); free(l->ways); free(l->grant);
    SecureZeroMemory(l,sizeof(*l));
    free(l);
}
static void remove_link(Secure *s,int slot) {
    int i=find_link(s,slot);
    if (i<0) return;
    free_link(s->links[i]);
    s->links[i]=s->links[--s->link_count];
}
static int find_row(const Refused *rows,int count,int slot) {
    for (int i=0;i<count;i++) if (rows[i].slot==slot) return i;
    return -1;
}
static void remove_row(Refused *rows,int *count,int slot) {
    int i=find_row(rows,*count,slot);
    if (i<0) return;
    free(rows[i].grant);
    rows[i]=rows[--*count];
}
static void add_row(Refused *rows,int *count,int slot,const Byte *p,int n) {
    remove_row(rows,count,slot);
    Byte *copy=*count<PEERS?malloc(n):NULL;
    if (!copy) return;
    memcpy(copy,p,n);
    rows[(*count)++]=(Refused){slot,n,copy};
}
static int find_refused(const Secure *s,int slot) { return find_row(s->refused,s->refused_count,slot); }
static void remove_refused(Secure *s,int slot) {
    remove_row(s->refused,&s->refused_count,slot);
    remove_row(s->unsigned_,&s->unsigned_count,slot);
}
static int is_signed(const Secure *s,const Byte *id,const Byte *key) {
    if (s->signed_count<0) return 1;
    for (int i=0;i<s->signed_count;i++) if (!memcmp(s->signed_+44*i,id,12) && !memcmp(s->signed_+44*i+12,key,32)) return 1;
    return 0;
}
static int find_known(const Secure *s,const Byte *id) {
    for (int i=0;i<s->known_count;i++) if (!memcmp(s->known[i].id,id,12)) return i;
    return -1;
}

Secure *secure_new(int local,const Byte secret[32]) {
    Secure *s=calloc(1,sizeof(*s));
    if (!s) return NULL;
    s->local=local; s->signed_count=-1;
    memcpy(s->secret,secret,32);
    s->known=calloc(KNOWN,sizeof(*s->known));
    if (!s->known || !wg_public(s->own,secret)) { secure_free(s); return NULL; }
    return s;
}
void secure_free(Secure *s) {
    if (!s) return;
    while (s->link_count) free_link(s->links[--s->link_count]);
    while (s->refused_count) free(s->refused[--s->refused_count].grant);
    while (s->unsigned_count) free(s->unsigned_[--s->unsigned_count].grant);
    free(s->known); free(s->signed_);
    SecureZeroMemory(s,sizeof(*s));
    free(s);
}
int secure_know(Secure *s,const Byte id[12],const Byte key[32]) {
    if (s->known_count>=KNOWN || find_known(s,id)>=0) return 0;
    Known *k=s->known+s->known_count++;
    memcpy(k->id,id,12); memcpy(k->key,key,32); k->fresh=0;
    return 1;
}
int secure_learned(Secure *s,Byte id[12],Byte key[32]) {
    for (int i=0;i<s->known_count;i++) if (s->known[i].fresh) {
        s->known[i].fresh=0;
        memcpy(id,s->known[i].id,12); memcpy(key,s->known[i].key,32);
        return 1;
    }
    return 0;
}
/* A repeated grant for the same device and key only replaces its rules. */
static int set_rules(Link *l,const Byte *p) {
    int count=word(p+56),size=GRANT_HEAD+3*count;
    Byte *ports=malloc(count?3*count:1),*grant=malloc(size);
    if (!ports || !grant) { free(ports); free(grant); return 0; }
    memcpy(ports,p+GRANT_HEAD,3*count); memcpy(grant,p,size);
    free(l->ports); free(l->grant);
    l->grant=grant; l->grant_size=size;
    l->ports=ports; l->port_count=count;
    l->all=p[55]&1; l->ping=p[55]&2; l->exit=p[55]&4;
    return 1;
}
void secure_control(Secure *s,const Byte *p,int n,uint64_t now) {
    if (n<7 || memcmp(p,"HDP1",4)) return;
    int slot=word(p+5);
    if (p[4]==GONE && n==7) { remove_link(s,slot); remove_refused(s,slot); return; }
    if (p[4]!=GRANT || n<GRANT_HEAD) return;
    const Byte *id=p+11,*key=p+23;
    int count=word(p+56),valid=valid_slot(slot) && slot!=s->local && memcmp(key,s->own,32) && n==GRANT_HEAD+3*count;
    for (int i=0;valid && i<count;i++) {
        const Byte *port=p+GRANT_HEAD+3*i;
        valid=(port[0]==6 || port[0]==17) && word(port+1) && !(port[0]==17 && word(port+1)==PORT);
    }
    if (!valid) { remove_link(s,slot); return; }
    if (!is_signed(s,id,key)) {
        remove_link(s,slot); remove_refused(s,slot);
        add_row(s->unsigned_,&s->unsigned_count,slot,p,n);
        return;
    }
    int k=find_known(s,id);
    if (k>=0 && memcmp(s->known[k].key,key,32)) {
        remove_link(s,slot); remove_refused(s,slot);
        add_row(s->refused,&s->refused_count,slot,p,n);
        return;
    }
    remove_refused(s,slot);
    int at=find_link(s,slot);
    if (at>=0 && !memcmp(s->links[at]->id,id,12) && !memcmp(s->links[at]->key,key,32)) {
        if (!set_rules(s->links[at],p)) remove_link(s,slot);
        return;
    }
    remove_link(s,slot);
    if (s->link_count>=PEERS) return;
    if (k<0) {
        /* A first key that cannot be remembered would accept any later one. */
        if (!secure_know(s,id,key)) return;
        s->known[s->known_count-1].fresh=1;
    }
    Link *l=calloc(1,sizeof(*l));
    if (!l) return;
    l->slot=slot;
    memcpy(l->id,id,12); memcpy(l->key,key,32);
    s->index=(s->index+1)&0xffffff;
    l->tunnel=wg_new(s->secret,s->own,key,s->index,now);
    if (!l->tunnel || !set_rules(l,p)) { free_link(l); return; }
    s->links[s->link_count++]=l;
}
int secure_ready(const Secure *s,int slot) { return find_link(s,slot)>=0; }
int secure_refused(const Secure *s,int slot) { return find_refused(s,slot)>=0; }
int secure_unsigned(const Secure *s,int slot) { return find_row(s->unsigned_,s->unsigned_count,slot)>=0; }
int secure_lock(Secure *s,const Byte *devices,int count,uint64_t now) {
    Byte *copy=count>0?malloc(44*count):NULL;
    int kept=count<=0 || copy;
    if (copy) memcpy(copy,devices,44*count);
    free(s->signed_);
    s->signed_=copy; s->signed_count=kept?count:0;
    /* Every grant is looked at again, whether it passed before or not. */
    int total=s->link_count+s->unsigned_count+s->refused_count,at=0;
    Refused *all=calloc(total?total:1,sizeof(*all));
    if (!all) {
        while (s->link_count) remove_link(s,s->links[0]->slot);
        return 0;
    }
    for (int i=0;i<s->link_count;i++) add_row(all,&at,s->links[i]->slot,s->links[i]->grant,s->links[i]->grant_size);
    for (int i=0;i<s->refused_count;i++) add_row(all,&at,s->refused[i].slot,s->refused[i].grant,s->refused[i].n);
    while (s->unsigned_count) all[at++]=s->unsigned_[--s->unsigned_count];
    for (int i=0;i<at;i++) { secure_control(s,all[i].grant,all[i].n,now); free(all[i].grant); }
    free(all);
    return kept;
}
void secure_trust(Secure *s,int slot,uint64_t now) {
    int i=find_refused(s,slot);
    if (i<0) return;
    Refused r=s->refused[i];
    s->refused[i]=s->refused[--s->refused_count];
    int k=find_known(s,r.grant+11);
    if (k>=0) s->known[k]=s->known[--s->known_count];
    secure_control(s,r.grant,r.n,now);
    free(r.grant);
}
/* Both devices show the same digits, unless someone replaced a key on the way.
 * Also for a refused key, so that a person can compare it first. */
int secure_code(const Secure *s,int slot,char out[SECURE_CODE_MAX]) {
    int at=find_link(s,slot),no=find_refused(s,slot);
    const Byte *key=at>=0?s->links[at]->key:no>=0?s->refused[no].grant+23:NULL;
    Byte hash[32];
    if (!key) return 0;
    int first=memcmp(s->own,key,32)<=0;
    wg_hash(hash,"hahascale safety code v1",24,first?s->own:key,32,first?key:s->own,32);
    for (int i=0;i<8;i++) sprintf(out+6*i,"%05u",ip(hash+4*i)%100000);
    for (int i=0;i<7;i++) out[6*i+5]=' ';
    return 1;
}

/* ---- What the peer may start here. Answers to this device need no rule. ---- */
static int port_open(const Link *l,int proto,unsigned port) {
    for (int i=0;i<l->port_count;i++) if (l->ports[3*i]==proto && word(l->ports+3*i+1)==port) return 1;
    return 0;
}
static Way *find_way(Link *l,int proto,unsigned own,unsigned peer,uint64_t now) {
    for (int i=0;i<l->way_count;i++) {
        Way w=l->ways[i];
        if (w.proto!=proto || w.own!=own || w.peer!=peer) continue;
        if (now>=w.end) { l->ways[i]=l->ways[--l->way_count]; return NULL; }
        l->ways[i]=l->ways[0]; l->ways[0]=w; /* the busy one is found at once */
        return l->ways;
    }
    return NULL;
}
static int inbound(Link *l,const Byte *p,uint64_t now) {
    int proto=p[9];
    unsigned own=word(p+22),peer=word(p+20);
    if (proto==1) return p[20]!=8 || l->ping;
    if (l->all || port_open(l,proto,own)) return 1;
    Way *w=find_way(l,proto,own,peer,now);
    if (!w) return 0;
    if (proto==6) w->end=now+TCP_MS; /* a UDP answer cannot hold its own window open */
    return 1;
}
static void outbound(Link *l,const Byte *p,uint64_t now) {
    int proto=p[9];
    unsigned own=word(p+20),peer=word(p+22);
    uint64_t end=now+(proto==6?TCP_MS:UDP_MS);
    /* An answer to a permitted request must not open a port for later. */
    if (l->all || proto==1 || port_open(l,proto,own)) return;
    Way *w=find_way(l,proto,own,peer,now);
    if (w) { w->end=end; return; }
    if (proto==6 && (p[33]&0x12)!=2) return;
    if (l->way_count==FLOWS) {
        int oldest=0;
        for (int i=0;i<l->way_count;) if (l->ways[i].end<=now) l->ways[i]=l->ways[--l->way_count]; else i++;
        for (int i=1;i<l->way_count;i++) if (l->ways[i].end<l->ways[oldest].end) oldest=i;
        if (l->way_count==FLOWS) l->ways[oldest]=l->ways[--l->way_count];
    }
    if (l->way_count==l->way_room) {
        int room=l->way_room?2*l->way_room:16;
        Way *more=realloc(l->ways,room*sizeof(*more));
        if (!more) return;
        l->ways=more; l->way_room=room;
    }
    l->ways[l->way_count++]=(Way){end,(uint16_t)own,(uint16_t)peer,(Byte)proto};
}

/* ---- Packets. Accounts may number the devices differently, so the
 * authenticated link decides who sent one, not the packet. ---- */
static void replace(Byte *p,int at,unsigned value,int transport) {
    unsigned old=word(p+at);
    int sums[2]={10,transport};
    if (old==value) return;
    put(p+at,value);
    for (int i=0;i<2;i++) if (sums[i]) {
        unsigned sum=(~word(p+sums[i])&65535)+(~old&65535)+value;
        sum=(sum&65535)+(sum>>16);
        put(p+sums[i],~((sum&65535)+(sum>>16)));
    }
}
/* IPv4 only. The adapter of this client carries nothing else. 0 keeps a number. */
static void renumber(Byte *p,int n,int from,int to) {
    if (n<28 || p[0]!=0x45) return;
    int sum=p[9]==6?36:p[9]==17?26:0;
    if (sum+2>n || (p[9]==17 && !word(p+26))) sum=0;
    if (from && word(p+12)==0x0acb) replace(p,14,from,sum);
    if (to && word(p+16)==0x0acb) replace(p,18,to,sum);
    if (sum && p[9]==17 && !word(p+26)) put(p+26,65535);
}
static int is_exit(const Byte *p,int n) {
    return n>=HEADER && p[0]==0x45 && p[9]==17 && word(p+20)==PORT && word(p+22)==PORT && !memcmp(p+28,"HX\1",3);
}
static int readdress(Byte *p,int n,int from,int to) {
    Byte token[16],out[HEADER+EXIT_CLIENT_MTU];
    if (!is_exit(p,n)) { renumber(p,n,from,to); return n; }
    if (p[31]==HX_UP) renumber(p+HEADER,n-HEADER,from,0);
    if (p[31]==HX_DOWN) renumber(p+HEADER,n-HEADER,0,to);
    memcpy(token,p+32,16);
    n=wrap(out,from,to,p[31],token,p+HEADER,n-HEADER);
    memcpy(p,out,n);
    return n;
}
/* As mesh_peer in Native/src/lib.rs, inbound from another device. */
static int mesh_from(const Byte *p,int n,int local) {
    if (n<28 || n>EXIT_CLIENT_MTU || p[0]!=0x45 || word(p+2)!=(unsigned)n || word(p+6)&0xbfff || !p[8] ||
        word(p+12)!=0x0acb || ip(p+16)!=(0x0acb0000u|(unsigned)local)) return 0;
    int peer=word(p+14);
    if (!valid_slot(peer) || peer==local) return 0;
    if (p[9]==6) return n>=40 && p[32]>>4>=5 && 20+4*(p[32]>>4)<=n?peer:0;
    if (p[9]==17) return word(p+24)==(unsigned)n-20 && word(p+20)!=PORT && word(p+22)!=PORT?peer:0;
    return p[9]==1 && (p[20]==0 || p[20]==8) && !p[21]?peer:0;
}
static int address_frame(Byte *frame,int slot,int n) {
    if (!n) return 0;
    frame[0]=RELAY; frame[1]=PEER; put(frame+2,slot);
    return SECURE_HEAD+n;
}
int secure_data(const Byte *frame) { return frame[SECURE_HEAD]==WG_DATA; }
int secure_relayed(const Byte *frame,int n) { return n>SECURE_HEAD && frame[0]==RELAY && frame[1]==PEER?(int)word(frame+2):0; }
int secure_seal(Secure *s,int slot,const Byte *packet,int n,int mesh,Byte frame[SECURE_FRAME_MAX],uint64_t now) {
    int i=find_link(s,slot);
    if (i<0 || n<28) return 0;
    if (mesh) outbound(s->links[i],packet,now);
    return address_frame(frame,slot,wg_seal(s->links[i]->tunnel,packet,n,frame+SECURE_HEAD,now));
}
int secure_open(Secure *s,int slot,const Byte *message,int n,Byte packet[SECURE_FRAME_MAX],
                SecureSend send,void *context,uint64_t now) {
    Byte frame[SECURE_FRAME_MAX];
    int i=find_link(s,slot),reply=0;
    if (i<0) return 0;
    Link *l=s->links[i];
    int size=wg_open(l->tunnel,message,n,packet,frame+SECURE_HEAD,&reply,now);
    if (size<0) return 0;
    if (reply) send(context,slot,frame,address_frame(frame,slot,reply));
    while ((reply=address_frame(frame,slot,wg_waiting(l->tunnel,frame+SECURE_HEAD,now)))) send(context,slot,frame,reply);
    if (!size || !(size=readdress(packet,size,slot,s->local))) return 0;
    if (mesh_from(packet,size,s->local)==slot) return inbound(l,packet,now)?size:0;
    int which=kind(packet,size,s->local);
    if (which==HX_UP && !inner_valid(packet+HEADER,size-HEADER,slot,1)) which=0;
    if (which==HX_DOWN && !inner_valid(packet+HEADER,size-HEADER,s->local,0)) which=0;
    return which && (l->exit || which==HX_OFFER || which==HX_READY || which==HX_DOWN)?size:0;
}
void secure_tick(Secure *s,SecureSend send,void *context,uint64_t now) {
    Byte frame[SECURE_FRAME_MAX];
    if (now<s->next) return;
    s->next=now+250;
    for (int i=0;i<s->link_count;i++) {
        int n=address_frame(frame,s->links[i]->slot,wg_tick(s->links[i]->tunnel,frame+SECURE_HEAD,now));
        if (n) send(context,s->links[i]->slot,frame,n);
    }
}

/* ---- Self-test: two devices that number each other differently. ---- */
typedef struct { Byte frame[4][SECURE_FRAME_MAX]; int n[4],count; } Sent;
static void collect(void *context,int slot,const Byte *frame,int n) {
    Sent *sent=context;
    (void)slot;
    if (sent->count<4) { memcpy(sent->frame[sent->count],frame,n); sent->n[sent->count++]=n; }
}
static int grant(Byte *p,int slot,int id,const Byte *key,int flags,int port) {
    memset(p,0,GRANT_HEAD+3);
    memcpy(p,"HDP1\x1e",5); put(p+5,slot);
    memset(p+11,id,12); memcpy(p+23,key,32);
    p[55]=(Byte)flags; put(p+56,port!=0);
    if (port) { p[58]=6; put(p+59,port); }
    return GRANT_HEAD+(port?3:0);
}
static int syn(Byte *p,int from,int to,int source,int target,int flags) {
    memset(p,0,40);
    p[0]=0x45; p[3]=40; p[8]=64; p[9]=6;
    put(p+12,0x0acb); put(p+14,from); put(p+16,0x0acb); put(p+18,to);
    put(p+20,source); put(p+22,target); p[32]=0x50; p[33]=(Byte)flags;
    put(p+10,checksum(p,20,0)); put(p+36,checksum(p+12,28,26));
    return 40;
}
/* Everything goes both ways until quiet. The length of what arrived, or 0. */
static int deliver(Secure *from,Secure *to,int from_slot,int to_slot,const Byte *packet,int n,Byte *got) {
    static Sent sent[2];
    Byte out[SECURE_FRAME_MAX];
    int result=0;
    sent[0].count=sent[1].count=0;
    if ((n=secure_seal(from,to_slot,packet,n,1,out,1000))) collect(sent,0,out,n);
    for (int turn=0;turn<4;turn++) {
        Sent *in=sent+(turn&1),*reply=sent+!(turn&1);
        for (int i=0;i<in->count;i++) {
            Secure *who=turn&1?from:to;
            int size=secure_open(who,turn&1?to_slot:from_slot,in->frame[i]+4,in->n[i]-4,out,collect,reply,1000);
            if (size && !(turn&1)) { memcpy(got,out,size); result=size; }
        }
        in->count=0;
    }
    return result;
}
int secure_selftest(void) {
    static const Byte id[12]={2,2,2,2,2,2,2,2,2,2,2,2};
    Byte a[32],b[32],pa[32],pb[32],p[64],got[SECURE_FRAME_MAX],key[32],known[12];
    char one_code[SECURE_CODE_MAX],two_code[SECURE_CODE_MAX];
    int ok=0;
    memset(a,1,32); memset(b,2,32);
    if (!wg_selftest() || !wg_public(pa,a) || !wg_public(pb,b)) return 0;
    Secure *one=secure_new(1,a),*two=secure_new(2,b);
    if (!one || !two) goto done;
    secure_control(one,p,grant(p,7,2,pb,0,0),1000);
    secure_control(two,p,grant(p,9,1,pa,0,80),1000);
    if (!secure_learned(one,known,key) || memcmp(known,id,12) || memcmp(key,pb,32) || secure_learned(one,known,key)) goto done;
    if (!secure_code(one,7,one_code) || !secure_code(two,9,two_code) || strcmp(one_code,two_code)) goto done;
    /* one is device 9 for two, which is device 7 for one */
    if (deliver(one,two,9,7,p,syn(p,1,7,5000,80,2),got)!=40 || word(got+14)!=9 || word(got+18)!=2 ||
        checksum(got,20,0) || checksum(got+12,28,26)) goto done;
    if (deliver(one,two,9,7,p,syn(p,1,7,5000,81,2),got)) goto done;            /* no rule */
    if (deliver(two,one,7,9,p,syn(p,2,9,81,5000,18),got)!=40) goto done;       /* an answer */
    if (deliver(two,one,7,9,p,syn(p,2,9,81,5001,2),got)) goto done;            /* not an answer */
    if (deliver(two,one,7,9,p,syn(p,2,9,80,5001,2),got)) goto done;
    secure_control(one,p,grant(p,7,2,pa,0,0),1000);                             /* own key */
    if (secure_ready(one,7) || secure_refused(one,7)) goto done;
    memset(key,3,32);
    secure_control(one,p,grant(p,7,2,key,0,0),1000);                            /* changed key */
    if (secure_ready(one,7) || !secure_refused(one,7) || secure_learned(one,known,key)) goto done;
    secure_trust(one,7,1000);
    ok=secure_ready(one,7) && !secure_refused(one,7) && secure_learned(one,known,key);
    Byte pass[44]={0};
    ok=ok && secure_lock(one,pass,1,1000) && !secure_ready(one,7) && secure_unsigned(one,7);   /* another one is signed */
    memset(pass,2,12); memset(pass+12,3,32);
    ok=ok && secure_lock(one,pass,1,1000) && secure_ready(one,7) && !secure_unsigned(one,7);
    pass[12]=4;
    ok=ok && secure_lock(one,pass,1,1000) && !secure_ready(one,7) && secure_lock(one,NULL,-1,1000) && secure_ready(one,7);
    memcpy(p,"HDP1\x1f\0\7",7);
    secure_control(one,p,7,1000);
    ok=ok && !secure_ready(one,7);
done:
    secure_free(one); secure_free(two);
    return ok;
}
