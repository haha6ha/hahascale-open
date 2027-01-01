/* Foreground consumer for the existing ExitWire v1 protocol. No socket,
 * adapter, DNS setting or system route is created here. All frames, including
 * those between accounts, use the authenticated and metered WSS relay. */
#include "exit_wire.h"

enum { OFFER_MS=30000, GREETING_MS=6000, LEASE_MS=12000 };
enum { IDLE, QUEUED, ASKED, OFFERED };
typedef struct {
    Identity identity;
    int stage;
    Byte challenge[16];
    DWORD changed;
} Candidate;
static struct {
    int self, count;
    char id[25];
    Candidate peers[CLASSIC_MAX];
    DWORD fetched, lastSweep;
    int state, greeting, sent;
    Identity selected;
    Byte token[16];
    DWORD started, lastHello, lastReady;
    Flow tcp[FLOW_MAX], udp[FLOW_MAX];
} client;

static void emit(int to,int which,const Byte *token,const Byte *packet,int n) {
    send_frame(client.self,to,which,token,packet,n);
}

/* Cross-account shares arrive from the authenticated exit directory, never
 * from a UDP ACL, a supplied address, or the reverse "clients" direction. */
static Candidate *find(Candidate *list,int count,int peer) {
    for (int i=0;i<count;i++) if (list[i].identity.slot==peer) return &list[i];
    return NULL;
}
static int grants(Candidate *list,int count) {
    char path[64]="tunnel/exit-peers?deviceId=";
    strcat(path,client.id);
    cJSON *body=wire_api(path,NULL);
    if (!body) return -1;
    cJSON *exits=FIELD(body,"exits"), *entry;
    Byte seen[8192]={0};
    int success=0;
    if (!cJSON_IsObject(body) || FIELD(body,"error") || (FIELD(body,"ok") && !cJSON_IsTrue(FIELD(body,"ok"))) ||
        !cJSON_IsArray(exits) || !cJSON_IsArray(FIELD(body,"clients")) || cJSON_GetArraySize(exits)>1024) goto done;
    cJSON_ArrayForEach(entry,exits) {
        Identity grant={0};
        if (!parse_grant(entry,client.self,seen,&grant)) goto done;
        Candidate *item=find(list,count,grant.slot);
        if (item && item->identity.shared) {
            memcpy(grant.id,item->identity.id,25);
            item->identity=grant;
        }
    }
    success=1;
done:
    cJSON_Delete(body);
    return success;
}

static void clear_lease(int state) {
    SecureZeroMemory(client.tcp,sizeof(client.tcp));
    SecureZeroMemory(client.udp,sizeof(client.udp));
    SecureZeroMemory(client.token,sizeof(client.token));
    client.sent=client.greeting=0;
    client.state=state;
    if (state==LEASE_NONE) SecureZeroMemory(&client.selected,sizeof(client.selected));
}
static int current(Candidate *p,DWORD now) {
    if (!p || now-client.fetched>=DIRECTORY_MS) return 0;
    const Identity *id=&p->identity;
    return !id->shared || (id->share[0] && wall_time()<id->until);
}
static int new_token(DWORD now) {
    client.started=now;
    if (!classic_random(client.token,16)) {
        clear_lease(LEASE_FAILED);
        return 0;
    }
    return 1;
}
static void check_lease(DWORD now) {
    if (client.state==LEASE_NONE || client.state==LEASE_FAILED) return;
    Candidate *p=find(client.peers,client.count,client.selected.slot);
    if (client.state==LEASE_RECHECK) {
        if (client.selected.shared && wall_time()>=client.selected.until) clear_lease(LEASE_FAILED);
        else if (current(p,now)) {
            if (!same(&client.selected,&p->identity)) clear_lease(LEASE_FAILED);
            else { clear_lease(LEASE_WAIT); new_token(now); }
        }
        return;
    }
    if (!current(p,now) || !same(&client.selected,&p->identity)) {
        clear_lease(LEASE_FAILED);
    } else if (client.state==LEASE_WAIT && now-client.started>=GREETING_MS) {
        clear_lease(LEASE_PAUSED);
        new_token(now);
    } else if (client.state==LEASE_READY && now-client.lastReady>=LEASE_MS) {
        /* Avoid accepting delayed READY or DOWN from a lapsed lease. Retain
         * the chosen route in the UI, with no traffic until a fresh READY. */
        clear_lease(LEASE_PAUSED);
        new_token(now);
    }
}
void exit_client_remember(ExitSelection *selection) {
    check_lease(GetTickCount());
    SecureZeroMemory(selection,sizeof(*selection));
    if (client.state!=LEASE_NONE && client.state!=LEASE_FAILED) *selection=client.selected;
}
void exit_client_restore(const ExitSelection *selection) {
    if (!client.self || client.state!=LEASE_NONE || !valid_slot(selection->slot) ||
        selection->slot==client.self || !valid_id(selection->id) || !strcmp(selection->id,client.id)) return;
    client.selected=*selection;
    clear_lease(LEASE_RECHECK);
    check_lease(GetTickCount());
}
void exit_client_close(void) {
    SecureZeroMemory(&client,sizeof(client));
}
int exit_client_open(int self,const char *selfId) {
    exit_client_close();
    if (!valid_slot(self) || !valid_id(selfId)) return 0;
    client.self=self;
    memcpy(client.id,selfId,25);
    return 1;
}
static void clear_directory(void) {
    SecureZeroMemory(client.peers,sizeof(client.peers));
    client.count=0;
    if (client.state!=LEASE_NONE) clear_lease(LEASE_FAILED);
}
int exit_client_refresh(const ClassicDevice *rows,int count) {
    DWORD started=GetTickCount();
    check_lease(started);
    if (!client.self || !rows || count<=0 || count>CLASSIC_MAX) {
        clear_directory();
        return 0;
    }
    Candidate next[CLASSIC_MAX]={0};
    int own=0, guests=0, n=0;
    for (int i=0;i<count;i++) {
        const ClassicDevice *d=rows+i;
        if (!valid_slot(d->slot) || d->id[24] || !valid_id(d->id)) goto invalid;
        for (int j=0;j<i;j++)
            if (d->slot==rows[j].slot || !strcmp(d->id,rows[j].id)) goto invalid;
        if (client.selected.slot==d->slot && client.state!=LEASE_FAILED) {
            if (strcmp(client.selected.id,d->id) || client.selected.shared!=!!d->shared ||
                (d->shared && !d->exitNode)) clear_lease(LEASE_FAILED);
            else if (!d->online) clear_lease(LEASE_RECHECK);
        }
        if (d->slot==client.self) {
            if (!d->online || d->shared || strcmp(client.id,d->id)) goto invalid;
            own=1;
        } else if (d->online && (!d->shared || d->exitNode)) {
            Identity *id=&next[n++].identity;
            id->slot=d->slot;
            id->shared=!!d->shared;
            memcpy(id->id,d->id,25);
            guests+=id->shared;
        }
    }
    if (!own) goto invalid;
    int response=guests ? grants(next,n) : 1;
    int ok=response==1;
    DWORD now=GetTickCount();
    int kept=0;
    for (int i=0;i<n;i++) {
        Identity *id=&next[i].identity;
        if (id->shared && (!ok || !id->share[0] || wall_time()>=id->until)) continue;
        Candidate *old=find(client.peers,client.count,id->slot);
        if (current(old,now) && same(&old->identity,id)) next[i]=*old;
        if (kept<i) next[kept]=next[i];
        kept++;
    }
    SecureZeroMemory(client.peers,sizeof(client.peers));
    memcpy(client.peers,next,kept*sizeof(Candidate));
    SecureZeroMemory(next,sizeof(next));
    client.count=kept;
    client.fetched=started;
    if (client.selected.shared && client.state!=LEASE_FAILED) {
        if (response<0) clear_lease(LEASE_RECHECK);
        else if (!ok) clear_lease(LEASE_FAILED);
    }
    check_lease(now);
    return ok;
invalid:
    clear_directory();
    return 0;
}
void exit_client_discover(void) {
    DWORD now=GetTickCount();
    for (int i=0;i<client.count;i++) {
        Candidate *item=client.peers+i;
        SecureZeroMemory(item->challenge,16);
        item->stage=current(item,now)?QUEUED:IDLE;
    }
}
void exit_client_probe(int peer) {
    Candidate *item=find(client.peers,client.count,peer);
    if (!item) return;
    SecureZeroMemory(item->challenge,16);
    item->stage=current(item,GetTickCount())?QUEUED:IDLE;
}
int exit_client_answered(int peer) {
    Candidate *item=find(client.peers,client.count,peer);
    return item && item->stage==OFFERED;
}
void exit_client_selected(ExitSelection *selection) { *selection=client.selected; }
int exit_client_grant(int peer,ExitSelection *grant) {
    Candidate *item=find(client.peers,client.count,peer);
    if (!item || !item->identity.shared) return 0;
    *grant=item->identity;
    return 1;
}
int exit_client_searching(void) {
    DWORD now=GetTickCount();
    for (int i=0;i<client.count;i++) {
        Candidate *item=client.peers+i;
        if ((item->stage==QUEUED || (item->stage==ASKED && now-item->changed<GREETING_MS))
            && current(item,now)) return 1;
    }
    return 0;
}
static int offered(Candidate *item,const char *id,DWORD now) {
    return item && id && item->stage==OFFERED && now-item->changed<OFFER_MS &&
        !strcmp(item->identity.id,id) && current(item,now);
}
int exit_client_offered(int peer,const char *id) {
    return offered(find(client.peers,client.count,peer),id,GetTickCount());
}
int exit_client_select(int peer,const char *id) {
    if (!peer) {
        clear_lease(LEASE_NONE);
        return 1;
    }
    DWORD now=GetTickCount();
    Candidate *item=find(client.peers,client.count,peer);
    if (!offered(item,id,now)) {
        if (client.state!=LEASE_NONE) clear_lease(LEASE_FAILED);
        return 0;
    }
    clear_lease(LEASE_WAIT);
    client.selected=item->identity;
    return new_token(now);
}
int exit_client_target(void) { return client.selected.slot; }
int exit_client_state(void) {
    check_lease(GetTickCount());
    return client.state;
}

static int flow(const Byte *p,int up,DWORD now) {
    return remember_flow(p[9]==6?client.tcp:client.udp,p,up,now)!=NULL;
}
void exit_client_tick(void) {
    DWORD now=GetTickCount();
    check_lease(now);
    if (now-client.lastSweep>=1000) {
        client.lastSweep=now;
        if (client.count && now-client.fetched>=DIRECTORY_MS) clear_directory();
        for (int i=0;i<FLOW_MAX;i++) {
            if (now-client.tcp[i].seen>300000) client.tcp[i].remote=0;
            if (now-client.udp[i].seen>35000) client.udp[i].remote=0;
        }
    }
    if (client.state==LEASE_WAIT || client.state==LEASE_PAUSED || client.state==LEASE_READY) {
        DWORD interval=client.state==LEASE_READY?4000:2000;
        if (!client.sent || now-client.lastHello>=interval) {
            client.sent=client.greeting=1;
            client.lastHello=now;
            emit(client.selected.slot,HX_HELLO,client.token,NULL,0);
            return;
        }
    }
    for (int i=0;i<client.count;i++) {
        Candidate *p=client.peers+i;
        if ((p->stage==ASKED && now-p->changed>=GREETING_MS) ||
            (p->stage==OFFERED && now-p->changed>=OFFER_MS)) {
            p->stage=IDLE;
            SecureZeroMemory(p->challenge,16);
        }
        if (p->stage!=QUEUED) continue;
        p->stage=IDLE;
        if (!current(p,now) || !classic_random(p->challenge,16)) continue;
        p->changed=now;
        p->stage=ASKED;
        emit(p->identity.slot,HX_FIND,p->challenge,NULL,0);
        break; /* at most one control packet per worker iteration */
    }
}
int exit_client_send(const Byte *inner,int len) {
    DWORD now=GetTickCount();
    check_lease(now);
    if (client.state!=LEASE_READY || !inner_valid(inner,len,client.self,1) || !flow(inner,1,now)) return 0;
    emit(client.selected.slot,HX_UP,client.token,inner,len);
    return 1;
}
int exit_client_receive(const Byte *frame,int len,Byte *out) {
    if (!frame || len<24 || frame[9]!=17 || (word(frame+20)!=PORT && word(frame+22)!=PORT)) return -1;
    int type=kind(frame,len,client.self);
    if (type!=HX_OFFER && type!=HX_READY && type!=HX_DOWN) return 0;
    DWORD now=GetTickCount();
    int from=(int)word(frame+14);
    if (type==HX_OFFER) {
        Candidate *p=find(client.peers,client.count,from);
        if (current(p,now) && p->stage==ASKED && now-p->changed<GREETING_MS &&
            !memcmp(frame+32,p->challenge,16)) {
            p->stage=OFFERED;
            p->changed=now;
            SecureZeroMemory(p->challenge,16);
        }
        return 0;
    }
    check_lease(now);
    if (client.state==LEASE_NONE || client.state==LEASE_FAILED || client.state==LEASE_RECHECK || from!=client.selected.slot ||
        memcmp(frame+32,client.token,16)) return 0;
    if (type==HX_READY) {
        if (client.greeting && now-client.lastHello<GREETING_MS) {
            client.greeting=0;
            client.state=LEASE_READY;
            client.lastReady=now;
        }
        return 0;
    }
    if (!out || client.state!=LEASE_READY || !inner_valid(frame+HEADER,len-HEADER,client.self,0) ||
        !flow(frame+HEADER,0,now)) return 0;
    memmove(out,frame+HEADER,len-HEADER);
    return len-HEADER;
}
int exit_client_selftest(void) {
    Byte msg[1280], nonce[16]={0};
    int n=wrap(msg,1,2,HX_FIND,nonce,NULL,0);
    if (n!=HEADER || kind(msg,n,2)!=HX_FIND || kind(msg,n,3) || kind(msg,n-1,2)) return 0;
    msg[32]^=1;
    if (kind(msg,n,2) || public_ip(0x7f000001) || public_ip(0xa83f8110) || !public_ip(0x08080808)) return 0;
    return address("10.203.255.253")==65533 && !address("10.203.00.2") &&
           !wrap(msg,1,1,HX_HELLO,nonce,NULL,0);
}
