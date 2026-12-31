/* Foreground-only ExitWire provider. No peer address from the LAN or a
 * direct channel may enter this module. The relay authenticates source
 * slots, applies account policy and charges traffic in both directions. */
#include "exit_host.h"
#include "exit_wire.h"
#include "provider.h"

/* Match ExitProvider's four leases and 20-second provider timeout.
 * The client and the cross-account relay use their own shorter deadlines. */
enum { OWN_MAX=64, GUEST_MAX=1024, USERS=4, HELLO_TIMEOUT=20000 };
typedef struct {
    Identity identity;
    DWORD greeted;
    Byte token[16];
    Flow tcp[FLOW_MAX], udp[FLOW_MAX];
} Lease;
typedef struct {
    DWORD fetched;
    int count;
    Identity allowed[OWN_MAX+GUEST_MAX];
} Directory;
static struct {
    int self;
    char id[25];
    Directory directory;
    Lease leases[USERS];
} host;

static const Identity *lookup(const Directory *directory,int slot) {
    for (int i=0;i<directory->count;i++)
        if (directory->allowed[i].slot==slot) return directory->allowed+i;
    return NULL;
}
static int approved(const Identity *id,DWORD now) {
    return id && id->slot && now-host.directory.fetched<DIRECTORY_MS &&
           (!id->shared || wall_time()<id->until);
}
static int active(const Lease *lease,DWORD now) {
    return lease && now-lease->greeted<HELLO_TIMEOUT && approved(&lease->identity,now);
}
static Lease *find_lease(int slot) {
    for (int i=0;i<USERS;i++)
        if (host.leases[i].identity.slot==slot) return host.leases+i;
    return NULL;
}
static void revoke(Lease *lease) {
    int slot=lease->identity.slot;
    SecureZeroMemory(lease,sizeof(*lease));
    if (slot) provider_drop(slot);
}
void exit_host_close(void) {
    if (!host.self) return;
    SecureZeroMemory(&host,sizeof(host));
    provider_close();
}
int exit_host_open(int self,const char *selfId) {
    exit_host_close();
    if (!valid_slot(self) || !valid_id(selfId)) return 0;
    host.self=self;
    memcpy(host.id,selfId,25);
    return 1; /* no authorization until a complete refresh succeeds */
}

/* /devices lists the owner's own devices and grants received from others.
 * Recipients of this host's exit grant need not appear there. Only the
 * authenticated "clients" list for this exact device can admit them. */
static int read_directory(Directory *next,const ClassicDevice *rows,int count) {
    if (!rows || count<1 || count>CLASSIC_MAX) return 0;
    Byte seen[8192]={0};
    int selfFound=0;
    for (int i=0;i<count;i++) {
        const ClassicDevice *row=rows+i;
        int slot=row->slot;
        if (!valid_slot(slot) || row->id[24] || !valid_id(row->id)) return 0;
        for (int j=0;j<i;j++)
            if (rows[j].slot==slot || !strcmp(rows[j].id,row->id)) return 0;
        if (slot==host.self) {
            if (row->shared || !row->online || strcmp(row->id,host.id)) return 0;
            selfFound=1;
        } else if (!row->shared) {
            /* A cross-account grant cannot replace an offline own device. */
            seen[slot>>3]|=(Byte)(1u<<(slot&7));
            if (!row->online) continue;
            if (next->count>=OWN_MAX) return 0;
            Identity *id=next->allowed+next->count++;
            id->slot=slot;
            memcpy(id->id,row->id,25);
        }
    }
    if (!selfFound) return 0;
    char path[64]="tunnel/exit-peers?deviceId=";
    strcat(path,host.id);
    cJSON *body=wire_api(path,NULL);
    if (!body) return 0;
    cJSON *clients=FIELD(body,"clients"), *entry;
    int ok=0;
    if (!cJSON_IsObject(body) || FIELD(body,"error") || (FIELD(body,"ok") && !cJSON_IsTrue(FIELD(body,"ok"))) ||
        !cJSON_IsArray(FIELD(body,"exits")) || !cJSON_IsArray(clients) || cJSON_GetArraySize(clients)>GUEST_MAX) goto done;
    cJSON_ArrayForEach(entry,clients) {
        Identity grant={0};
        if (!parse_grant(entry,host.self,seen,&grant)) goto done;
        if (wall_time()>=grant.until) continue;
        for (int i=0;i<count;i++) if (rows[i].slot==grant.slot) {
            if (!rows[i].shared || !rows[i].online) goto done;
            /* Pin a stable device identity if a reciprocal share exposes it. */
            memcpy(grant.id,rows[i].id,25);
        }
        next->allowed[next->count++]=grant;
    }
    ok=1;
done:
    cJSON_Delete(body);
    return ok;
}
int exit_host_refresh(const ClassicDevice *rows,int count) {
    if (!host.self) return 0;
    Directory next={0};
    next.fetched=GetTickCount();
    if (!read_directory(&next,rows,count) || GetTickCount()-next.fetched>=DIRECTORY_MS) {
        exit_host_close();
        return 0;
    }
    /* Check the OLD directory's age before publishing the replacement. A
     * new grant or a reused virtual IP must never inherit an open socket. */
    DWORD now=GetTickCount();
    for (int i=0;i<USERS;i++) {
        Lease *lease=host.leases+i;
        if (!lease->identity.slot) continue;
        const Identity *id=lookup(&next,lease->identity.slot);
        if (!active(lease,now) || !id || !same(&lease->identity,id)) revoke(lease);
    }
    host.directory=next;
    return 1;
}

void exit_host_tick(void) {
    if (!host.self) return;
    DWORD now=GetTickCount();
    for (int i=0;i<USERS;i++) {
        Lease *lease=host.leases+i;
        if (lease->identity.slot && !active(lease,now)) revoke(lease);
    }
    if (host.directory.count && now-host.directory.fetched>=DIRECTORY_MS)
        SecureZeroMemory(&host.directory,sizeof(host.directory));
}
int exit_host_count(void) {
    int count=0;
    DWORD now=GetTickCount();
    for (int i=0;i<USERS;i++) count+=active(host.leases+i,now);
    return count;
}
void exit_host_receive(const Byte *p,int n) {
    if (!host.self) return;
    int type=kind(p,n,host.self);
    if (type!=HX_FIND && type!=HX_HELLO && type!=HX_UP) return;
    int slot=(int)word(p+14);
    const Byte *token=p+32;
    DWORD now=GetTickCount();
    Lease *lease=find_lease(slot);
    if (lease && !active(lease,now)) {
        revoke(lease);
        lease=NULL;
    }
    if (type==HX_UP) {
        if (!lease || memcmp(token,lease->token,16) || !inner_valid(p+HEADER,n-HEADER,slot,1)) return;
        /* The TCP implementation can call exit_host_reply synchronously.
         * Authorize just this return tuple before handing off the packet. */
        const Byte *payload=p+HEADER;
        Flow *flow=remember_flow(payload[9]==6?lease->tcp:lease->udp,payload,1,now);
        if (!provider_send(slot,payload,n-HEADER)) flow->remote=0;
        return;
    }
    const Identity *id=lookup(&host.directory,slot);
    if (!approved(id,now)) return;
    if (type==HX_FIND) {
        send_frame(host.self,slot,HX_OFFER,token,NULL,0);
        return;
    }
    if (lease && memcmp(token,lease->token,16)) {
        revoke(lease);
        lease=NULL;
    }
    if (!lease) {
        exit_host_tick();
        lease=find_lease(0);
        if (!lease || !approved(id,GetTickCount())) return;
        lease->identity=*id;
        memcpy(lease->token,token,16);
    }
    lease->greeted=now;
    send_frame(host.self,slot,HX_READY,lease->token,NULL,0);
}
void exit_host_reply(int slot,const Byte *p,int n) {
    if (!host.self || !valid_slot(slot)) return;
    Lease *lease=find_lease(slot);
    DWORD now=GetTickCount();
    /* A provider callback must not close sockets during its own iteration.
     * Drop expired replies immediately. The next tick frees their sockets. */
    if (!active(lease,now) || !inner_valid(p,n,slot,0) ||
        !remember_flow(p[9]==6?lease->tcp:lease->udp,p,0,now)) return;
    send_frame(host.self,slot,HX_DOWN,lease->token,p,n);
}
int exit_host_selftest(void) {
    Byte p[HEADER], token[16]={1};
    int n=wrap(p,2,1,HX_HELLO,token,NULL,0);
    if (n!=HEADER || kind(p,n,1)!=HX_HELLO || kind(p,n,2)) return 0;
    p[32]^=1;
    Identity id={0},changed={0};
    id.slot=changed.slot=2;
    id.shared=changed.shared=1;
    id.version=1;changed.version=2;
    return !kind(p,n,1) && !same(&id,&changed);
}
