/* Windows XP / Server 2003 / Vista. One worker owns all network state.
 * The UI exchanges short commands and snapshots. TAP is strictly opt-in. */
#include <winsock2.h>
#include <windows.h>
#include <process.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "classic.h"
#include "wire.h"
#include "password.h"
#include "direct.h"
#include "secure.h"
#include "store.h"
#include "game.h"
#include "preferences.h"
#include "transfer.h"
#include "network.h"
#include "tap.h"
#include "nets.h"
#include "sign.h"
#include "hosts.h"

#define FIELD(o,k) cJSON_GetObjectItemCaseSensitive((o),(k))
#define YES(o,k) cJSON_IsTrue(FIELD(o,k))
static const char *str(const cJSON *o, const char *k) {
    const cJSON *p = FIELD(o,k);
    return cJSON_IsString(p) ? p->valuestring : "";
}
static int hex(const char *text, size_t size) {
    return text && strlen(text)==size && strspn(text,"0123456789abcdef")==size;
}
static int slot(const char *text) {
    int a,b;
    char check[24];
    if (strlen(text)>15 || sscanf(text,"10.203.%3d.%3d",&a,&b)!=2 || a<0 || a>255 || b<0 || b>255) return 0;
    snprintf(check,sizeof(check),"10.203.%d.%d",a,b);
    int s = a*256+b;
    return !strcmp(text,check) && s>0 && s<65534 ? s : 0;
}

static HANDLE worker;
static volatile LONG cancelled, gate;
static void lock(void) { while (InterlockedCompareExchange(&gate,1,0)) Sleep(1); }
static void unlock(void) { InterlockedExchange(&gate,0); }
int classic_cancelled(void) { return InterlockedCompareExchange(&cancelled,0,0)!=0; }

typedef struct { int pending,peer,port,local; char id[25]; } Mapping;
static ClassicSnapshot published, live;
static Mapping mapping;
static Mapping networkRequest;
static int request, requestedCount, initialMode, selectedMode, failed, retryDelay;
static int check_update;
static int borrowed; /* the sign-in belongs to session.c */
static ExitSelection restoring;
static int trusting,probeMode,requestedMode;
/* The way that data took last, by slot. Shown for 15 seconds. */
static struct { uint16_t slot; int direct; DWORD at; } ways[CLASSIC_MAX];
const int classic_durations[9]={1,3,7,14,30,90,180,365,730};
static int requestedDays;
static int reloadRequested;
static ClassicDevice favoriteRequest;
static ClassicNet netWanted,netNow;
static int netChanged;
static char *lockRequest,*lockAnswer;
static char lockMark[33],lockSeen[33];
static char requestedId[25],pingId[25],mappedId[25],installation[65],selfId[25];
static int selfSlot;
static char username[128], password[4098], identity[25], owner_name[128];
static char access_list[CLASSIC_MAX][384];
static unsigned char echo[28+32]; /* support a standard 32-byte Windows Ping payload */
static DWORD ping_started;
static int awaiting;
static DeviceKeys keys;
static Secure *secure;
/* XP has no GetTickCount64. The worker calls this far more often than it wraps. */
static uint64_t uptime(void) {
    static DWORD last;
    static uint64_t total;
    DWORD ticks=GetTickCount();
    total+=(DWORD)(ticks-last);
    last=ticks;
    return total;
}
static void publish(void) {
    lock();
    published=live;
    if (networkRequest.pending)published.networkBusy=1;
    if (requestedDays)published.durationBusy=1;
    /* A test that was asked for shows nothing of the last one. */
    if (request>0) {
        published.pingPeer=request; published.pingActive=1; published.pingMs=-1;
        published.pingSent=published.pingReceived=0;
    }
    if (classic_cancelled() && live.state!=HS_OFF) published.state=HS_STOPPING;
    unlock();
}
void classic_snapshot(ClassicSnapshot *out) {
    lock(); *out=published; unlock();
}
static int browserMode;
static cJSON *browser_login(void) {
    WCHAR host[MAX_COMPUTERNAME_LENGTH+1];
    DWORD length=MAX_COMPUTERNAME_LENGTH+1, started=GetTickCount();
    char device[128]="Windows Classic", request[96]={0};
    if (GetComputerNameW(host,&length) && length &&
        !WideCharToMultiByte(CP_UTF8,0,host,-1,device,sizeof(device),NULL,NULL))
        strcpy(device,"Windows Classic");
    cJSON *body=cJSON_CreateObject();
    char *data=cJSON_AddStringToObject(body,"deviceName",device)?cJSON_PrintUnformatted(body):NULL;
    cJSON_Delete(body);
    if (!data) return NULL;
    cJSON *start=wire_api("device-login/start",data);
    free(data);
    if (!start) return NULL;
    const char *token=str(start,"deviceCode"),*code=str(start,"userCode");
    const char *alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    double seconds=cJSON_GetNumberValue(FIELD(start,"expiresIn"));
    double interval=cJSON_GetNumberValue(FIELD(start,"interval"));
    int valid=YES(start,"ok") && hex(token,64) && strlen(code)==9 &&
        strspn(code,alphabet)==4 && code[4]=='-' && strspn(code+5,alphabet)==4 &&
        seconds>=1 && seconds<=300 && interval>=1 && interval<=15 &&
        MultiByteToWideChar(CP_UTF8,0,code,-1,live.browserCode,10)==10;
    if (valid) snprintf(request,sizeof(request),"{\"deviceCode\":\"%s\"}",token);
    if (*token) SecureZeroMemory((void *)token,strlen(token));
    cJSON_Delete(start);
    if (!valid) return NULL;
    live.state=HS_LOGIN;
    publish();
    cJSON *response=NULL;
    DWORD expires=(DWORD)(seconds*1000), delay=(DWORD)(interval*1000);
    int finished=0;
    while (!classic_cancelled()) {
        DWORD waiting=GetTickCount();
        while (!classic_cancelled() && GetTickCount()-waiting<delay && GetTickCount()-started<expires)
            Sleep(50);
        if (classic_cancelled() || GetTickCount()-started>=expires) break;
        response=wire_api("device-login/poll",request);
        if (!response) break;
        const char *status=str(response,"status");
        if (!strcmp(status,"approved")) {finished=1;break;}
        int pending=YES(response,"ok") && !strcmp(status,"pending");
        finished=!strcmp(status,"denied") || !strcmp(status,"expired");
        cJSON_Delete(response);response=NULL;
        if (!pending) break;
    }
    SecureZeroMemory(live.browserCode,sizeof(live.browserCode));
    publish();
    if (!finished) cJSON_Delete(wire_api("device-login/cancel",request));
    SecureZeroMemory(request,sizeof(request));
    return response;
}
static cJSON *password_login(void) {
    cJSON *body=cJSON_CreateObject(),*salted=NULL,*response=NULL;
    char *data=cJSON_AddStringToObject(body,"username",username) ? cJSON_PrintUnformatted(body):NULL;
    cJSON_Delete(body);
    if (data) salted=wire_api("salt",data);
    cJSON_free(data);
    data=salted ? password_body(salted,username,password,NULL):NULL;
    SecureZeroMemory(password,sizeof(password));
    cJSON_Delete(salted);
    if (data) response=wire_api("login",data);
    password_free(data);
    return response;
}
static int authenticate(void) {
    cJSON *response=browserMode?browser_login():password_login();
    if (!response) return browserMode?HS_ERROR_LOGIN:wire_error();
    cJSON *u=FIELD(response,"user");
    const char *id=str(u,"id"), *name=str(u,"username");
    int ok=hex(id,24) && *name && strlen(name)<sizeof(owner_name) && (browserMode || !stricmp(name,username))
        && !YES(response,"demo") && cJSON_GetNumberValue(FIELD(response,"tunnelVersion"))==1;
    if (ok) {
        strcpy(identity,id); strcpy(owner_name,name);
        wire_bind(identity);
    }
    cJSON_Delete(response);
    return ok?HS_OK:HS_ERROR_LOGIN;
}
static int handshake(unsigned long *server,unsigned long *lan) {
    char json[384],text[65];
    unsigned char public[32];
    if (!wg_public(public,keys.secret)) return HS_ERROR_SETUP;
    for (int i=0;i<32;i++) snprintf(text+2*i,3,"%02x",public[i]);
    char name[4*MAX_COMPUTERNAME_LENGTH+1];
    WCHAR host[MAX_COMPUTERNAME_LENGTH+1];
    DWORD length=MAX_COMPUTERNAME_LENGTH+1;
    snprintf(name,sizeof(name),"Windows Classic %.6s",installation);
    if (borrowed && (!GetComputerNameW(host,&length) || !WideCharToMultiByte(CP_UTF8,0,host,-1,name,sizeof(name),NULL,NULL)))
        strcpy(name,"Windows");
    for (char *p=name;*p;p++) if (*p=='"' || *p=='\\' || (unsigned char)*p<32) *p='-';
    snprintf(json,sizeof(json),"{\"os\":\"Windows\",\"clientVersion\":\"" CLASSIC_VERSION "\","
             "\"name\":\"%s\",\"installation\":\"%s\",\"meshIPv6\":false,\"publicKey\":\"%s\"}",
             name,installation,text);
    cJSON *ticket=wire_api("tunnel/ticket",json);
    SecureZeroMemory(json,sizeof(json));
    if (!ticket) return wire_error();
    int status=HS_ERROR_DEVICE;
    const char *token=str(ticket,"token"),*id=str(ticket,"id");
    int self=slot(str(ticket,"ip"));
    if (self && YES(ticket,"ok") && hex(token,64) && hex(id,24) && cJSON_GetNumberValue(FIELD(ticket,"mtu"))==1280 &&
        (!selfSlot || (selfSlot==self && !strcmp(selfId,id)))) {
        if (wire_open(token,server,lan)) {
            unsigned char buf[2049];
            int n=wire_read(buf,10000);
            if (n<=0) status=HS_ERROR_NETWORK;
            cJSON *config=n>0?cJSON_ParseWithLengthOpts((char*)buf,n+1,NULL,1):NULL;
            if (config && cJSON_GetNumberValue(FIELD(config,"v"))==1 &&
                cJSON_GetNumberValue(FIELD(config,"mtu"))==1280 && !strcmp(id,str(config,"id")) &&
                slot(str(config,"ip"))==self) {
                live.self=self;
                selfSlot=self;
                memcpy(selfId,id,sizeof(selfId));
                status=HS_OK;
            }
            cJSON_Delete(config);
        } else status=wire_error();
    }
    if (*token) SecureZeroMemory((void *)token,strlen(token));
    cJSON_Delete(ticket);
    return status;
}

static int denied(const cJSON *d,const char *key) {
    const cJSON *flag=FIELD(d,key);
    return flag && !cJSON_IsFalse(flag);
}
static int refresh(void) {
    cJSON *result=wire_api("devices",NULL);
    cJSON *rows=FIELD(result,"devices"), *d;
    if (!result) return wire_error();
    if (!cJSON_IsArray(rows)) { cJSON_Delete(result); return HS_ERROR_DEVICE; }
    int ownFound=0;
    live.count=0;
    memset(live.devices,0,sizeof(live.devices));
    memset(access_list,0,sizeof(access_list));
    cJSON_ArrayForEach(d,rows) {
        int address=slot(str(d,"ip")), shared=YES(d,"shared");
        const char *id=str(d,"id");
        if (!address || !hex(id,24) || !YES(d,"tunnel") || !cJSON_IsBool(FIELD(d,"shared")) ||
            denied(d,"blocked") || denied(d,"adminBlocked") || denied(d,"accountDisabled") || denied(d,"pendingApproval")) continue;
        if (!shared && (strcmp(str(d,"owner"),owner_name) ||
                (FIELD(d,"ownerId") && strcmp(str(d,"ownerId"),identity)))) continue;
        if (address==live.self) {
            if (ownFound || shared || !YES(d,"online") || strcmp(id,selfId)) goto invalid;
            ownFound=1;
            snprintf(lockMark,sizeof(lockMark),"%s",str(d,"lock"));
        }
        if (live.count>=CLASSIC_MAX) continue;
        for (int i=0;i<live.count;++i)
            if (live.devices[i].slot==address || !strcmp(live.devices[i].id,id)) goto invalid;
        ClassicDevice *entry=&live.devices[live.count];
        memcpy(entry->id,id,sizeof(entry->id));
        entry->slot=address; entry->shared=shared; entry->online=YES(d,"online");
        entry->exitNode=YES(d,"exitNode");
        if (!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,str(d,"name"),-1,entry->name,129)) continue;
        entry->favorite=!shared && YES(d,"favorite");
        if(!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,str(d,"owner"),-1,entry->owner,25))entry->owner[0]=0;
        if(!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,str(d,"hostname"),-1,entry->hostname,257))
            entry->hostname[0]=0;
        for(const WCHAR *p=entry->hostname;*p;p++)if(*p<32 || (*p>=127 && *p<=159) ||
            (*p>=0x200b && *p<=0x200f) || (*p>=0x2028 && *p<=0x202e) || (*p>=0x2060 && *p<=0x206f)){
            entry->hostname[0]=0;break;
        }
        const char *v6=str(d,"ipv6");
        if(strchr(v6,':') && strlen(v6)<=45 && strspn(v6,"0123456789abcdefABCDEF:")==strlen(v6))
            MultiByteToWideChar(CP_UTF8,0,v6,-1,entry->ipv6,46);
        const char *access=str(d,"access");
        if (strlen(access)<sizeof(access_list[0])) strcpy(access_list[live.count],access);
        ++live.count;
    }
    cJSON_Delete(result);
    return ownFound ? HS_OK : HS_ERROR_DEVICE;
invalid:
    cJSON_Delete(result);
    return HS_ERROR_DEVICE;
}
static const ClassicDevice *lookup(const ClassicSnapshot *state,int peer) {
    for (int i=0;i<state->count;++i) if (state->devices[i].slot==peer) return &state->devices[i];
    return NULL;
}
static int same_peer(int peer,const char *id) {
    const ClassicDevice *d=lookup(&live,peer);
    return d && d->online && *id && !strcmp(d->id,id);
}
static int permitted(int peer,int port) {
    if (peer==live.self || !peer) return 0;
    for (int i=0; i<live.count; i++) {
        const ClassicDevice *d=&live.devices[i];
        if (d->slot!=peer || !d->online) continue;
        if (!d->shared) return 1;
        if (port<=0) return 0;
        const char *acl=access_list[i];
        if (!strcmp(acl,"all")) return 1;
        const char *udp=!strncmp(acl,"udp:",4)?acl:strstr(acl,";udp:");
        if (!udp) return 0;
        udp += *udp==';'?5:4;
        do {
            char *end;
            long p=strtol(udp,&end,10);
            if (end==udp || (*end && *end!=',' && *end!=';')) return 0;
            if (p==port) return 1;
            if (*end!=',') break;
            udp=end+1;
        } while (*udp);
    }
    return 0;
}
static unsigned word(const unsigned char *p) {return p[0]*256u+p[1];}
static void put(unsigned char *p, unsigned v) {p[0]=(unsigned char)(v>>8);p[1]=(unsigned char)v;}
static unsigned checksum(const unsigned char *p,int n) {
    unsigned sum=0;
    for (;n>1;n-=2,p+=2) sum+=word(p);
    if (n) sum+=*p<<8;
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return (~sum)&65535;
}
void classic_wss(const unsigned char *p, int n) {
    if (!failed && !classic_cancelled() && !wire_write(p,n)) failed=HS_ERROR_NETWORK;
}
/* Data prefers the direct path. Handshakes and the rest use the relay. */
static void carry(void *ignored,int peer,const unsigned char *frame,int n) {
    (void)ignored;
    int data=secure_data(frame),direct=data && direct_send(peer,frame+SECURE_HEAD,n-SECURE_HEAD);
    if (!direct) classic_wss(frame,n);
    if (!data) return;
    int at=0;
    DWORD now=GetTickCount();
    for (int i=0;i<CLASSIC_MAX;i++) {
        if (ways[i].slot==peer) { at=i;break; }
        if (now-ways[i].at>now-ways[at].at) at=i;
    }
    ways[at].slot=(uint16_t)peer; ways[at].direct=direct; ways[at].at=now;
}
void classic_send(const unsigned char *p,int n) {
    unsigned char frame[SECURE_FRAME_MAX];
    if (failed || classic_cancelled() || n<28) return;
    int peer=(int)word(p+18);
    lan_note(p,n);
    if ((n=secure_seal(secure,peer,p,n,1,frame,uptime()))) carry(NULL,peer,frame,n);
}
void classic_exit(const unsigned char *p,int n) {
    unsigned char frame[SECURE_FRAME_MAX];
    if ((n=secure_seal(secure,(int)word(p+18),p,n,0,frame,uptime()))) classic_wss(frame,n);
}
static void finish_echo(unsigned char *p,int n) {
    put(p+10,0); put(p+22,0);
    put(p+10,checksum(p,20)); put(p+22,checksum(p+20,n-20));
}
static void end_ping(void) {
    live.pingActive=awaiting=0;
    if (live.pingMs==-2) live.pingMs=-1;
    SecureZeroMemory(echo,sizeof(echo));
}
static void ping_result(int elapsed) {
    live.pingMs=elapsed;
    awaiting=0;
    ++live.pingSent; /* count completed attempts only */
    if (elapsed>=0) {
        if (!live.pingReceived || elapsed<live.pingMin) live.pingMin=elapsed;
        if (elapsed>live.pingMax) live.pingMax=elapsed;
        live.pingTotalMs+=elapsed;
        ++live.pingReceived;
    }
    if (live.pingSent==live.pingLimit || live.pingSent==INT_MAX) end_ping();
    publish();
}
static void poll_ping(DWORD at) {
    if (!live.pingActive) return;
    DWORD elapsed=at-ping_started;
    if (!same_peer(live.pingPeer,pingId) || (!probeMode && !permitted(live.pingPeer,0))) {
        end_ping(); live.error=HS_NO_ACCESS; publish(); return;
    }
    if (elapsed>7000) { end_ping(); live.error=HS_ERROR_TIMEOUT; publish(); return; }
    if (awaiting) {
        int trip=probeMode==PING_DIRECT?direct_probe(live.pingPeer,ping_started):
            probeMode==PING_EXIT && exit_client_answered(live.pingPeer)?(int)elapsed:-1;
        if (trip>=0) ping_result(trip?trip:1);
        else if (elapsed>=2000) ping_result(-3);
        return;
    }
    if (live.pingSent && elapsed<500) return;
    if (probeMode) {
        ping_started=at; awaiting=1;
        if (!live.pingSent) live.pingMs=-2;
        if (probeMode==PING_EXIT) network_probe(live.pingPeer);
        return;
    }
    memset(echo,0,sizeof(echo));
    if (!classic_random(echo+24,sizeof(echo)-24)) {failed=HS_ERROR_SETUP; return;}
    echo[0]=0x45; put(echo+2,sizeof(echo)); echo[6]=0x40; echo[8]=64; echo[9]=1;
    put(echo+12,0x0acb); put(echo+14,live.self); put(echo+16,0x0acb); put(echo+18,live.pingPeer);
    put(echo+26,(unsigned)live.pingSent+1);
    echo[20]=8; finish_echo(echo,sizeof(echo));
    ping_started=at; awaiting=1;
    if (!live.pingSent) live.pingMs=-2;
    classic_send(echo,sizeof(echo));
}
static void dispatch(const unsigned char *p,int n) {
    if (failed || classic_cancelled() || n<28 || n>1280 || p[0]!=0x45 || word(p+2)!=(unsigned)n ||
        (word(p+6)&0xbfff)!=0 || !p[8] || word(p+12)!=0x0acb || word(p+16)!=0x0acb ||
        word(p+18)!=(unsigned)live.self || checksum(p,20)) return;
    int peer=(int)word(p+14);
    if (peer==live.self || peer<=0 || peer>=65534) return;
    if (p[9]==17 && word(p+20)==LAN_PORT && word(p+22)==LAN_PORT) {
        if (word(p+24)==(unsigned)n-20 && permitted(peer,0)) lan_arrive(peer,p+28,n-28);
        return;
    }
    if (p[9]==17 || p[9]==6) {
        if(!lan_open(p,n))return;
        if(p[9]==6 && permitted(peer,0) && provider_door(p)) {provider_door_send(peer,p,n);return;}
        if(live.adapter)network_inbound(p,n);
        else if(p[9]==17)game_receive(p,n);
        return;
    }
    if (p[9]!=1 || p[21] || checksum(p+20,n-20) || !permitted(peer,0)) return;
    if (p[20]==8) {
        unsigned char reply[1280];
        memcpy(reply,p,n);
        reply[8]=64; reply[20]=0;
        put(reply+14,live.self); put(reply+18,peer); finish_echo(reply,n);
        classic_send(reply,n);
    } else if (!p[20] && awaiting && !probeMode && n==(int)sizeof(echo) && peer==live.pingPeer &&
               !memcmp(echo+24,p+24,sizeof(echo)-24)) {
        DWORD elapsed=GetTickCount()-ping_started;
        if (elapsed<2000 && same_peer(peer,pingId)) ping_result(elapsed?(int)elapsed:1);
    } else if (!p[20] && live.adapter)network_inbound(p,n);
}
void classic_sealed(int peer,const unsigned char *message,int n) {
    unsigned char packet[SECURE_FRAME_MAX];
    n=secure_open(secure,peer,message,n,packet,carry,NULL,uptime());
    if (n && !network_envelope(packet,n)) dispatch(packet,n);
}
static void control(const unsigned char *p,int n) {
    secure_control(secure,p,n,uptime());
    if (n>11 && p[4]==30) direct_rename((int)word(p+5),(int)word(p+7),(int)word(p+9));
    int fresh=0;
    for (;;) {
        unsigned char id[12],key[32];
        if (!secure_learned(secure,id,key)) break;
        int i=0;
        while (i<keys.count && memcmp(keys.known[i].id,id,12)) i++;
        if (i==STORE_KNOWN) i=keys.count=0; /* far more devices than one account can reach */
        if (i==keys.count) keys.count++;
        memcpy(keys.known[i].id,id,12); memcpy(keys.known[i].key,key,32);
        fresh=1;
    }
    if (fresh) store_save_keys(identity,&keys);
    direct_control(p,n);
}
static void use_lock(void) {
    unsigned char *devices;
    int count=lock_signed(&devices);
    if (!secure_lock(secure,devices,count,uptime())) failed=HS_ERROR_SETUP;
    free(devices);
    live.lockOn=lock_on();
    live.waitingCount=lock_waiting(live.waiting,LOCK_WAITING);
}
/* The own row says when there is something new. Without an answer the known
 * lock stays in use, and the next refresh asks again. */
static void sync_lock(void) {
    if (!strcmp(lockMark,lockSeen)) return;
    if (lock_refresh(selfId)) strcpy(lockSeen,lockMark);
    use_lock();
}
static int protect(void) {
    secure=secure_new(live.self,keys.secret);
    for (int i=0;secure && i<keys.count;i++) secure_know(secure,keys.known[i].id,keys.known[i].key);
    if (!secure) return 0;
    lockSeen[0]=0;
    sync_lock(); use_lock();
    return !failed;
}
static void lock_command(char *text) {
    unsigned char public[32];
    char key[65]="";
    cJSON *ask=cJSON_Parse(text);
    if (wg_public(public,keys.secret)) for (int i=0;i<32;i++) snprintf(key+2*i,3,"%02x",public[i]);
    cJSON *reply=lock_act(ask,selfId,key);
    char *answer=cJSON_PrintUnformatted(reply);
    cJSON_Delete(ask); cJSON_Delete(reply); free(text);
    use_lock();
    lock(); free(lockAnswer); lockAnswer=answer; unlock();
}

static void stop_mapping(void) {
    game_close();
    live.udpPort=live.udpPeer=live.localPort=0;
    memset(mappedId,0,sizeof(mappedId));
}
static void set_consent(int choice) {
    int mode=borrowed?max(choice,0):prefs_consent(identity,choice);
    if (mode<0) {
        live.error=HS_ERROR_PREFS;
        mode=HS_DIRECT_OFF;
    }
    live.directMode=mode;
    direct_consent(mode!=HS_DIRECT_OFF);
    if (!mode)
        for (int i=0;i<live.count;i++) if (live.devices[i].shared) live.devices[i].direct=0;
}
static void save_adapter(int enabled) {
    live.adapterSaveError=!prefs_adapter_save(identity,enabled);
    live.adapterAlways=live.adapterSaveError?prefs_adapter(identity):enabled;
}
static void commands(void) {
    int target, count, mode, check, days;
    char id[25];
    Mapping m,net;
    lock();
    target=request; request=0;
    count=requestedCount;
    memcpy(id,requestedId,sizeof(id));
    mode=selectedMode; selectedMode=HS_DIRECT_SAVED;
    check=check_update;check_update=0;
    days=requestedDays;requestedDays=0;
    live.durationBusy=days!=0;
    m=mapping; mapping.pending=0;
    net=networkRequest; networkRequest.pending=0;
    ExitSelection restore=restoring;
    int trust=trusting; trusting=0;
    char *locking=lockRequest; lockRequest=NULL;
    if (target>0) probeMode=requestedMode;
    unlock();
    if (trust) secure_trust(secure,trust,uptime());
    if (locking) lock_command(locking);
    if (!target && !m.pending && mode==HS_DIRECT_SAVED && !check && !net.pending && !days && !trust) return;
    if (check) {
        live.update.state=REVIEW_BUSY;
        publish();
        release_fetch(&live.update,0);
        live.updateSerial++;
    }
    if (live.error!=HS_ERROR_PREFS || mode!=HS_DIRECT_SAVED) live.error=HS_OK;
    if (days) {
        char json[48];
        snprintf(json,sizeof(json),"{\"sessionLoginDays\":%d}",days);
        cJSON *reply=wire_api("settings/general",json);
        if (reply && YES(reply,"ok") && cJSON_GetNumberValue(FIELD(reply,"sessionLoginDays"))==days)
            live.loginDays=days;
        else live.error=HS_ERROR_DURATION;
        cJSON_Delete(reply);
        live.durationBusy=0;
    }
    if (mode!=HS_DIRECT_SAVED) set_consent(mode);
    if(net.pending){
        live.networkBusy=1;publish();
        if(net.pending==EXIT_RESTORE)network_restore(&restore);
        else if(net.pending==CARD_ALWAYS){
            if(!live.adapter)network_command(CARD_START,0,NULL);
            /* Do not remember a refused or failed first activation. */
            if(live.adapter && !classic_cancelled())save_adapter(1);
        }else{
            if(net.pending!=CARD_FORGET)network_command(net.pending,net.peer,net.id);
            if(net.pending==CARD_FORGET || (net.pending==CARD_STOP && live.adapterAlways && !borrowed))save_adapter(0);
        }
        live.networkBusy=0;
    }
    if (target<0) end_ping();
    if (target>0 && !live.pingActive) {
        live.pingActive=1;live.pingPeer=target;live.pingLimit=count;
        live.pingReceived=live.pingSent=0;live.pingMs=-1;
        live.pingMin=live.pingMax=0;live.pingTotalMs=0;
        memcpy(pingId,id,sizeof(pingId));
        ping_started=GetTickCount();
        poll_ping(ping_started);
    }
    if (m.pending) {
        if (!m.port) stop_mapping();
        else if(live.adapter) live.error=HS_NO_ACCESS;
        else if (m.peer && (!same_peer(m.peer,m.id) || !permitted(m.peer,m.port))) live.error=HS_NO_ACCESS;
        else if (!game_open(live.self,m.peer,m.port,m.local)) live.error=HS_ERROR_PORT;
        else {
            live.udpPeer=m.peer;live.udpPort=m.port;live.localPort=m.local;
            memcpy(mappedId,m.id,sizeof(mappedId));
        }
    }
    publish();
}

static int directory_request(void) {
    lock();
    int reload=reloadRequested,settings=netChanged;
    reloadRequested=netChanged=0;
    netNow=netWanted;
    ClassicDevice target=favoriteRequest;
    unlock();
    if(!reload && settings)nets_sync(&live,&netNow,selfId);
    if(!reload)return 0;
    live.refreshing=1;publish();
    if(reload==2){
        const ClassicDevice *row=lookup(&live,target.slot);
        int ok=0;
        if(row && !row->shared && !strcmp(row->id,target.id) && row->favorite==target.favorite){
            char path[48];
            snprintf(path,sizeof(path),"devices/%s/edit",row->id);
            cJSON *result=wire_api(path,row->favorite?"{\"favorite\":false}":"{\"favorite\":true}");
            ok=YES(result,"ok");
            cJSON_Delete(result);
        }
        live.error=ok?HS_OK:HS_ERROR_FAVORITE;
    }
    return 1;
}
static int loop(void) {
    DWORD last=GetTickCount(), last_status=last;
    transfer_online();
    live.state=HS_ON;
    publish();
    while (!classic_cancelled() && !failed) {
        commands();
        if(live.adapterError==TAP_CLEANUP)return HS_ERROR_NETCARD;
        int reason=transfer_tick();
        if (reason || classic_cancelled()) return reason;
        DWORD at=GetTickCount();
        if (directory_request() || at-last>=10000) {
            int status=refresh();
            if (status) return status;
            network_refresh();
            for (int i=0;i<live.count;i++) {
                ClassicDevice *d=&live.devices[i];
                ExitSelection grant;
                if (!d->shared || !exit_client_grant(d->slot,&grant)) continue;
                memcpy(d->share,grant.share,sizeof(d->share));
                d->version=grant.version; d->until=grant.until;
            }
            sync_lock();
            nets_sync(&live,&netNow,selfId);
            live.refreshing=0;
            last=at=GetTickCount();
            for (int i=0;i<published.count;i++) {
                const ClassicDevice *old=&published.devices[i];
                if (!same_peer(old->slot,old->id)) direct_forget(old->slot);
            }
            if (live.udpPeer && (!same_peer(live.udpPeer,mappedId) || !permitted(live.udpPeer,live.udpPort))) {
                stop_mapping(); live.error=HS_NO_ACCESS;
            }
        }
        poll_ping(at);
        network_tick();
        if(live.adapterError==TAP_CLEANUP)return HS_ERROR_NETCARD;
        direct_tick();
        secure_tick(secure,carry,NULL,uptime());
        game_tick();
        if (at-last_status>=400) {
#ifdef CLASSIC_LOOPBACK_TEST
            for(int i=1;i<16;i++)live.fixturePaths[i]=direct_active(i);
#endif
            for (int i=0; i<live.count; i++) {
                ClassicDevice *d=&live.devices[i];
                d->direct=direct_active(d->slot);
                d->fallback=direct_fallback(d->slot);
                d->probing=direct_granted(d->slot);
                d->sent=-1;
                for (int j=0;j<CLASSIC_MAX;j++)
                    if (ways[j].slot==d->slot && at-ways[j].at<15000) d->sent=ways[j].direct;
                d->changed=secure_refused(secure,d->slot);
                if (!secure_code(secure,d->slot,d->code)) d->code[0]=0;
            }
            publish();
            last_status=at;
        }
        unsigned char p[2049];
        int n=wire_read(p,live.adapter || live.providing || lan_sharing() || provider_serving()?2:live.udpPort?8:25);
        if (n<0) return HS_ERROR_NETWORK;
        if (!n) continue;
        if (n>=5 && !memcmp(p,"HDP1",4)) control(p,n);
        /* Nothing unprotected is accepted from another device. */
        else if (secure_relayed(p,n)) classic_sealed(secure_relayed(p,n),p+SECURE_HEAD,n-SECURE_HEAD);
    }
    return failed;
}
static int retry_wait(void) {
    DWORD start=GetTickCount(), delay=(DWORD)retryDelay*1000;
    while (!classic_cancelled()) {
        DWORD elapsed=GetTickCount()-start;
        if (elapsed>=delay) break;
        int seconds=(int)((delay-elapsed+999)/1000);
        if (live.retrySeconds!=seconds) {
            live.retrySeconds=seconds;
            publish();
        }
        Sleep(50);
    }
    live.retrySeconds=0;
    publish();
    return !classic_cancelled();
}
/* Reuse the authenticated session, never the password or an old ticket. */
static int connected_session(void) {
    if (!store_installation(identity,installation) || !store_keys(identity,&keys)) return HS_ERROR_SETUP;
    if (!lock_begin(identity)) { live.lockDamaged=1; return HS_ERROR_LOCK; }
    live.loginDays=14;
    // Only this login can retry, and handshake pins the device ID and slot.
    NetworkResume resume={0};
    set_consent(initialMode);
    int status=HS_OK;
    while (!classic_cancelled()) {
        unsigned long server=0,lan=0;
        failed=0;
        status=handshake(&server,&lan);
        if (status==HS_OK && !classic_cancelled()) {
            status=refresh();
            if (!status && !protect()) status=HS_ERROR_SETUP;
            if (!status && !classic_cancelled()) {
                MultiByteToWideChar(CP_UTF8,0,owner_name,-1,live.account,129);
                live.adapterAlways=!borrowed && prefs_adapter(identity);
                direct_open(live.self,live.directMode!=HS_DIRECT_OFF,server,lan);
                nets_begin(live.self);
                lock(); netNow=netWanted; netChanged=1; unlock();
                network_begin(&live,selfId,server,&resume);
                status=loop();
            }
        }
        nets_end();
        network_end(&resume);
        if(live.adapterError==TAP_CLEANUP)status=HS_ERROR_NETCARD;
        transfer_offline();
        end_ping();
        stop_mapping();
        direct_close();
        secure_free(secure); secure=NULL;
        wire_close();
        /* Close the command queue atomically with changing the visible state.
         * A queued opt-out still clears the stored grant on a dropped socket. */
        lock();
        int mode=selectedMode;
        int clearAdapter=networkRequest.pending==CARD_FORGET ||
            (networkRequest.pending==CARD_STOP && live.adapterAlways && !borrowed);
        selectedMode=HS_DIRECT_SAVED;
        /* A manual stop may have raced the socket closing. It takes priority. */
        if(networkRequest.pending==HOST_STOP)resume.providing=0;
        if(networkRequest.pending==EXIT_STOP || networkRequest.pending==CARD_STOP)
            SecureZeroMemory(&resume.selected,sizeof(resume.selected));
        networkRequest.pending=mapping.pending=request=check_update=requestedDays=0;
        reloadRequested=0;
        free(lockRequest); lockRequest=NULL;
        SecureZeroMemory(&favoriteRequest,sizeof(favoriteRequest));
        published.state=(!classic_cancelled() && status==HS_ERROR_NETWORK && retryDelay)?HS_RETRY:HS_STOPPING;
        unlock();
        if(clearAdapter)save_adapter(0);
        if (!borrowed && (mode==HS_DIRECT_OFF || mode==HS_DIRECT_ONCE)) set_consent(HS_DIRECT_OFF);
        if (status!=HS_ERROR_NETWORK || !retryDelay || classic_cancelled()) break;
        int keep=live.directMode==HS_DIRECT_ALWAYS && prefs_consent(identity,HS_DIRECT_SAVED)==HS_DIRECT_ALWAYS;
        int days=live.loginDays,saveError=live.adapterSaveError;
        memset(&live,0,sizeof(live));
        live.adapterSaveError=saveError;
        live.loginDays=days;
        live.state=HS_RETRY;
        live.pingMs=-1;
        live.directMode=keep ? HS_DIRECT_ALWAYS : HS_DIRECT_OFF;
        if (!retry_wait()) break;
    }
    SecureZeroMemory(&resume,sizeof(resume));
    return status;
}
static unsigned __stdcall run(void *ignored) {
    (void)ignored;
    WSADATA w;
    int status=HS_ERROR_SETUP;
    memset(&live,0,sizeof(live));
    live.pingMs=-1;
    failed=awaiting=selfSlot=0;
    probeMode=trusting=0;
    memset(ways,0,sizeof(ways));
    if (borrowed) {
        WireLogin login;
        status=HS_ERROR_LOGIN;
        if (wire_account(&login)) {
            memcpy(identity,login.account,sizeof(identity));
            strcpy(owner_name,login.username);
            status=connected_session();
        }
        SecureZeroMemory(&login,sizeof(login));
        wire_close();
    } else if (!WSAStartup(MAKEWORD(2,2),&w)) {
        if (!wire_init()) status=HS_ERROR_TLS;
        else {
            status=authenticate();
            if (!status && !classic_cancelled()) status=connected_session();
            wire_close();
            if (identity[0]) cJSON_Delete(wire_api("logout","{}"));
        }
        wire_free();
        WSACleanup();
    }
    SecureZeroMemory(password,sizeof(password));
    SecureZeroMemory(username,sizeof(username));
    SecureZeroMemory(owner_name,sizeof(owner_name));
    SecureZeroMemory(identity,sizeof(identity));
    SecureZeroMemory(selfId,sizeof(selfId));
    SecureZeroMemory(installation,sizeof(installation));
    SecureZeroMemory(&keys,sizeof(keys));
    lock_end();
    SecureZeroMemory(access_list,sizeof(access_list));
    int saveError=live.adapterSaveError;
    memset(&live,0,sizeof(live));
    live.adapterSaveError=saveError;
    live.pingMs=-1;
    live.error=classic_cancelled() && status!=HS_ERROR_NETCARD?HS_OK:status;
    if(status==HS_ERROR_NETCARD)live.adapterError=TAP_CLEANUP;
    publish();
    return 0;
}

static int ready(void) {
    if (worker) {
        if (WaitForSingleObject(worker,0)!=WAIT_OBJECT_0) return 0;
        CloseHandle(worker); worker=NULL;
    }
    return 1;
}
static int start_worker(int direct) {
    InterlockedExchange(&cancelled,0);
    lock();
    request=mapping.pending=check_update=networkRequest.pending=requestedDays=0;
    initialMode=direct;
    selectedMode=HS_DIRECT_SAVED;
    memset(&published,0,sizeof(published));
    published.state=HS_LOGIN;
    published.pingMs=-1;
    unlock();
    worker=(HANDLE)_beginthreadex(NULL,0,run,NULL,0,NULL);
    if (worker) return 1;
    lock(); published.state=HS_OFF; published.error=HS_ERROR_SETUP; unlock();
    return 0;
}
int classic_connect(int direct) {
    /* The last one published its end just before it returned. */
    if (worker) WaitForSingleObject(worker,2000);
    if (!ready()) return 0;
    borrowed=1; retryDelay=0;
    return start_worker(direct);
}
static int begin_login(const WCHAR *name, const WCHAR *pass, int sharedDirect, int browser) {
    if ((!browser && (!name || !pass || !name[0] || !pass[0] || wcslen(name)>24 || wcslen(pass)>1024)) ||
        sharedDirect<HS_DIRECT_SAVED || sharedDirect>HS_DIRECT_ALWAYS) return 0;
    if (!ready()) return 0;
    borrowed=0;
    browserMode=browser;
    if (!browser && (!WideCharToMultiByte(CP_UTF8,0,name,-1,username,sizeof(username),NULL,NULL) ||
        !WideCharToMultiByte(CP_UTF8,0,pass,-1,password,sizeof(password),NULL,NULL))) {
        SecureZeroMemory(password,sizeof(password));
        return 0;
    }
    retryDelay=classic_retry_seconds();
    if (start_worker(sharedDirect)) return 1;
    SecureZeroMemory(password,sizeof(password));
    return 0;
}
int classic_login(const WCHAR *name, const WCHAR *pass, int sharedDirect) {
    return begin_login(name,pass,sharedDirect,0);
}
int classic_browser_login(int sharedDirect) {
    return begin_login(NULL,NULL,sharedDirect,1);
}
void classic_logout(void) {
    InterlockedExchange(&cancelled,1);
    lock(); if (published.state!=HS_OFF) published.state=HS_STOPPING; unlock();
}
int classic_set_retry(int seconds) {
    lock();
    int available=published.state==HS_OFF;
    unlock();
    return available && prefs_delay_save(seconds);
}
int classic_check_update(void) {
    lock();
    int ok=published.state==HS_ON && !check_update && published.update.state!=REVIEW_BUSY;
    if (ok) check_update=1;
    unlock();
    return ok;
}
int classic_set_duration(int days) {
    for (size_t i=0;i<sizeof(classic_durations)/sizeof(classic_durations[0]);i++) {
        if (days!=classic_durations[i]) continue;
        lock();
        int ok=published.state==HS_ON && !published.durationBusy;
        if (ok) {
            requestedDays=days;
            published.durationBusy=1;
        }
        unlock();
        return ok;
    }
    return 0;
}
int classic_reload(const ClassicDevice *target) {
    lock();
    int ok=published.state==HS_ON && !published.refreshing && !reloadRequested;
    if(ok && target){
        const ClassicDevice *row=lookup(&published,target->slot);
        ok=row && !row->shared && row->favorite==target->favorite && !memcmp(row->id,target->id,sizeof(row->id));
        if(ok)favoriteRequest=*row;
    }
    if(ok){
        reloadRequested=target?2:1;
        published.refreshing=1;
    }
    unlock();
    return ok;
}
int classic_set_direct(int mode) {
    lock();
    int ok=published.state==HS_ON && mode>=HS_DIRECT_OFF && mode<=HS_DIRECT_ALWAYS &&
        (selectedMode==HS_DIRECT_SAVED || mode==HS_DIRECT_OFF);
    if (ok) selectedMode=mode;
    unlock();
    return ok;
}
int classic_probe(int peer,int count,int how) {
    lock();
    const ClassicDevice *d=lookup(&published,peer);
    int ok=published.state==HS_ON && !request && !published.pingActive && d && d->online &&
        !d->shared==!how && peer!=published.self && count>=0;
    if (ok) {
        request=peer; requestedCount=count; requestedMode=how;
        memcpy(requestedId,d->id,sizeof(requestedId));
        published.pingPeer=peer; published.pingActive=1; published.pingMs=-1;
        published.pingSent=published.pingReceived=0;
    }
    unlock();
    return ok;
}
void classic_set_net(const ClassicNet *set) {
    lock(); netWanted=*set; netChanged=1; unlock();
}
int classic_lock(const char *text) {
    char *copy=_strdup(text);
    lock();
    int ok=copy && published.state==HS_ON && !lockRequest;
    if (ok) { lockRequest=copy; free(lockAnswer); lockAnswer=NULL; }
    unlock();
    if (!ok) free(copy);
    return ok;
}
char *classic_lock_answer(void) {
    lock();
    char *text=lockAnswer; lockAnswer=NULL;
    unlock();
    return text;
}
int classic_ping_series(int peer,int count) { return classic_probe(peer,count,PING_OWN); }
int classic_ping(int peer) { return classic_ping_series(peer,1); }
void classic_stop_ping(void) {
    lock();
    if (published.state==HS_ON) request=-1;
    unlock();
}
int classic_restore(const ExitSelection *exit) {
    lock();
    int ok=published.state==HS_ON && !published.networkBusy && !networkRequest.pending && published.adapter && !published.providing;
    if (ok) {
        restoring=*exit;
        memset(&networkRequest,0,sizeof(networkRequest));
        networkRequest.pending=EXIT_RESTORE;
        published.networkBusy=1;
    }
    unlock();
    return ok;
}
int classic_network(int action,const ClassicDevice *peer) {
    if (action==TRUST_DEVICE) {
        lock(); trusting=peer->slot; unlock();
        return 1;
    }
    lock();
    int ok=published.state==HS_ON && !published.networkBusy && !networkRequest.pending &&
           !mapping.pending && action>=CARD_START && action<=EXIT_SWITCH;
    if(action==CARD_START)ok=ok && !published.adapter && !published.udpPort;
    else if(action==CARD_ALWAYS)ok=ok && !published.adapterAlways && !published.udpPort;
    else if(action==CARD_FORGET)ok=ok && (published.adapterAlways || published.adapterSaveError);
    else if(action==HOST_START)ok=ok && !published.providing && !published.exitPeer && !published.routed;
    else if(action==HOST_STOP)ok=ok && published.providing;
    else if(action!=EXIT_SEARCH || !borrowed)ok=ok && published.adapter;
    if(action==EXIT_CONNECT || action==EXIT_SWITCH || (action==EXIT_SEARCH && !borrowed))ok=ok && !published.providing;
    if(action==EXIT_CONNECT || action==EXIT_SWITCH){
        const ClassicDevice *d=peer?lookup(&published,peer->slot):NULL;
        ok=ok && (!published.exitPeer || action==EXIT_SWITCH) && d && d->online && d->exitOffered &&
           !memcmp(peer->id,d->id,sizeof(d->id)) && d->slot!=published.self;
    }
    if(ok){
        memset(&networkRequest,0,sizeof(networkRequest));
        networkRequest.pending=action;
        if(action==EXIT_CONNECT || action==EXIT_SWITCH){
            networkRequest.peer=peer->slot;
            memcpy(networkRequest.id,peer->id,sizeof(networkRequest.id));
        }
        published.networkBusy=1;
    }
    unlock();
    return ok;
}
int classic_udp(int peer,int port,int localPort) {
    lock();
    const ClassicDevice *d=lookup(&published,peer);
    int ok=published.state==HS_ON && !published.adapter && !published.networkBusy && (!mapping.pending || !port) &&
        (!peer || (d && d->online && peer!=published.self));
    if (ok) {
        mapping.peer=peer; mapping.port=port; mapping.local=localPort; mapping.pending=1;
        if (d) memcpy(mapping.id,d->id,sizeof(mapping.id));
        else memset(mapping.id,0,sizeof(mapping.id));
    }
    unlock();
    return ok;
}
void classic_shutdown(void) {
    classic_logout();
    if (worker && WaitForSingleObject(worker,4500)==WAIT_OBJECT_0) {
        CloseHandle(worker);
        worker=NULL;
    }
}
int classic_selftest(void) {
    WSADATA w;
    if (WSAStartup(MAKEWORD(2,2),&w)) return 0;
    int ok=slot("10.203.1.2")==258 && !slot("10.203.0.0") && !slot("10.203.255.254") &&
        !slot("10.203.01.2") && !slot("10.199.1.2") && !classic_ping(123) && !classic_udp(2,4000,4000);
    live.self=12; live.count=1; live.devices[0].slot=42; live.devices[0].online=1;
    ok=ok && permitted(42,0);
    live.devices[0].shared=1;
    strcpy(access_list[0],"tcp:1800;udp:19132,33333");
    ok=ok && !permitted(42,0) && !permitted(42,1800) && permitted(42,19132) && permitted(42,33333)
        && !permitted(42,3333) && !permitted(12,33333);
    memset(&live,0,sizeof(live));
    if (!ok || !network_selftest() || !game_selftest() || !transfer_selftest() || !release_selftest()) {WSACleanup();return 0;}
    if (!wire_selftest()) {WSACleanup();return 0;}
    ok=wire_init() && password_selftest() && direct_selftest() && secure_selftest() && store_selftest() &&
        sign_selftest() && lock_selftest() && lan_selftest() && hosts_selftest() && nets_selftest();
    wire_free();
    WSACleanup();
    return ok;
}
