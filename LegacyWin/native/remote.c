/* See remote.h. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "remote.h"
#include "offer.h"
#include "serve.h"
#include "store.h"

#define FIELD(o,k) cJSON_GetObjectItemCaseSensitive((o),(k))
/* These open this device to others. The first time is confirmed here. */
static const char *const OPENING[]={"advertise-exit-node","advertise-routes"};
/* Of these, every new entry is confirmed here. */
static const char *const LISTS[]={"drive","serve"};
static const struct { const char *name; int standard; } SWITCHES[]={{"accept-dns",1},{"accept-routes",0},{"report-posture",0}};
enum { PAUSE=300000, SETTLE=12000, ROUNDS=3 };

static struct {
    char account[25],revision[25];
    cJSON *values;                 /* of the network */
    cJSON *agreed,*problems,*open; /* of the requests */
    cJSON *offers[2];              /* drive and serve, see offer.h */
    char *said,*asked_body;
    int paused; DWORD wait;        /* after an answer that says nothing */
    int asking,again,round,told;
    unsigned turn;
    cJSON *todo;                   /* {n,v,yes} */
} r;

static int wanted(const cJSON *v) {
    if (cJSON_IsString(v)) return *v->valuestring!=0;
    if (cJSON_IsArray(v)) return v->child!=NULL;
    return cJSON_IsTrue(v);
}
static int opening(const char *name) {
    for (int i=0;i<2;i++) if (!strcmp(OPENING[i],name)) return 1;
    return 0;
}
static int listed(const char *name) { return !strcmp(name,"drive")?0:!strcmp(name,"serve")?1:-1; }
static void put_item(cJSON *o,const char *name,cJSON *v) {
    cJSON_DeleteItemFromObjectCaseSensitive(o,name);
    cJSON_AddItemToObject(o,name,v);
}
static cJSON *read_file(const WCHAR *end,int limit) {
    WCHAR name[40];
    char *text=malloc(limit+1);
    cJSON *v=NULL;
    if (!text) abort();
    wsprintfW(name,L"vpn\\%hs.%s",r.account,end);
    int n=A.demo?0:store_read(name,NULL,text,limit);
    if (n>0) { text[n]=0; v=cJSON_Parse(text); }
    free(text);
    if (!cJSON_IsObject(v)) { cJSON_Delete(v); v=cJSON_CreateObject(); }
    return v;
}
static int write_file(const WCHAR *end,const cJSON *v) {
    WCHAR name[40];
    char *text=cJSON_PrintUnformatted(v);
    if (!text) abort();
    wsprintfW(name,L"vpn\\%hs.%s",r.account,end);
    int ok=A.demo || store_write(name,NULL,text,(int)strlen(text));
    cJSON_free(text);
    return ok;
}
static void save(void) {
    cJSON *v=cJSON_CreateObject();
    cJSON_AddItemReferenceToObject(v,"agreed",r.agreed);
    cJSON_AddItemReferenceToObject(v,"problems",r.problems);
    cJSON_AddItemReferenceToObject(v,"open",r.open);
    write_file(L"remote",v);
    cJSON_Delete(v);
}
static cJSON *part(cJSON *from,const char *name,int list) {
    cJSON *v=cJSON_DetachItemFromObjectCaseSensitive(from,name);
    if (list?cJSON_IsArray(v):cJSON_IsObject(v)) return v;
    cJSON_Delete(v);
    return list?cJSON_CreateArray():cJSON_CreateObject();
}
static int agreed(const char *name) {
    const cJSON *v;
    cJSON_ArrayForEach(v,r.agreed) if (cJSON_IsString(v) && !strcmp(v->valuestring,name)) return 1;
    return 0;
}
static void agree(const char *name) { if (!agreed(name)) cJSON_AddItemToArray(r.agreed,cJSON_CreateString(name)); }

static int attached; /* counts, so that a command knows its account has gone */
void remote_attach(const char *account) {
    if (strcmp(r.account,account)) {
        attached++;
        cJSON_Delete(r.values); cJSON_Delete(r.agreed); cJSON_Delete(r.problems); cJSON_Delete(r.open);
        cJSON_Delete(r.offers[0]); cJSON_Delete(r.offers[1]);
        lstrcpynA(r.account,account,sizeof(r.account));
        r.values=read_file(L"network",65535);
        cJSON *saved=read_file(L"remote",1<<20);
        r.agreed=part(saved,"agreed",1);
        r.problems=part(saved,"problems",0);
        r.open=part(saved,"open",0);
        cJSON_Delete(saved);
        r.offers[0]=read_file(L"drive",1<<20);
        r.offers[1]=read_file(L"serve",1<<20);
    }
    if (!r.todo) r.todo=cJSON_CreateArray();
    remote_use();
}

/* ---- settings in use ---- */

static int switched(const char *name) {
    const cJSON *v=FIELD(r.values,name);
    for (int i=0;i<3;i++) if (!strcmp(SWITCHES[i].name,name)) return cJSON_IsBool(v)?cJSON_IsTrue(v):SWITCHES[i].standard;
    return 0;
}
static int offered(Net nets[LAN_SHARED]) {
    const cJSON *v;
    int n=0;
    cJSON_ArrayForEach(v,FIELD(r.values,"advertise-routes"))
        if (n<LAN_SHARED && cJSON_IsString(v) && net_parse(v->valuestring,nets+n)) n++;
    return n;
}
void remote_use(void) {
    ClassicNet set={0};
    set.shields=A.shields;
    set.names=switched("accept-dns");
    set.routes=switched("accept-routes");
    set.posture=switched("report-posture");
    set.count=offered(set.nets);
    set.listener=serve_use(r.offers[1],r.offers[0]);
    set.doorCount=A.shields || !set.listener?0:offer_ports(r.offers[1],r.offers[0],set.doors);
    classic_set_net(&set);
}
cJSON *remote_used(void) {
    cJSON *v=cJSON_CreateObject(),*list;
    Net nets[LAN_SHARED];
    char ip[16],text[20];
    core_chosen(ip);
    cJSON_AddBoolToObject(v,"shields-up",A.shields);
    cJSON_AddStringToObject(v,"exit-node",ip);
    cJSON_AddBoolToObject(v,"advertise-exit-node",core_sharing());
    cJSON_AddBoolToObject(v,"update-check",A.updateCheck);
    cJSON_AddBoolToObject(v,"auto-update",A.autoUpdate);
    for (int i=0;i<3;i++) cJSON_AddBoolToObject(v,SWITCHES[i].name,switched(SWITCHES[i].name));
    list=cJSON_AddArrayToObject(v,"advertise-routes");
    int n=offered(nets);
    for (int i=0;i<n;i++) { net_text(text,nets[i]); cJSON_AddItemToArray(list,cJSON_CreateString(text)); }
    for (int i=0;i<2;i++) cJSON_AddItemToObject(v,LISTS[i],offer_list(!i,r.offers[i]));
    return v;
}

/* ---- one change ---- */

static struct {
    enum { REST, CALM, CARD, NONE, SHARING } step;
    char to[16]; /* "share", an address or empty */
    DWORD until;
    Applied done;
} job;

static const char *unsaved(void) { return L("无法保存设置。","Could not save the setting."); }
static void finish(const char *error) {
    Applied done=job.done;
    memset(&job,0,sizeof(job));
    A.dirty=1;
    if (done) done(error);
}
static int keep_value(const char *name,cJSON *v) {
    cJSON *next=cJSON_Duplicate(r.values,1);
    put_item(next,name,v);
    if (!r.account[0] || !write_file(L"network",next)) { cJSON_Delete(next); return 0; }
    cJSON_Delete(r.values);
    r.values=next;
    remote_use();
    return 1;
}
static int keep_offers(int i,cJSON *next,int file) {
    if (!r.account[0] || (file && !write_file(i?L"serve":L"drive",next))) { cJSON_Delete(next); return 0; }
    cJSON_Delete(r.offers[i]);
    r.offers[i]=next;
    remote_use();
    return 1;
}
static void step(int s) { job.step=s; job.until=GetTickCount()+SETTLE; }
static void exit_step(void) {
    const char *stuck=L("无法切换出口，请稍后重试。","Could not change the exit. Try again.");
    int share=!strcmp(job.to,"share"),late=(int)(GetTickCount()-job.until)>0;
    switch (job.step) {
    case REST: return;
    case CALM:
        if (!core_settled()) break;
        if (*job.to && !share && !core_net()->adapter) {
            if (!core_adapter(1,1)) break;
            step(CARD);
            return;
        }
        /* The routes of one exit end before this device can serve others. */
        core_exit(-1,0);
        step(NONE);
        return;
    case CARD:
        if (A.changing) break;
        if (!core_net()->adapter) { finish(stuck); return; }
        step(CALM);
        return;
    case NONE:
        if (A.changing || A.exit!=EXIT_NONE || A.full) break;
        if (!share) {
            finish(!*job.to || core_keep(job.to)?NULL:L("没有找到这个出口，或它没有对本机授权。","This exit was not found, or this device may not use it."));
            return;
        }
        core_exit(0,1);
        step(SHARING);
        return;
    case SHARING:
        if (A.exit!=EXIT_SHARE) break;
        finish(NULL);
        return;
    }
    if (late) finish(stuck);
}
int remote_apply(const char *name,const cJSON *value,Applied done) {
    int yes=wanted(value);
    char ip[16];
    const char *error=NULL;
    if (job.step || job.done) return 0;
    if (!strcmp(name,"shields-up")) {
        if (!save_shields(yes)) error=unsaved();
        else { A.shields=yes; remote_use(); }
    } else if (!strcmp(name,"update-check")) {
        if (!save_update_check(yes)) error=unsaved();
        else A.updateCheck=yes;
    } else if (!strcmp(name,"auto-update")) {
        if (!save_auto_update(yes)) error=unsaved();
        else A.autoUpdate=yes;
    } else if (!strcmp(name,"advertise-routes")) {
        cJSON *list=cJSON_CreateArray();
        const cJSON *v;
        int n=0,good=1;
        Net net;
        cJSON_ArrayForEach(v,value) {
            char text[20];
            if (!cJSON_IsString(v) || !net_parse(v->valuestring,&net) || ++n>LAN_SHARED) { good=0; break; }
            net_text(text,net);
            cJSON_AddItemToArray(list,cJSON_CreateString(text));
        }
        if (!good) {
            cJSON_Delete(list);
            error=L("请填写私有局域网的网络地址和前缀长度，避开组网地址。","Enter private networks such as 192.168.1.0/24, apart from the mesh.");
        } else if (!keep_value(name,list)) error=unsaved();
    } else if (!strcmp(name,"accept-dns") || !strcmp(name,"accept-routes") || !strcmp(name,"report-posture")) {
        if (!keep_value(name,cJSON_CreateBool(yes))) error=unsaved();
    } else if (!strcmp(name,"advertise-exit-node") || !strcmp(name,"exit-node")) {
        int share=name[0]=='a';
        job.done=done;
        if (!yes && (share?!core_sharing():!core_chosen(ip) && !A.full)) { finish(NULL); return 1; }
        lstrcpynA(job.to,!yes?"":share?"share":value->valuestring,sizeof(job.to));
        step(CALM);
        return 1;
    } else if (listed(name)>=0) {
        int i=listed(name);
        cJSON *next=offer_wanted(!i,r.offers[i],value,&error);
        if (next && !keep_offers(i,next,1)) error=unsaved();
    } else error=L("此设备不支持这项设置。","This device does not support this setting.");
    A.dirty=1;
    if (done) done(error);
    return 1;
}

/* ---- requests of the user center ---- */

static void settled(const char *name,const char *problem) {
    if (problem) put_item(r.problems,name,cJSON_CreateString(problem));
    else cJSON_DeleteItemFromObjectCaseSensitive(r.problems,name);
    cJSON_DeleteItemFromObjectCaseSensitive(r.open,name);
    save();
}
static void hold(const char *name,const cJSON *v) {
    put_item(r.problems,name,cJSON_CreateString("waiting"));
    put_item(r.open,name,cJSON_Duplicate(v,1));
    save();
}
static void pause_reports(void) { r.paused=1; r.wait=GetTickCount(); }
static int revision_ok(const char *s) { return !*s || (strlen(s)==24 && strspn(s,"0123456789abcdef")==24); }
static void reported(Reply *reply,int here UNUSED,const char *s UNUSED,int turn) {
    if ((unsigned)turn!=r.turn) return;
    r.asking=0;
    const cJSON *revision=FIELD(reply->data,"revision"),*set=FIELD(reply->data,"set"),*v;
    if (reply->expired) { session_over(); return; }
    if (!reply->ok || !cJSON_IsString(revision) || !revision_ok(revision->valuestring) || !cJSON_IsObject(set)) { pause_reports(); return; }
    free(r.said);
    r.said=r.asked_body; r.asked_body=NULL;
    strcpy(r.revision,revision->valuestring);
    r.again=set->child!=NULL;
    cJSON_ArrayForEach(v,set) {
        cJSON *one=cJSON_CreateObject();
        cJSON_AddStringToObject(one,"n",v->string);
        cJSON_AddItemToObject(one,"v",cJSON_Duplicate(v,1));
        cJSON_AddItemToArray(r.todo,one);
    }
}
/* Sends the next report, if the server has something to say or does not know this yet. */
static void report(void) {
    const Device *own=own_device(A.myIp);
    const char *asked=own?jstr(own->meta,"settings"):"";
    cJSON *used,*body,*v,*next;
    int changed=0;
    if (!own || r.round>=ROUNDS) return;
    used=remote_used();
    for (int i=0;i<2;i++)
        if (wanted(FIELD(used,OPENING[i])) && !agreed(OPENING[i])) { agree(OPENING[i]); changed=1; }
    /* Done here in the meantime. */
    for (v=r.problems->child;v;v=next) {
        next=v->next;
        if (!strcmp(v->string,"advertise-routes") || listed(v->string)>=0 || !wanted(FIELD(used,v->string))) continue;
        cJSON_Delete(cJSON_DetachItemViaPointer(r.problems,v)); changed=1;
    }
    for (v=r.open->child;v;v=next) {
        next=v->next;
        if (FIELD(r.problems,v->string)) continue;
        cJSON_Delete(cJSON_DetachItemViaPointer(r.open,v)); changed=1;
    }
    if (changed) save();
    body=cJSON_CreateObject();
    cJSON_AddStringToObject(body,"deviceId",own->id);
    cJSON_AddStringToObject(body,"revision",r.revision);
    cJSON_AddItemToObject(body,"used",used);
    cJSON_AddItemToObject(body,"problems",cJSON_Duplicate(r.problems,1));
    char *text=cJSON_PrintUnformatted(body);
    if (!text) abort();
    if (r.paused && GetTickCount()-r.wait>=PAUSE) r.paused=0;
    int news=*asked && strcmp(asked,r.revision);
    if (r.paused || (!news && r.said && !strcmp(text,r.said))) { cJSON_Delete(body); cJSON_free(text); return; }
    free(r.asked_body);
    r.asked_body=_strdup(text);
    cJSON_free(text);
    r.round++; r.asking=1;
    api_call("tunnel/settings",body,reported,NULL,(int)r.turn);
}
static void tell_people(void) {
    Person *all=calloc((size_t)A.deviceCount+1,sizeof(*all));
    if (!all) abort();
    for (int i=0;i<A.deviceCount;i++) {
        all[i].slot=A.devices[i].slot;
        lstrcpynA(all[i].ip,A.devices[i].ip,sizeof(all[i].ip));
        lstrcpynA(all[i].name,A.devices[i].name,sizeof(all[i].name));
    }
    serve_people(all,A.deviceCount,A.account);
    free(all);
}
void remote_sync(void) {
    tell_people();
    if (!r.account[0] || r.asking || r.again || r.todo->child || job.step) return;
    r.round=0; r.told=0; r.again=1;
}
int remote_idle(void) { return !r.asking && !r.again && !(r.todo && r.todo->child) && !job.step; }

static char current[40]; /* the request being applied */
static int from_answer;
static void obeyed(const char *error) {
    settled(current,error?"failed":NULL);
    if (from_answer) refresh_devices(NULL,0);
}
static int adapter_ready(void) {
    BOOL admin=FALSE;
    SID_IDENTIFIER_AUTHORITY nt=SECURITY_NT_AUTHORITY;
    PSID group=NULL;
    if (core_net()->adapter) return 1;
    if (AllocateAndInitializeSid(&nt,2,SECURITY_BUILTIN_DOMAIN_RID,DOMAIN_ALIAS_RID_ADMINS,0,0,0,0,0,0,&group)) {
        if (!CheckTokenMembership(NULL,group,&admin)) admin=FALSE;
        FreeSid(group);
    }
    return admin;
}
static void obey(void) {
    cJSON *one=cJSON_DetachItemFromArray(r.todo,0),*used=remote_used();
    const cJSON *v=FIELD(one,"v"),*now;
    lstrcpynA(current,jstr(one,"n"),sizeof(current));
    from_answer=jyes(one,"yes");
    now=FIELD(used,current);
    char added[900];
    int list=listed(current),adds=list>=0 && offer_added(!list,r.offers[list],v,added,sizeof(added));
    if (!now) settled(current,"failed");
    else if (cJSON_Compare(now,v,1)) { settled(current,NULL); if (from_answer) refresh_devices(NULL,0); }
    else if (!from_answer && wanted(v) && (adds || (opening(current) && !agreed(current)) || (!strcmp(current,"exit-node") && !adapter_ready()))) hold(current,v);
    else remote_apply(current,v,obeyed);
    cJSON_Delete(used);
    cJSON_Delete(one);
}
cJSON *remote_open(void) { return r.open?cJSON_Duplicate(r.open,1):cJSON_CreateObject(); }
int remote_answer(const char *name,int yes) {
    cJSON *v=FIELD(r.open,name),*one;
    if (!v) return 0;
    if (!yes) { settled(name,"declined"); refresh_devices(NULL,0); return 1; }
    one=cJSON_CreateObject();
    cJSON_AddStringToObject(one,"n",name);
    cJSON_AddItemToObject(one,"v",cJSON_DetachItemViaPointer(r.open,v));
    cJSON_AddTrueToObject(one,"yes");
    agree(name);
    save();
    cJSON_AddItemToArray(r.todo,one);
    return 1;
}
/* ---- `serve` and `drive` on the command line ---- */

cJSON *remote_offers(int drive) { return r.offers[!drive]?cJSON_Duplicate(r.offers[!drive],1):cJSON_CreateObject(); }
int remote_adds(const char *name,const cJSON *list,char *out,int size) {
    int i=listed(name);
    *out=0;
    return i>=0 && offer_added(!i,r.offers[i],list,out,size);
}
static void drop_list(const char *name) { /* an older request for the same list is pointless now */
    if (FIELD(r.open,name)) settled(name,"declined");
    else if (FIELD(r.problems,name)) settled(name,NULL);
}
const char *remote_offer(const cJSON *request) {
    int i=listed(jstr(request,"do")),hold_=jyes(request,"hold");
    const char *error;
    if (!r.account[0]) return remote_offline();
    cJSON *next=offer_change(!i,r.offers[i],request,&error);
    if (!next) return error;
    if (!keep_offers(i,next,!hold_)) return unsaved();
    drop_list(LISTS[i]);
    remote_sync();
    return NULL;
}
int remote_attached(void) { return attached; }
void remote_put_back(int when,const char *port,const cJSON *before) {
    if (when!=attached) return;
    cJSON *next=cJSON_Duplicate(r.offers[1],1);
    cJSON_DeleteItemFromObjectCaseSensitive(next,port);
    if (before) cJSON_AddItemToObject(next,port,cJSON_Duplicate(before,1));
    if (!r.account[0] || !keep_offers(1,next,1)) return;
    remote_sync();
}
static DO(answered) { remote_answer(s,n); }
/* One question at a time, and never over another one. */
static void ask_remote(void) {
    const cJSON *first=r.open->child,*v;
    char words[1600],list[900]="";
    if (!first) return;
    if (!strcmp(first->string,"exit-node")) {
        const char *ip=cJSON_IsString(first)?first->valuestring:"";
        const Device *d=own_device(ip);
        if (!d) d=shared_device(ip);
        snprintf(list,420,d?"%.380s (%s)":"%.380s",d?d->name:ip,ip);
        snprintf(words,sizeof(words),L("用户中心请求让本机使用出口 %s。需要启用虚拟网卡并保持开启，是否继续？",
            "The user center asks this PC to use %s as its exit node. This turns on the virtual adapter and keeps it on. Continue?"),list);
    } else if (!strcmp(first->string,"advertise-routes")) {
        cJSON_ArrayForEach(v,first) if (cJSON_IsString(v) && strlen(list)+strlen(v->valuestring)+3<420) {
            if (*list) strcat(list,", ");
            strcat(list,v->valuestring);
        }
        snprintf(words,sizeof(words),L("用户中心请求共享本机所在的局域网 %s。你的其他设备将能通过这台电脑访问其中的打印机、路由器和电脑。是否允许？",
            "The user center asks this PC to share its local network %s. Your other devices could then reach printers, routers and computers there through this PC. Allow it?"),list);
    } else if (listed(first->string)>=0) {
        int i=listed(first->string);
        offer_added(!i,r.offers[i],first,list,sizeof(list));
        snprintf(words,sizeof(words),i?
            L("用户中心请求向你的其他设备开放本机的这些服务：\n%s\n是否允许？","The user center asks this device to serve these to your other devices:\n%s\nAllow it?"):
            L("用户中心请求共享这些文件夹，你的其他设备将能读取、修改和删除其中的文件：\n%s\n是否允许？","The user center asks this device to share these folders. Your other devices could read, change and delete the files:\n%s\nAllow it?"),list);
    } else {
        lstrcpynA(words,L("用户中心请求让本机提供出口。同账号设备和获得授权的其他账号将使用这台电脑的公网地址，会消耗本机流量，并对外显示本机的公网 IP。是否允许？",
            "The user center asks this PC to run as an exit node. Your devices and other authorized accounts would use this PC\xe2\x80\x99s public IP. This uses your data and exposes your public IP to sites. Allow it?"),sizeof(words));
    }
    ask_either(words,ACT(answered,first->string,1),ACT(answered,first->string,0));
}

/* ---- the lock of the account ---- */

static void (*locked)(const cJSON*);
static DWORD locked_at;
static struct { int count; char key[64][65]; } seen;
const char *remote_offline(void) { return L("尚未连接。先运行 hahascale up。","Not connected. Run hahascale up first."); }
int remote_lock(cJSON *request,void (*done)(const cJSON *reply)) {
    char *text=cJSON_PrintUnformatted(request);
    cJSON_Delete(request);
    if (!text) abort();
    free(classic_lock_answer());
    int ok=!locked && classic_lock(text);
    cJSON_free(text);
    if (ok) { locked=done; locked_at=GetTickCount(); }
    return ok;
}
static void lock_tick(void) {
    if (!locked) return;
    char *text=classic_lock_answer();
    if (!text && GetTickCount()-locked_at<60000) return;
    cJSON *reply=text?cJSON_Parse(text):NULL;
    void (*done)(const cJSON*)=locked;
    locked=NULL;
    free(text);
    done(reply);
    cJSON_Delete(reply);
}
static void signed_now(const cJSON *reply) {
    const char *error=jstr(FIELD(reply,"error"),english?"en":"zh");
    if (*error) say(error);
    refresh_devices(NULL,0);
}
static void ask_unsigned(void);
static DO(sign_device) {
    /* id, a space, key */
    char id[25];
    cJSON *q=cJSON_CreateObject();
    lstrcpynA(id,s,sizeof(id));
    cJSON_AddStringToObject(q,"do","sign");
    cJSON_AddStringToObject(q,"target",id);
    cJSON_AddStringToObject(q,"key",s+25);
    if (!remote_lock(q,signed_now)) say(remote_offline());
}
static DO(next_unsigned) { ask_unsigned(); }
/* A signing device asks its user about each new device once per start. */
static void ask_unsigned(void) {
    const ClassicSnapshot *net=core_net();
    for (int i=0;i<net->waitingCount;i++) {
        const LockDevice *d=net->waiting+i;
        int known=seen.count==64;
        char code[26],words[900],target[96];
        for (int j=0;j<seen.count;j++) known|=!strcmp(seen.key[j],d->key);
        if (known) continue;
        strcpy(seen.key[seen.count++],d->key);
        snprintf(code,sizeof(code),"%.4s %.4s %.4s %.4s %.4s",d->key,d->key+4,d->key+8,d->key+12,d->key+16);
        snprintf(target,sizeof(target),"%s %s",d->id,d->key);
        snprintf(words,sizeof(words),L("新设备“%s”（%s）想要加入。设备锁已开启，签名前它不能与其他设备通信。\n密钥：%s\n请与那台设备上 hahascale lock status 显示的密钥核对。是否签名？",
            "The device \xe2\x80\x9c%s\xe2\x80\x9d (%s) wants to join. The lock keeps it out until you sign it.\nKey: %s\nCompare the key with hahascale lock status on that device. Sign it?"),d->name,d->ip,code);
        ask_either(words,ACT(sign_device,target,0),ACT0(next_unsigned));
        return;
    }
}

void remote_fresh(void) {
    r.turn++;
    r.revision[0]=0;
    free(r.said); free(r.asked_body);
    r.said=r.asked_body=NULL;
    r.paused=r.asking=r.again=0; r.told=1;
    cJSON_Delete(r.todo);
    r.todo=cJSON_CreateArray();
    if (job.step) finish(L("无法切换出口，请稍后重试。","Could not change the exit. Try again."));
    if (locked) { void (*done)(const cJSON*)=locked; locked=NULL; done(NULL); }
}
void remote_tick(void) {
    lock_tick();
    exit_step();
    if (job.step || r.asking || !r.account[0]) return;
    if (r.todo->child) { obey(); return; }
    if (r.again) { r.again=0; report(); return; }
    if (r.told || asking() || A.closing || A.paused) return;
    r.told=1;
    ask_remote();
    if (!asking()) ask_unsigned();
}
