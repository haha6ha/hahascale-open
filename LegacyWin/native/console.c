/* What the command `hahascale` asks of the running program, over a pipe that
 * only this Windows user can open: one line of JSON in, lines of JSON out, the
 * last with "done" or "error". Each command has a thread. Everything about the
 * program is read and changed on the window's thread. */
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "console.h"
#include "pipe.h"
#include "remote.h"
#include "tap.h"

#define FIELD(o,k) cJSON_GetObjectItemCaseSensitive((o),(k))
enum { LONGEST=256*1024, PATIENCE=180000 };

typedef struct Talk {
    HANDLE pipe;
    const cJSON *request,*set;
    cJSON *out;        /* the answer */
    char error[700];   /* or why there is none */
    /* for one call on the window's thread */
    void (*f)(struct Talk*);
    int (*what)(void);
    HANDLE ran;
    int yes,n;
    const char *name;
    const cJSON *value;
    char text[400];
} Talk;
static CRITICAL_SECTION one,turn; /* of changes, and of the lock */

/* ---- between the threads ---- */

static void call_here(void *p) { Talk *t=p; t->f(t); SetEvent(t->ran); }
static void on_window(Talk *t,void (*f)(Talk*)) {
    t->f=f;
    win_post(call_here,t);
    WaitForSingleObject(t->ran,INFINITE); /* or until the process ends */
}
static void check_one(Talk *t) { t->yes=t->what(); }
static int is(Talk *t,int (*what)(void)) {
    t->what=what;
    on_window(t,check_one);
    return t->yes;
}
static int settle(Talk *t,DWORD ms,int (*done)(void)) {
    DWORD from=GetTickCount();
    while (!is(t,done)) {
        if (GetTickCount()-from>ms) return 0;
        Sleep(100);
    }
    return 1;
}
static int fail(Talk *t,const char *text) { lstrcpynA(t->error,text,sizeof(t->error)); return 0; }

/* ---- the pipe ---- */

static int tell(Talk *t,cJSON *v) {
    char *text=cJSON_PrintUnformatted(v);
    int ok=text && pipe_write(t->pipe,text,(int)strlen(text),5000) && pipe_write(t->pipe,"\n",1,5000);
    cJSON_free(text);
    cJSON_Delete(v);
    return ok;
}
/* 0 once the command has ended, for example after Ctrl+C. */
static int alive(Talk *t) { return pipe_write(t->pipe,"{\"wait\":true}\n",14,5000); }
static cJSON *read_request(HANDLE pipe) {
    char *data=malloc(LONGEST+1);
    cJSON *v=NULL;
    int n=0,k;
    if (!data) abort();
    do {
        k=n<LONGEST?pipe_read(pipe,data+n,min(4096,LONGEST-n),5000):0;
        if (k>0) n+=k;
    } while (k>0 && data[n-1]!='\n');
    if (k>0) { data[n]=0; if (strlen(data)==(size_t)n) v=cJSON_Parse(data); }
    free(data);
    return v;
}

/* ---- what is in use ---- */

static int idle(void) { return !A.working && !A.changing; }
static int online(void) { return A.session && !A.paused && !A.working && *A.myIp && !strcmp(core_phase(),"on"); }
static int has_ip(void) { return A.session && !A.paused && *A.myIp; }
static int signed_in(void) { return A.session!=0; }
static int is_paused(void) { return A.paused; }
static int signing_in(void) { return A.signingIn; }
static int calm(void) { return idle() || A.signingIn; }
static int listed(void) { return !A.loading; }
static int adapter_on(void) { return A.adapter; }
static int adapter_kept(void) { return A.alwaysAdapter; }

static cJSON *device_row(const Device *d) {
    cJSON *row=cJSON_CreateObject(),*tags,*v;
    int me=!strcmp(d->ip,A.myIp),there=!me && d->online;
    char code[64];
    int safety=core_safety(d->ip,code);
    Path p=core_path(d->ip);
    cJSON_AddStringToObject(row,"id",d->id);
    cJSON_AddStringToObject(row,"ip",d->ip);
    cJSON_AddStringToObject(row,"ipv6",d->ipv6);
    cJSON_AddStringToObject(row,"name",d->name);
    cJSON_AddStringToObject(row,"os",d->os);
    cJSON_AddStringToObject(row,"version",jstr(d->meta,"version"));
    cJSON_AddBoolToObject(row,"online",d->online);
    cJSON_AddBoolToObject(row,"me",me);
    cJSON_AddStringToObject(row,"owner",d->owner);
    cJSON_AddStringToObject(row,"path",there?path_label(p):"");
    cJSON_AddBoolToObject(row,"direct",there && p.direct);
    cJSON_AddBoolToObject(row,"relayed",there && path_relayed(p));
    cJSON_AddBoolToObject(row,"exit_direct",core_exit_path(d->ip)==1);
    cJSON_AddBoolToObject(row,"key_changed",safety==1);
    if (safety<0) cJSON_AddNullToObject(row,"safety");
    else cJSON_AddStringToObject(row,"safety",code);
    tags=cJSON_AddArrayToObject(row,"tags");
    cJSON_ArrayForEach(v,FIELD(d->meta,"labels"))
        if (cJSON_IsString(v) && !strncmp(v->valuestring,"tag:",4)) cJSON_AddItemToArray(tags,cJSON_CreateString(v->valuestring));
    return row;
}
static void net_list(cJSON *to,const char *name,const Net *nets,int n) {
    cJSON *list=cJSON_AddArrayToObject(to,name);
    char text[20];
    for (int i=0;i<n;i++) { net_text(text,nets[i]); cJSON_AddItemToArray(list,cJSON_CreateString(text)); }
}
static cJSON *open_requests(void) {
    cJSON *open=remote_open(),*list=cJSON_CreateArray(),*v,*next;
    char text[900];
    for (v=open->child;v;v=next) {
        cJSON *row=cJSON_CreateObject();
        next=v->next;
        cJSON_AddStringToObject(row,"name",v->string);
        cJSON_AddItemToObject(row,"value",cJSON_Duplicate(v,1));
        if (remote_adds(v->string,v,text,sizeof(text))) {
            cJSON *adds=cJSON_AddArrayToObject(row,"adds");
            for (char *p=strtok(text,"\n");p;p=strtok(NULL,"\n")) cJSON_AddItemToArray(adds,cJSON_CreateString(p));
        } else cJSON_AddItemToObject(row,"adds",cJSON_IsArray(v)?cJSON_Duplicate(v,1):cJSON_CreateArray());
        cJSON_AddItemToArray(list,row);
    }
    cJSON_Delete(open);
    return list;
}
static void status(Talk *t) {
    static const char *const exits[]={"none","share","on","pending","wait","paused","revoked","changed","none"},*const shares[]={"off","once","always"};
    const ClassicSnapshot *net=core_net();
    cJSON *o=cJSON_CreateObject(),*used=remote_used(),*v;
    char ip[16];
    int sharing=core_sharing();
    core_chosen(ip);
    if (sharing) strcpy(ip,"share");
    cJSON_AddStringToObject(o,"version",CLASSIC_FULL_VERSION);
    cJSON_AddStringToObject(o,"state",A.signingIn?"login":!A.session?A.working?"connecting":"out":online()?"on":
                            A.working?"connecting":retrying()?"waiting":"down");
    cJSON_AddStringToObject(o,"user",A.session?A.account:"");
    cJSON_AddStringToObject(o,"ip",has_ip()?A.myIp:"");
    cJSON_AddBoolToObject(o,"adapter",A.adapter);
    cJSON_AddBoolToObject(o,"adapter_always",A.alwaysAdapter);
    v=cJSON_AddObjectToObject(o,"exit");
    cJSON_AddStringToObject(v,"state",exits[A.exit]);
    cJSON_AddStringToObject(v,"ip",ip);
    cJSON_AddStringToObject(v,"name",*ip && !sharing?A.exitName:"");
    cJSON_AddNumberToObject(v,"family",A.family);
    cJSON_AddBoolToObject(v,"blocked",A.full && A.exit!=EXIT_PEER);
    cJSON_AddStringToObject(o,"share",A.session?shares[A.directShare]:"off");
    cJSON_AddBoolToObject(o,"shields",A.shields);
    cJSON_AddBoolToObject(o,"update_check",A.updateCheck);
    cJSON_AddBoolToObject(o,"auto_update",A.autoUpdate);
    v=cJSON_AddObjectToObject(o,"network");
    cJSON_AddItemToObject(v,"offered",cJSON_Duplicate(FIELD(used,"advertise-routes"),1));
    net_list(v,"shared",net->netShared,net->netSharedCount);
    net_list(v,"used",net->netWays,net->netWayCount);
    cJSON_AddNumberToObject(v,"refused",net->netRefused);
    cJSON_AddBoolToObject(v,"failed",net->netFailed && A.adapter);
    cJSON_AddItemToObject(o,"settings",used);
    v=cJSON_AddObjectToObject(o,"extra");
    cJSON_AddItemToObject(v,"remote",open_requests());
    cJSON_AddItemToObject(v,"serve",remote_offers(0));
    cJSON_AddItemToObject(v,"drive",remote_offers(1));
    v=cJSON_AddArrayToObject(v,"unsigned");
    for (int i=0;i<net->waitingCount;i++) {
        cJSON *row=cJSON_CreateObject();
        cJSON_AddStringToObject(row,"name",net->waiting[i].name);
        cJSON_AddStringToObject(row,"ip",net->waiting[i].ip);
        cJSON_AddItemToArray(v,row);
    }
    v=cJSON_AddArrayToObject(o,"devices");
    int udp=-1;
    for (int i=0;i<A.deviceCount+A.sharedCount && has_ip();i++) {
        const Device *d=i<A.deviceCount?A.devices+i:A.shared+i-A.deviceCount;
        if (core_path(d->ip).direct) udp=1;
        cJSON_AddItemToArray(v,device_row(d));
    }
    if (udp>0) cJSON_AddTrueToObject(o,"udp"); else cJSON_AddNullToObject(o,"udp");
    t->out=o;
}
static int same_word(const char *a,const char *b) {
    WCHAR x[420],y[420];
    return *a && MultiByteToWideChar(CP_UTF8,0,a,-1,x,420) && MultiByteToWideChar(CP_UTF8,0,b,-1,y,420) && !lstrcmpiW(x,y);
}
/* By address or name, NULL with the reason in t. */
static const Device *find_device(Talk *t,const char *target) {
    const Device *found=NULL;
    for (int i=0;i<A.deviceCount+A.sharedCount;i++) {
        const Device *d=i<A.deviceCount?A.devices+i:A.shared+i-A.deviceCount;
        if (!same_word(d->ip,target) && !same_word(d->ipv6,target) && !same_word(d->name,target)) continue;
        if (found) { fail(t,L("有多台同名设备，请改用 IP。","Several devices have this name. Use the IP address.")); return NULL; }
        found=d;
    }
    if (!found) snprintf(t->error,sizeof(t->error),"%s%.400s",L("没有找到设备：","No such device: "),target);
    return found;
}

/* ---- the connection ---- */

static void failure(Talk *t) {
    int n=A.bubble?(int)strlen(A.bubble):0;
    int known=n && !(n>=3 && !strcmp(A.bubble+n-3,"\xe2\x80\xa6"));
    fail(t,known?A.bubble:L("暂时无法连接，请检查网络后重试。","Unable to connect. Check your network and try again."));
}
static int not_connected(Talk *t) { return fail(t,remote_offline()); }
static void load(Talk *t UNUSED) { refresh_devices(NULL,0); }
static void fresh_list(Talk *t) { on_window(t,load); settle(t,20000,listed); }
static void toggle(Talk *t) { core_connect(t->n); }
static void begin_sign_in(Talk *t) { t->yes=!A.session && idle(); if (t->yes) core_browser_login(); }
static void take_code(Talk *t) { lstrcpynA(t->text,A.loginCode,sizeof(t->text)); }
static void cancel_sign_in(Talk *t UNUSED) { core_cancel_login(); }
static int sign_in(Talk *t) {
    int shown=0;
    on_window(t,begin_sign_in);
    if (!t->yes) return fail(t,L("hahascale 正忙，请稍后重试。","hahascale is busy. Try again in a moment."));
    while (!is(t,idle)) {
        on_window(t,take_code);
        if (!shown && *t->text) {
            cJSON *v=cJSON_CreateObject();
            shown=1;
            cJSON_AddStringToObject(v,"url",SITE "/user/#/device");
            cJSON_AddStringToObject(v,"code",t->text);
            tell(t,v);
        }
        if (!alive(t)) {
            on_window(t,cancel_sign_in);
            settle(t,PATIENCE,idle);
            return fail(t,L("已取消。","Canceled."));
        }
        Sleep(400);
    }
    if (is(t,online)) return 1;
    on_window(t,failure);
    return 0;
}
static void aside(Talk *t) { t->yes=core_put_aside(t->text); }
static void resume(Talk *t) { core_resume(t->text); }
/* The account that was kept stays in account, empty without one. */
static int put_aside(Talk *t,char account[25]) {
    on_window(t,aside);
    if (!t->yes) return fail(t,L("无法保存当前账号的登录状态，未切换。","Could not keep the current sign-in. Nothing was changed."));
    lstrcpynA(account,t->text,25);
    settle(t,PATIENCE,idle);
    return 1;
}
static void resume_account(Talk *t,const char *account) {
    lstrcpynA(t->text,account,sizeof(t->text));
    on_window(t,resume);
    settle(t,PATIENCE,idle);
}
static int go_online(Talk *t,int login) {
    char account[25];
    /* The start of the program restores the last connection by itself. */
    settle(t,PATIENCE,calm);
    if (is(t,signing_in)) return fail(t,L("hahascale 窗口中正在等待登录，请先完成或取消。","The hahascale window is waiting for a sign-in. Finish or cancel it first."));
    if (login) {
        if (!put_aside(t,account)) return 0;
        if (!sign_in(t)) { if (*account) resume_account(t,account); return 0; }
    } else if (!is(t,signed_in)) {
        if (!sign_in(t)) return 0;
    } else if (is(t,is_paused)) {
        t->n=1; on_window(t,toggle);
        settle(t,PATIENCE,idle);
        if (!is(t,online)) { on_window(t,failure); return 0; }
    }
    fresh_list(t);
    return 1;
}
static void end_retry(Talk *t UNUSED) { if (retrying()) stop_retry(NULL,0); }
static void go_offline(Talk *t) {
    settle(t,PATIENCE,calm);
    if (is(t,signed_in) && !is(t,is_paused) && is(t,idle)) {
        t->n=0; on_window(t,toggle);
        settle(t,PATIENCE,idle);
    }
    on_window(t,end_retry); /* a disconnected device no longer tries by itself */
}
static void sign_out_now(Talk *t UNUSED) { core_sign_out(NULL,0); }

/* ---- accounts ---- */

static void list_accounts(Talk *t) { t->out=cJSON_CreateObject(); cJSON_AddItemToObject(t->out,"accounts",core_accounts()); }
/* The account with this name or number: 1, or 2 for the current one. */
static int find_account(Talk *t,const char *target,char id[25]) {
    const cJSON *v;
    int found=0;
    on_window(t,list_accounts);
    cJSON_ArrayForEach(v,FIELD(t->out,"accounts")) {
        if (found || (strcmp(jstr(v,"id"),target) && !same_word(jstr(v,"name"),target))) continue;
        lstrcpynA(id,jstr(v,"id"),25);
        found=1+jyes(v,"current");
    }
    cJSON_Delete(t->out); t->out=NULL;
    if (!found) snprintf(t->error,sizeof(t->error),"%s%.300s",L("没有登录过这个账号，请用 hahascale login 登录：","Not signed in to this account, use hahascale login: "),target);
    return found;
}
static int switch_to(Talk *t,const char *target) {
    char id[25],old[25];
    settle(t,PATIENCE,idle);
    if (*target) {
        int found=find_account(t,target,id);
        if (!found) return 0;
        if (found==1) {
            if (!put_aside(t,old)) return 0;
            resume_account(t,id);
            if (!is(t,has_ip)) { on_window(t,failure); return 0; }
        }
    }
    on_window(t,list_accounts);
    return 1;
}
static WireLogin dropped;
static void drop_account(Talk *t) { t->yes=core_drop_account(t->text,&dropped); }
static int forget(Talk *t,const char *target) {
    char id[25];
    settle(t,PATIENCE,idle);
    int found=find_account(t,target,id);
    if (!found) return 0;
    if (found==2) return fail(t,L("这是当前账号，请用 hahascale logout 退出。","This is the current account. Use hahascale logout."));
    strcpy(t->text,id);
    on_window(t,drop_account);
    if (t->yes) wire_end(&dropped); /* on the server too, if it answers */
    SecureZeroMemory(&dropped,sizeof(dropped));
    on_window(t,list_accounts);
    return 1;
}

/* ---- settings, one command at a time ---- */

static struct { int over; char error[700]; } change; /* window's thread */
static void applied(const char *error) { change.over=1; lstrcpynA(change.error,error?error:"",sizeof(change.error)); }
static int change_over(void) { return change.over; }
static void begin_change(Talk *t) {
    change.over=0;
    t->yes=remote_apply(t->name,t->value,applied);
}
static void end_change(Talk *t) { lstrcpynA(t->error,change.error,sizeof(t->error)); }
static int apply(Talk *t,const char *name,cJSON *value) {
    DWORD from=GetTickCount();
    for (;;) {
        t->name=name; t->value=value;
        on_window(t,begin_change);
        if (t->yes || GetTickCount()-from>30000) break;
        Sleep(200);
    }
    if (!t->yes || !settle(t,60000,change_over)) fail(t,L("hahascale 正忙，请稍后重试。","hahascale is busy. Try again in a moment."));
    else on_window(t,end_change);
    cJSON_Delete(value);
    return !*t->error;
}
static void turn_adapter(Talk *t) { t->yes=core_adapter(t->n,1); }
static void keep_adapter(Talk *t UNUSED) { if (!A.alwaysAdapter) toggle_always_adapter(NULL,0); }
static void drop_adapter(Talk *t UNUSED) { if (A.alwaysAdapter) toggle_always_adapter(NULL,0); }
static void adapter_failed(Talk *t) {
    if (asking() && core_net()->adapterError==TAP_PRIVILEGE) {
        app_reveal();
        fail(t,L("启用虚拟网卡需要管理员权限。请在 hahascale 窗口中确认重新启动，然后重试。","The virtual adapter needs administrator rights. Confirm the restart in the hahascale window, then try again."));
    } else fail(t,A.bubble && *A.bubble?A.bubble:L("无法启用虚拟网卡。","Could not turn on the virtual adapter."));
}
static int adapter(Talk *t,int on) {
    if (on==is(t,adapter_on)) {
        if (on) { on_window(t,keep_adapter); settle(t,PATIENCE,idle); return 1; }
        if (!is(t,adapter_kept)) return 1;
        on_window(t,drop_adapter);
        return 1;
    }
    t->n=on; on_window(t,turn_adapter);
    settle(t,PATIENCE,idle);
    if (is(t,adapter_on)==on) return 1;
    on_window(t,adapter_failed);
    return 0;
}
static void rename_done(Reply *r,int here UNUSED,const char *s UNUSED,int n UNUSED) {
    applied(r->ok?NULL:r->error);
    refresh_devices(NULL,0);
}
static void rename_own(Talk *t) {
    const Device *own=own_device(A.myIp);
    const cJSON *labels=own?FIELD(own->meta,"labels"):NULL;
    cJSON *body;
    char path[100];
    change.over=0;
    if (!own) { applied(remote_offline()); return; }
    body=cJSON_CreateObject();
    cJSON_AddStringToObject(body,"alias",jstr(t->set,"hostname"));
    cJSON_AddStringToObject(body,"note",jstr(own->meta,"note"));
    cJSON_AddItemToObject(body,"labels",cJSON_IsArray(labels)?cJSON_Duplicate(labels,1):cJSON_CreateArray());
    snprintf(path,sizeof(path),"devices/%s/edit",own->id);
    api_call(path,body,rename_done,NULL,0);
}
static void set_sharing(Talk *t) { if ((int)A.directShare!=t->n || A.directFailed) core_direct((DirectShare)t->n); }
static int sharing_set(void) { return !A.directPending; }
static void sharing_is(Talk *t) { t->yes=(int)A.directShare==t->n; }
static int is_sharing(void) { return core_sharing(); }
static int shields_up(void) { return A.shields; }
static void set_family(Talk *t) { A.family=t->n; A.dirty=1; }
static void find_exit_device(Talk *t) {
    const Device *d=find_device(t,t->name);
    t->yes=d!=NULL;
    if (d) lstrcpynA(t->text,d->ip,sizeof(t->text));
}
static cJSON *words(const char *text) {
    cJSON *list=cJSON_CreateArray();
    char *copy=_strdup(text),*next;
    if (!copy) abort();
    for (char *p=copy;p;p=next) {
        next=strchr(p,',');
        if (next) *next++=0;
        p+=strspn(p," ");
        p[strcspn(p," ")]=0;
        if (*p) cJSON_AddItemToArray(list,cJSON_CreateString(p));
    }
    free(copy);
    return list;
}
static int flag(const cJSON *set,const char *name) { const cJSON *v=FIELD(set,name); return cJSON_IsBool(v)?cJSON_IsTrue(v):-1; }
static int set_all(Talk *t,const cJSON *set) {
    static const char *const offline[]={"shields-up","update-check","auto-update"},*const plain[]={"update-check","auto-update","accept-dns","accept-routes","report-posture"},
        *const known[]={"shields-up","update-check","auto-update","accept-dns","accept-routes","report-posture","advertise-routes","exit-node","advertise-exit-node","exit-node-protocol","direct-sharing","hostname","adapter"};
    const cJSON *v;
    const char *exit=cJSON_GetStringValue(FIELD(set,"exit-node")),*text;
    int share=flag(set,"advertise-exit-node"),shields=flag(set,"shields-up"),card=flag(set,"adapter");
    char ip[16]="";
    settle(t,PATIENCE,idle);
    t->set=set;
    int ready=is(t,online),sharing=is(t,is_sharing),up=shields>=0?shields:is(t,shields_up);
    cJSON_ArrayForEach(v,set) {
        int ok=0,anytime=0;
        for (int i=0;i<(int)(sizeof(known)/sizeof(*known));i++) ok|=!strcmp(known[i],v->string);
        for (int i=0;i<3;i++) anytime|=!strcmp(offline[i],v->string);
        if (!ok) {
            snprintf(t->error,sizeof(t->error),L("极致兼容版不支持 --%.60s，未更改任何设置。","The Ultra Compatible edition does not support --%.60s. Nothing was changed."),v->string);
            return 0;
        }
        if (!ready && !anytime) return not_connected(t);
    }
    /* Everything is checked before the first change. */
    if (exit && *exit) {
        t->name=exit;
        on_window(t,find_exit_device);
        if (!t->yes) return 0;
        lstrcpynA(ip,t->text,sizeof(ip));
        if (!card) return fail(t,L("使用出口节点需要虚拟网卡。","An exit node needs the virtual adapter."));
    }
    text=jstr(set,"exit-node-protocol");
    if (!strcmp(text,"ipv6")) return fail(t,L("极致兼容版仅支持 IPv4 出口。","The Ultra Compatible edition supports IPv4 exits only."));
    if (up && share==1) return fail(t,L("已设置拒绝连入，不能提供出口。先运行 hahascale set --shields-up=false。","The shields are up. Run hahascale set --shields-up=false before you offer an exit."));
    if (shields==1 && sharing && share && !exit) return fail(t,L("本机正在提供出口，请先关闭再拒绝连入。","This device is an exit node. Stop that before you raise the shields."));

    if (FIELD(set,"hostname")) {
        on_window(t,rename_own);
        if (!settle(t,60000,change_over)) return fail(t,L("未能更改设备名。","Could not change the device name."));
        on_window(t,end_change);
        if (*t->error) return 0;
    }
    for (int i=0;i<5;i++) if (flag(set,plain[i])>=0 && !apply(t,plain[i],cJSON_CreateBool(flag(set,plain[i])))) return 0;
    if (FIELD(set,"advertise-routes") && !apply(t,"advertise-routes",words(jstr(set,"advertise-routes")))) return 0;
    if (FIELD(set,"direct-sharing")) {
        text=jstr(set,"direct-sharing");
        t->n=!strcmp(text,"always")?SHARE_ALWAYS:!strcmp(text,"once")?SHARE_ONCE:SHARE_OFF;
        on_window(t,set_sharing);
        settle(t,20000,sharing_set);
        on_window(t,sharing_is);
        if (!t->yes) return fail(t,L("未能更改直连设置，请重试。","Could not change direct sharing. Try again."));
    }
    /* Automatic is IPv4 here too, so that an exit in use stays. */
    if (FIELD(set,"exit-node-protocol")) { t->n=!strcmp(jstr(set,"exit-node-protocol"),"ipv4")?4:0; on_window(t,set_family); }
    /* Serving others ends before the shields go up, and the other way round. */
    if ((!share || (exit && sharing)) && !apply(t,"advertise-exit-node",cJSON_CreateFalse())) return 0;
    if (shields>=0 && !apply(t,"shields-up",cJSON_CreateBool(shields))) return 0;
    /* An exit in use ends before the adapter goes. */
    if (exit && !*exit && !apply(t,"exit-node",cJSON_CreateString(""))) return 0;
    if (card>=0 || *ip) if (!adapter(t,card!=0)) return 0;
    if (share==1) { if (!apply(t,"advertise-exit-node",cJSON_CreateTrue())) return 0; }
    else if (*ip && !apply(t,"exit-node",cJSON_CreateString(ip))) return 0;
    if (ready) fresh_list(t);
    return 1;
}
/* Only what the person has seen: a request that changed meanwhile is not answered. */
static void approve_seen(Talk *t) {
    const cJSON *seen=FIELD(t->request,"requests"),*r,*v;
    cJSON *now=open_requests();
    int same=1,yes=jyes(t->request,"yes");
    cJSON_ArrayForEach(r,seen) {
        int found=0;
        cJSON_ArrayForEach(v,now) found|=cJSON_Compare(r,v,1);
        same&=found;
    }
    cJSON_Delete(now);
    t->yes=same;
    if (!same) { fail(t,L("请求刚才变了，请重新运行。","The request has changed. Run this again.")); return; }
    popup_off(); /* the window may be asking the same question */
    cJSON_ArrayForEach(r,seen) remote_answer(jstr(r,"name"),yes);
}

/* ---- exits, tests and the lock ---- */

static void search(Talk *t UNUSED) { core_search_exits(); }
static void offered(Talk *t) {
    const ClassicSnapshot *net=core_net();
    cJSON *list;
    t->out=cJSON_CreateObject();
    list=cJSON_AddArrayToObject(t->out,"exits");
    for (int i=0;i<A.deviceCount+A.sharedCount;i++) {
        const Device *d=i<A.deviceCount?A.devices+i:A.shared+i-A.deviceCount;
        int found=0;
        for (int j=0;j<net->count;j++) found|=net->devices[j].slot==d->slot && net->devices[j].exitOffered;
        if (found && may_use_exit(d->slot)) cJSON_AddItemToArray(list,device_row(d));
    }
}
static int exits(Talk *t) {
    if (!is(t,online)) return fail(t,L("尚未连接。","Not connected."));
    fresh_list(t);
    on_window(t,search);
    for (int i=0;i<4;i++) { Sleep(1000); if (!alive(t)) return 0; }
    on_window(t,offered);
    return 1;
}
static struct { unsigned id; int news; Ping last; char ip[16]; } test; /* window's thread */
int console_pinged(unsigned id,const Ping *p) {
    if (!(id&CONSOLE_PING)) return 0;
    if (id==test.id && (p->count || p->end)) { test.last=*p; test.news=1; }
    return 1;
}
static unsigned next_test=CONSOLE_PING;
static void begin_ping(Talk *t) {
    const Device *d=find_device(t,jstr(t->request,"target"));
    t->yes=0;
    if (!d) return;
    int shared=d->owner[0]!=0;
    if (!strcmp(d->ip,A.myIp)) { fail(t,L("这是本机。","This is this device.")); return; }
    if (!shared && !may_ping(d->ip)) { fail(t,L("设备离线或已暂停，现在不能测试。","The device is offline or paused.")); return; }
    if (shared && shared_probe(d)<0) { fail(t,shared_ping_hint(d)); return; }
    if (A.ping.running || test.id) { fail(t,L("另一个 Ping 正在运行。","Another ping is running.")); return; }
    memset(&test,0,sizeof(test));
    test.id=next_test++;
    strcpy(test.ip,d->ip);
    core_ping(d->ip,shared?d:NULL,jint(t->request,"count"),test.id);
    t->yes=1;
}
static void end_ping(Talk *t UNUSED) { if (!test.last.end) core_stop_ping(); memset(&test,0,sizeof(test)); }
/* A new result as {"ping":…}, with n: 1 ended, 2 direct and answered. */
static void take_ping(Talk *t) {
    Path p=core_path(test.ip);
    const Ping *v=&test.last;
    cJSON *o;
    int direct=v->direct>=0?v->direct:p.direct;
    t->out=NULL; t->n=0;
    if (!test.news) return;
    test.news=0;
    t->out=cJSON_CreateObject();
    o=cJSON_AddObjectToObject(t->out,"ping");
    cJSON_AddStringToObject(o,"ip",test.ip);
    cJSON_AddNumberToObject(o,"sent",v->count);
    cJSON_AddNumberToObject(o,"received",v->received);
    cJSON_AddNumberToObject(o,"average",v->average);
    if (v->last<0) cJSON_AddNullToObject(o,"last"); else cJSON_AddNumberToObject(o,"last",v->last);
    cJSON_AddBoolToObject(o,"direct",direct);
    cJSON_AddStringToObject(o,"path",path_label(p));
    cJSON_AddBoolToObject(o,"relayed",path_relayed(p));
    cJSON_AddBoolToObject(o,"key_changed",p.changed);
    t->n=v->end?1:direct && v->last>=0?2:0;
}
static int ping(Talk *t) {
    const cJSON *count=FIELD(t->request,"count");
    int until=jyes(t->request,"until_direct");
    DWORD from=GetTickCount(),said=from;
    cJSON *last=NULL;
    if (!is(t,online)) return fail(t,L("尚未连接。","Not connected."));
    if (!cJSON_IsNumber(count) || count->valuedouble<0 || count->valuedouble>1e9) return fail(t,L("次数无效。","Invalid count."));
    on_window(t,begin_ping);
    if (!t->yes) return 0;
    for (;;) {
        on_window(t,take_ping);
        if (t->out) {
            from=said=GetTickCount();
            cJSON_Delete(last);
            last=t->out; t->out=NULL;
            if (t->n==1 || (t->n==2 && until) || !tell(t,cJSON_Duplicate(last,1))) break;
        } else if (GetTickCount()-from>11000) break; /* the window or a lost connection may have ended it */
        else if (GetTickCount()-said>1000) { said=GetTickCount(); if (!alive(t)) break; }
        Sleep(50);
    }
    on_window(t,end_ping);
    t->out=last?last:cJSON_CreateObject();
    return 1;
}
static Talk *locker; /* window's thread */
static volatile LONG lock_over;
static void lock_came(const cJSON *reply) {
    const char *error=jstr(FIELD(reply,"error"),english?"en":"zh");
    if (*error) fail(locker,error);
    else if (!reply) fail(locker,L("服务器没有响应，请重试。","The server did not answer. Try again."));
    else {
        locker->out=cJSON_CreateObject();
        cJSON_AddItemToObject(locker->out,"lock",cJSON_Duplicate(reply,1));
    }
    locker=NULL;
    InterlockedExchange(&lock_over,1);
}
static void begin_lock(Talk *t) {
    const cJSON *act=FIELD(t->request,"act");
    t->yes=0;
    if (!online()) { not_connected(t); return; }
    if (locker || !cJSON_IsObject(act) || !remote_lock(cJSON_Duplicate(act,1),lock_came)) {
        fail(t,L("hahascale 正忙，请稍后重试。","hahascale is busy. Try again in a moment."));
        return;
    }
    locker=t; lock_over=0;
    t->yes=1;
}
static int lock_now(Talk *t) {
    EnterCriticalSection(&turn);
    on_window(t,begin_lock);
    if (t->yes) {
        while (!lock_over) Sleep(50);
        on_window(t,load);
    }
    LeaveCriticalSection(&turn);
    return !*t->error;
}

/* `serve` and `drive`. With "hold", the port is open until the command ends. */
static void offer(Talk *t) {
    const char *error;
    cJSON *now=remote_offers(0);
    snprintf(t->text,sizeof(t->text),"%d",jint(t->request,"port"));
    t->value=cJSON_DetachItemFromObjectCaseSensitive(now,t->text);
    cJSON_Delete(now);
    t->n=remote_attached();
    error=A.session?remote_offer(t->request):remote_offline();
    if (error) fail(t,error);
}
static void end_offer(Talk *t) { remote_put_back(t->n,t->text,t->value); }
static int share(Talk *t) {
    on_window(t,offer);
    cJSON *before=(cJSON*)t->value;
    int ok=!*t->error;
    if (ok && jyes(t->request,"hold")) {
        on_window(t,status);
        int there=tell(t,t->out);
        t->out=NULL;
        while (there && alive(t)) Sleep(500);
        t->value=before;
        on_window(t,end_offer);
    }
    cJSON_Delete(before);
    if (ok) on_window(t,status);
    return ok;
}

/* ---- one command ---- */

static int run(Talk *t) {
    const char *what=jstr(t->request,"do"),*target=jstr(t->request,"target");
    if (!strcmp(what,"status")) { on_window(t,status); return 1; }
    if (!strcmp(what,"ping")) return ping(t);
    if (!strcmp(what,"lock")) return lock_now(t);
    if (!strcmp(what,"serve") || !strcmp(what,"drive")) return share(t);
    if (!TryEnterCriticalSection(&one)) return fail(t,L("另一个 hahascale 命令正在运行，请稍候。","Another hahascale command is still running."));
    int ok=1;
    if (!strcmp(what,"up")) ok=go_online(t,jyes(t->request,"login")) && set_all(t,FIELD(t->request,"set"));
    else if (!strcmp(what,"set")) ok=set_all(t,FIELD(t->request,"set"));
    else if (!strcmp(what,"down")) go_offline(t);
    else if (!strcmp(what,"logout")) {
        settle(t,PATIENCE,idle);
        if (is(t,signed_in)) { on_window(t,sign_out_now); settle(t,PATIENCE,idle); }
    } else if (!strcmp(what,"approve")) { on_window(t,approve_seen); ok=t->yes; }
    else if (!strcmp(what,"exits")) ok=exits(t);
    else if (!strcmp(what,"switch")) ok=switch_to(t,target);
    else if (!strcmp(what,"forget")) ok=forget(t,target);
    else ok=fail(t,L("此版本不支持这个命令。请更新并重新启动 hahascale。","This version does not know the command. Update and restart hahascale."));
    if (ok && !t->out) on_window(t,status);
    LeaveCriticalSection(&one);
    return ok;
}
static unsigned __stdcall serve(void *p) {
    Talk t={0};
    char last;
    cJSON *request;
    t.pipe=p;
    t.ran=CreateEventW(NULL,FALSE,FALSE,NULL);
    request=t.ran?read_request(t.pipe):NULL;
    if (request) {
        t.request=request;
        if (!run(&t)) {
            cJSON_Delete(t.out);
            t.out=cJSON_CreateObject();
            cJSON_AddStringToObject(t.out,"error",t.error);
        } else cJSON_AddTrueToObject(t.out,"done");
        /* The other side closes first. Closing here would drop what it has not read. */
        if (tell(&t,t.out)) pipe_read(t.pipe,&last,1,5000);
        cJSON_Delete(request);
    }
    if (t.ran) CloseHandle(t.ran);
    CloseHandle(t.pipe);
    return 0;
}
static unsigned __stdcall listen_thread(void *p) {
    HANDLE next=p;
    for (;;) {
        int came=pipe_accept(next);
        HANDLE pipe=next,thread;
        /* The next one exists before this one is served, so the name stays taken. */
        while (!(next=pipe_serve(0))) Sleep(200);
        thread=came?(HANDLE)_beginthreadex(NULL,0,serve,pipe,0,NULL):NULL;
        if (thread) CloseHandle(thread); else CloseHandle(pipe);
    }
    return 0;
}
void console_listen(void) {
    HANDLE first=pipe_serve(1),thread;
    if (!first) return;
    InitializeCriticalSection(&one);
    InitializeCriticalSection(&turn);
    thread=(HANDLE)_beginthreadex(NULL,0,listen_thread,first,0,NULL);
    if (thread) CloseHandle(thread); else CloseHandle(first);
}
