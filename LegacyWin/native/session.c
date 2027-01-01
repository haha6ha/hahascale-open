/* The sign-in and the connection of the window: requests to the server, saved
 * choices, the tunnel's life, the device list, the adapter and the exit.
 * Same behaviour as link.rs, route.rs and api.rs of Windows/client/src. Runs on
 * the window's thread; requests have a thread each and answer with win_post. */
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app.h"
#include "classic.h"
#include "core.h"
#include "console.h"
#include "exit_client.h"
#include "peer.h"
#include "remote.h"
#include "store.h"
#include "tap.h"
#include "wire.h"
#include "password.h"

#define FIELD(o,k) cJSON_GetObjectItemCaseSensitive((o),(k))
#define SAVED_EXIT L"haha-exit-always.v1"
#define SAVED_LOGIN L"vpn\\user-session.v1"
static const char EXIT_PURPOSE[]="hahascale|exit-always|" SITE "|v1";
static const char ADAPTER_PURPOSE[]="hahascale|adapter-always|" SITE "|v1";
static const char DIRECT_PURPOSE[]="hahascale|direct-share|v1";
static const char *const SITES[2]={SITE,"https://console.haha2.cc.cd"};
static const long long DAY=86400000;

static ClassicSnapshot net;
static enum { IDLE, OPENING, ON, STOPPING } phase;
static void (*opened)(int ok);
static void (*stopped)(void);
static volatile LONG running; /* request threads */

static long long wall(void) {
    FILETIME t;
    GetSystemTimeAsFileTime(&t);
    return (((long long)t.dwHighDateTime<<32|t.dwLowDateTime)-116444736000000000LL)/10000;
}
static int hex_id(const char *s) { return s && strlen(s)==24 && strspn(s,"0123456789abcdef")==24; }
static int slot_of(const char *ip) {
    int a,b,end=0;
    if (sscanf(ip,"10.203.%3d.%3d%n",&a,&b,&end)!=2 || ip[end] || a<0 || b<0 || a>255 || b>255) return 0;
    char again[16];
    snprintf(again,sizeof(again),"10.203.%d.%d",a,b);
    return strcmp(ip,again)?0:a<<8|b;
}
static void ip_of(char out[16],int slot) { snprintf(out,16,"10.203.%d.%d",slot>>8&255,slot&255); }
static const ClassicDevice *peer_at(int slot) {
    for (int i=0;i<net.count;i++) if (net.devices[i].slot==slot) return net.devices+i;
    return NULL;
}

/* ---- requests ---- */

typedef struct Call {
    char path[256],*json,*s;
    char *password,*code; /* signing in: the path is "salt" first */
    unsigned account,sid,visit;
    int n;
    Done done;
    void (*then)(struct Call *c);
    WireReply r;
} Call;
static int remember(int connect);

/* Text of the server is shown only when it is a short Chinese sentence. */
static int readable(const char *s) {
    static const char marks[]="，。、！？；：“”「」【】（）";
    int han=0,n=0;
    while (*s) {
        unsigned char c=(unsigned char)*s;
        if (++n>120) return 0;
        if (c<0x80) { if (c!=' ' && (c<'0' || c>'9')) return 0; s++; continue; }
        if ((c&0xf0)!=0xe0 || (s[1]&0xc0)!=0x80 || (s[2]&0xc0)!=0x80) return 0;
        int code=(c&15)<<12|(s[1]&63)<<6|(s[2]&63);
        char one[4]={s[0],s[1],s[2],0};
        if (code>=0x4e00 && code<=0x9fff) han=1;
        else if (!strstr(marks,one)) return 0;
        s+=3;
    }
    return han;
}
static const char *explain(const WireReply *r) {
    if (r->status>=400 && readable(r->error)) return r->error;
    if (r->status>=300 && r->status<400) return L("已拒绝重定向，请直接填写控制端地址。","Redirect blocked. Enter the final server address directly.");
    switch (r->status) {
    case WIRE_OFFLINE: return L("无法连接控制端，请检查网络、地址及证书。","Can't reach the server. Check your network, address and certificate.");
    case WIRE_TIMEOUT: return L("控制端请求超时或已取消，请先刷新确认结果。","Request timed out or was canceled. Refresh to check the result first.");
    case 401: return L("登录失败或会话已过期，请重新登录。","Sign-in failed or your session expired. Sign in again.");
    case 403: return L("当前账号没有这项操作的权限。","This account does not have permission.");
    case 404: return L("未找到设备或分享，请刷新列表。","Device or share not found. Refresh the list.");
    case 409: return L("控制端数据已变化，请刷新后重试。","Server data changed. Refresh and try again.");
    case 429: return L("请求过于频繁，请稍后重试。","Too many requests. Try again later.");
    case 503: return L("控制端尚未确认组网策略，请刷新核实结果，原权限可能仍然生效。","Network policy unconfirmed. Refresh to verify. Previous access may still apply.");
    }
    if (r->status==WIRE_INVALID || (r->status>=200 && r->status<300))
        return L("控制端响应无效，请核对服务地址与版本。","Invalid server response. Check the address and server version.");
    return L("控制端未接受请求，请核对参数和服务状态。","Request denied. Check the input and server status.");
}
static void drop(Call *c) {
    if (c->json) { SecureZeroMemory(c->json,strlen(c->json)); cJSON_free(c->json); }
    cJSON_Delete(c->r.data);
    free(c->s); free(c->code);
    if (c->password) SecureZeroMemory(c->password,strlen(c->password));
    free(c->password);
    SecureZeroMemory(c,sizeof(*c));
    free(c);
}
static void arrived(void *p) {
    Call *c=p;
    if (c->r.renewed && A.persistent && !A.closing && c->account==wire_account(NULL)) remember(!A.paused || A.wantsConnection);
    if (c->then) c->then(c);
    drop(c);
}
static unsigned __stdcall call_thread(void *p) {
    Call *c=p;
    wire_call(&c->r,c->path,c->json,c->account);
    if (c->password && c->r.ok) {
        char *body=password_body(c->r.data,c->s,c->password,c->code);
        cJSON_Delete(c->r.data);
        memset(&c->r,0,sizeof(c->r));
        if (body) wire_call(&c->r,c->code?"register":"login",body,0);
        else c->r.status=WIRE_INVALID;
        password_free(body);
    }
    win_post(arrived,c);
    InterlockedDecrement(&running);
    return 0;
}
static int spawn(unsigned (__stdcall *run)(void*),void *p) {
    InterlockedIncrement(&running);
    HANDLE t=(HANDLE)_beginthreadex(NULL,0,run,p,0,NULL);
    if (t) CloseHandle(t);
    else InterlockedDecrement(&running);
    return t!=NULL;
}
static Call *new_call(const char *path,cJSON *body,void (*then)(Call*)) {
    Call *c=calloc(1,sizeof(*c));
    if (!c) abort();
    lstrcpynA(c->path,path,sizeof(c->path));
    c->json=body?cJSON_PrintUnformatted(body):NULL;
    if (body && !c->json) abort();
    cJSON_Delete(body);
    c->sid=A.sid; c->visit=A.visit;
    c->then=then;
    return c;
}
static void start_call(Call *c,unsigned account) {
    c->account=account;
    if (!spawn(call_thread,c)) win_post(arrived,c);
}

/* ---- requests of the pages ---- */

static void answer(Call *c) {
    if (c->sid!=A.sid || A.closing) return;
    Reply r={c->r.ok,c->r.status==401 && wire_expired(),c->r.data,c->r.ok?NULL:explain(&c->r)};
    if (c->done) c->done(&r,c->visit==A.visit,c->s?c->s:"",c->n);
    A.dirty=1;
}
void api_call(const char *path,cJSON *body,Done done,const char *s,int n) {
    Call *c=new_call(path,body,answer);
    c->done=done; c->n=n;
    c->s=s?_strdup(s):NULL;
    unsigned account=wire_account(NULL);
    if (account) start_call(c,account);
    else { c->r.status=401; win_post(arrived,c); }
}
typedef struct { void (*display)(cJSON*); void (*failed)(void); Act saved; char s[320]; } Pages;
static void read_came(Call *c) {
    Pages *p=(Pages*)c->s;
    if (c->sid!=A.sid || A.closing) return;
    if (c->r.status==401 && wire_expired()) { session_over(); return; }
    if (c->visit!=A.visit) return;
    if (c->r.ok) { cJSON *data=c->r.data; c->r.data=NULL; p->display(data); } /* the page owns it now */
    else {
        if (p->failed) p->failed();
        say(L("暂时无法读取账号数据，请刷新重试。","Could not load account data. Refresh to retry."));
    }
    A.dirty=1;
}
static Call *page_call(const char *path,cJSON *body,void (*then)(Call*),Pages **p) {
    Call *c=new_call(path,body,then);
    c->s=calloc(1,sizeof(Pages));
    if (!c->s) abort();
    *p=(Pages*)c->s;
    return c;
}
void api_read(const char *path,void (*display)(cJSON *data),void (*failed)(void)) {
    unsigned account=A.session?wire_account(NULL):0;
    if (!account) { say(L("连接暂不可用，请刷新重试。","Unavailable. Refresh to retry.")); return; }
    Pages *p;
    Call *c=page_call(path,NULL,read_came,&p);
    p->display=display; p->failed=failed;
    start_call(c,account);
}
static void save_came(Call *c) {
    Pages *p=(Pages*)c->s;
    if (c->sid!=A.sid || A.closing) return;
    int here=c->visit==A.visit;
    A.saving=0; A.dirty=1;
    if (here) A.frozen=0;
    if (c->r.status==401 && wire_expired()) { session_over(); return; }
    if (c->r.ok && jyes(c->r.data,"ok")) {
        if (here) {
            say("");
            Act act=p->saved;
            act.s=p->s;
            fire(act);
        } else { cJSON_Delete(A.prefs); A.prefs=NULL; }
    } else if (here) say(L("未能确认更改，请刷新后重试。","Change not confirmed. Refresh and try again."));
}
void api_save(const char *path,cJSON *body,Act saved) {
    unsigned account=A.session?wire_account(NULL):0;
    const char *no=NULL;
    if (A.saving || busy() || A.closing) { cJSON_Delete(body); return; }
    if (A.autoAttempt) no=L("正在重新连接，请稍后再试。","Reconnecting. Try again shortly.");
    else if (!account) no=L("登录不可用，请重新连接。","Reconnect to continue.");
    if (no) { cJSON_Delete(body); say(no); return; }
    stop_editing();
    A.saving=1; A.frozen=1;
    say(L("正在保存…","Saving…"));
    Pages *p;
    Call *c=page_call(path,body?body:cJSON_CreateObject(),save_came,&p);
    p->saved=saved;
    if (saved.s) lstrcpynA(p->s,saved.s,sizeof(p->s));
    start_call(c,account);
}

/* ---- the saved sign-in ---- */

static const char *login_purpose(int old) {
    static char s[2][100];
    snprintf(s[old],sizeof(s[0]),"haha p2p link|user-login|v1|%s",SITES[old]);
    return s[old];
}
static int account_name(const char *s) {
    int n=0;
    while (*s) {
        unsigned char c=(unsigned char)*s;
        n++;
        if (c<0x80) {
            if (!strchr("_-",c) && !(c>='0' && c<='9') && !((c|32)>='a' && (c|32)<='z')) return 0;
            s++;
        } else {
            if ((c&0xf0)!=0xe0 || (s[1]&0xc0)!=0x80 || (s[2]&0xc0)!=0x80) return 0;
            int code=(c&15)<<12|(s[1]&63)<<6|(s[2]&63);
            if (code<0x4e00 || code>0x9fff) return 0;
            s+=3;
        }
    }
    return n>=2 && n<=24;
}
static int token_ok(const char *s) {
    return strlen(s)==43 && strspn(s,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")==43;
}
static const long long TICKS=504911232000000000LL,EPOCH=11644473600000LL;
static int decode_login(const unsigned char *p,int n,int old,WireLogin *login,int *connect) {
    char *field[4]={NULL,login->account,login->username,login->token},site[64];
    int size[4]={sizeof(site),sizeof(login->account),sizeof(login->username),sizeof(login->token)},at=1;
    unsigned long long ticks=0;
    field[0]=site;
    if (n<1 || p[0]!=1) return 0;
    for (int i=0;i<4;i++) {
        if (at>=n || p[at]>=size[i] || at+1+p[at]>n) return 0;
        memcpy(field[i],p+at+1,p[at]);
        field[i][p[at]]=0;
        if (strlen(field[i])!=p[at]) return 0;
        at+=1+p[at];
    }
    if (n!=at+9 || p[at+8]>1) return 0;
    for (int i=7;i>=0;i--) ticks=ticks<<8|p[at+i];
    *connect=p[at+8];
    long long now=wall();
    if (ticks<(unsigned long long)TICKS || ticks>4000000000000000000ULL) return 0;
    login->until=((long long)ticks-TICKS)/10000-EPOCH;
    return !strcmp(site,SITES[old]) && hex_id(login->account) && account_name(login->username) && token_ok(login->token) &&
           login->until>now && login->until<=now+731*DAY;
}
static int encode_login(const WireLogin *login,int connect,unsigned char *p) {
    const char *field[4]={SITE,login->account,login->username,login->token};
    unsigned long long ticks=(unsigned long long)((login->until+EPOCH)*10000+TICKS);
    int n=0;
    p[n++]=1;
    for (int i=0;i<4;i++) {
        int size=(int)strlen(field[i]);
        p[n++]=(unsigned char)size;
        memcpy(p+n,field[i],size);
        n+=size;
    }
    for (int i=0;i<8;i++) p[n++]=(unsigned char)(ticks>>8*i);
    p[n++]=connect!=0;
    return n;
}
static int load_login(WireLogin *login,int *connect) {
    unsigned char raw[512];
    int ok=0,found=0;
    for (int old=0;old<2 && !ok;old++) {
        memset(login,0,sizeof(*login));
        int n=store_read(SAVED_LOGIN,login_purpose(old),(char*)raw,sizeof(raw));
        found|=n!=0;
        ok=n>0 && decode_login(raw,n,old,login,connect);
    }
    SecureZeroMemory(raw,sizeof(raw));
    if (!ok) {
        SecureZeroMemory(login,sizeof(*login));
        if (found) store_write(SAVED_LOGIN,NULL,NULL,0);
    }
    return ok;
}
/* Whether the current sign-in is on disk, with this wish. */
static int remember(int connect) {
    WireLogin login;
    unsigned char raw[512];
    int ok=0;
    if (wire_account(&login) && login.until>wall()) {
        int n=encode_login(&login,connect,raw);
        ok=store_write(SAVED_LOGIN,login_purpose(0),(char*)raw,n);
        SecureZeroMemory(raw,sizeof(raw));
    }
    SecureZeroMemory(&login,sizeof(login));
    if (!ok) store_write(SAVED_LOGIN,NULL,NULL,0);
    return ok;
}
static int has_login(void) { return wire_account(NULL) && !wire_expired(); }

/* ---- the other saved choices ---- */

static char binding[50]; /* account/device, empty until the device is known */
static int bind_device(void) {
    WireLogin login;
    const ClassicDevice *own=peer_at(net.self);
    unsigned known=wire_account(&login);
    binding[0]=0;
    if (known && own && hex_id(own->id)) snprintf(binding,sizeof(binding),"%s/%s",login.account,own->id);
    SecureZeroMemory(&login,sizeof(login));
    return binding[0]!=0;
}
static void adapter_file(WCHAR name[100]) {
    WCHAR id[65];
    store_digest(binding,id);
    wsprintfW(name,L"haha-adapter-%s.v1",id);
}
static int adapter_wanted(void) {
    WCHAR name[100];
    char saved[80]={0},off[80];
    adapter_file(name);
    snprintf(off,sizeof(off),"off|%s",binding);
    store_read(name,ADAPTER_PURPOSE,saved,sizeof(saved)-1);
    return strcmp(saved,off)!=0;
}
static int remember_adapter(int on) {
    WCHAR name[100];
    char text[80];
    snprintf(text,sizeof(text),"%s%s",on?"":"off|",binding);
    adapter_file(name);
    if (!binding[0] || !store_write(name,ADAPTER_PURPOSE,text,(int)strlen(text))) {
        say(L("无法保存网卡选择，请检查登录状态和存储权限。","Could not save the adapter choice. Check sign-in and storage access."));
        return 0;
    }
    A.alwaysAdapter=on; A.dirty=1;
    return 1;
}
static int direct_file(WCHAR name[100],char text[100]) {
    WireLogin login;
    WCHAR id[65];
    unsigned known=wire_account(&login);
    snprintf(text,100,"always\n%s\n%s",SITE,login.account);
    SecureZeroMemory(&login,sizeof(login));
    store_digest(text,id);
    wsprintfW(name,L"vpn\\direct-share-%s.v1",id);
    return known!=0;
}
static int direct_saved(void) {
    WCHAR name[100];
    char text[100],saved[101]={0};
    return direct_file(name,text) && store_read(name,DIRECT_PURPOSE,saved,100)==(int)strlen(text) && !strcmp(saved,text);
}
static int save_direct(int always) {
    WCHAR name[100];
    char text[100];
    return direct_file(name,text) && store_write(name,DIRECT_PURPOSE,always?text:NULL,(int)strlen(text));
}

/* ---- the exit ---- */

static ExitSelection chosen; /* slot 0: none. A provider has A.providing instead. */
static int awaiting;   /* the choice still has to be found again */
static int load_exit;  /* the saved one belongs to the restored sign-in */
static int goal;       /* -1 none, 0 share, otherwise the slot asked for */
static int refused;    /* restorations that failed at once */
static DWORD restored,judged;
static DWORD found_at; /* when the exits were last looked for */
static int search;

static void exit_state(void) { A.dirty=1; update_polling(); update_tray(); }
static void reset_choice(void) {
    memset(&chosen,0,sizeof(chosen));
    A.exitPeer=-1; A.providing=0; A.exitName[0]=0;
    awaiting=refused=0; restored=0;
}
static int has_choice(void) { return A.providing || chosen.slot; }
static void clear_always(void) {
    if ((A.alwaysExit || load_exit) && !store_write(SAVED_EXIT,NULL,NULL,0))
        say(L("未能删除已保存的出口设置。请在退出前重试。","Could not clear the saved exit. Retry before quitting."));
    A.alwaysExit=0; load_exit=0;
}
static void iso(char out[32],uint64_t time) {
    SYSTEMTIME t;
    FILETIME f={(DWORD)time,(DWORD)(time>>32)};
    FileTimeToSystemTime(&f,&t);
    snprintf(out,32,"%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,t.wMilliseconds);
}
static uint64_t from_iso(const char *s) {
    int v[7],end=0;
    if (sscanf(s,"%4d-%2d-%2dT%2d:%2d:%2d.%3dZ%n",v,v+1,v+2,v+3,v+4,v+5,v+6,&end)!=7 || s[end] || end!=24) return 0;
    SYSTEMTIME t={(WORD)v[0],(WORD)v[1],0,(WORD)v[2],(WORD)v[3],(WORD)v[4],(WORD)v[5],(WORD)v[6]};
    FILETIME f;
    if (!SystemTimeToFileTime(&t,&f)) return 0;
    return (uint64_t)f.dwHighDateTime<<32|f.dwLowDateTime;
}
#define FOREVER UINT64_MAX
static int exit_record(char *out,int size) {
    char ip[16],until[32]="",identity[100];
    if (!binding[0]) return 0;
    if (A.providing) return snprintf(out,size,"%s\n%s\nshare\nshare\n0\n",binding,A.myIp);
    if (!chosen.slot) return 0;
    ip_of(ip,chosen.slot);
    if (chosen.shared) {
        if (chosen.until!=FOREVER) iso(until,chosen.until);
        snprintf(identity,sizeof(identity),"%s/%I64u/%s",chosen.share,chosen.version,until);
    } else strcpy(identity,chosen.id);
    return snprintf(out,size,"%s\n%s\n%s\n%s\n%d\n%s%s",binding,A.myIp,ip,identity,chosen.shared,chosen.shared?chosen.id:"",A.family==4?"\n4":"");
}
static void save_always(void) {
    char text[400];
    int n;
    if (!A.alwaysExit || !has_choice()) return;
    n=exit_record(text,sizeof(text));
    if (n<1 || n>=(int)sizeof(text) || !store_write(SAVED_EXIT,EXIT_PURPOSE,text,n)) {
        store_write(SAVED_EXIT,NULL,NULL,0);
        say(L("未能保存出口设置，仅在本次登录内重试。","Could not save the exit. Retrying for this sign-in only."));
    }
}
static int parse_exit(char *text,ExitSelection *to,int *family) {
    char *field[8];
    int n=0;
    memset(to,0,sizeof(*to));
    for (char *p=text;p && n<8;) {
        field[n++]=p;
        p=strchr(p,'\n');
        if (p) *p++=0;
    }
    *family=0;
    if (n==7 && (!strcmp(field[6],"4") || !strcmp(field[6],"6"))) *family=atoi(field[6]);
    else if (n!=6) return 0;
    if (strcmp(field[0],binding) || strcmp(field[1],A.myIp)) return 0;
    if (!strcmp(field[2],"share")) return !strcmp(field[3],"share") && !strcmp(field[4],"0") && !*family;
    to->slot=slot_of(field[2]);
    to->shared=!strcmp(field[4],"1");
    if (!to->slot || !strcmp(field[2],A.myIp) || (!to->shared && strcmp(field[4],"0"))) return 0;
    if (!to->shared) {
        if (!hex_id(field[3])) return 0;
        strcpy(to->id,field[3]);
        return 1;
    }
    char *version=strchr(field[3],'/'),*until=version?strchr(version+1,'/'):NULL,*end;
    if (!until || !hex_id(field[5])) return 0;
    *version++=0; *until++=0;
    if (!hex_id(field[3]) || strlen(version)>19 || *version<'1' || *version>'9') return 0;
    strcpy(to->id,field[5]); strcpy(to->share,field[3]);
    to->version=_strtoui64(version,&end,10);
    to->until=*until?from_iso(until):FOREVER;
    return !*end && to->until;
}
static void restore_choice(void) {
    char text[400]={0};
    ExitSelection to;
    int family;
    if (!load_exit || !binding[0]) return;
    load_exit=0;
    if (store_read(SAVED_EXIT,EXIT_PURPOSE,text,sizeof(text)-1)<=0 || !parse_exit(text,&to,&family) || family==6) return;
    reset_choice();
    chosen=to;
    if (to.slot) { A.exitPeer=to.slot; ip_of(A.exitName,to.slot); }
    else A.providing=1;
    A.family=family;
    A.alwaysExit=1; awaiting=1;
    A.exit=EXIT_RECOVER;
}
static void wait_for_exit(void) { A.exit=EXIT_RECOVER; awaiting=1; exit_state(); }
static void decline_restore(void) {
    clear_always();
    reset_choice();
    A.exit=A.full?EXIT_REVOKED:EXIT_CHANGED;
    exit_state();
    say(L("原出口设备或授权已变更，请重新选择出口。","Exit identity or access changed. Choose an exit again."));
}
/* The tunnel is about to end. A choice may be looked for in the next one. */
static void suspend_exit(int recover) {
    for (int i=0;i<A.sharedCount;i++) cJSON_Delete(A.shared[i].meta);
    A.sharedCount=0;
    if (!recover || A.exit==EXIT_REVOKED || (A.exit==EXIT_SHARE && !A.alwaysExit)) reset_choice();
    awaiting=has_choice();
    A.exit=awaiting?EXIT_RECOVER:EXIT_NONE;
    refused=0; restored=0; search=0;
    remote_fresh();
    A.stale=1; A.dirty=1;
}

/* ---- orders to the tunnel, one at a time ---- */

static struct { int action,issued; ClassicDevice peer; void (*done)(int ok); } order;
static void watch(void);
static void command(int action,const ClassicDevice *peer,void (*done)(int ok)) {
    memset(&order,0,sizeof(order));
    order.action=action; order.done=done;
    if (peer) order.peer=*peer;
    A.changing=1; A.dirty=1;
    after(AT_TUNNEL,10,watch);
}
static void finish_order(int ok) {
    void (*done)(int)=order.done;
    memset(&order,0,sizeof(order));
    A.changing=0; A.dirty=1;
    if (done) done(ok);
}
static void run_order(void) {
    if (!order.issued) {
        if (net.networkBusy) return;
        order.issued=order.action==EXIT_RESTORE?classic_restore(&chosen):classic_network(order.action,&order.peer);
        if (!order.issued) finish_order(0);
        else classic_snapshot(&net);
        return;
    }
    if (!net.networkBusy) finish_order(net.error==HS_OK && net.adapterError==TAP_OK);
}
static const char *adapter_fault(void) {
    static char text[600];
    if (net.adapterError==TAP_CONFLICT)
        return L("现有网络路由与 10.203.0.0/16 冲突。未更改现有路由。","An existing route overlaps 10.203.0.0/16. Existing routes were left unchanged.");
    if (net.adapterError==TAP_OK ||
        !WideCharToMultiByte(CP_UTF8,0,tap_help(net.adapterError,!english),-1,text,sizeof(text),NULL,NULL))
        return L("无法启用网卡。请检查管理员权限和 TAP 驱动。","Could not enable the adapter. Check administrator access and the TAP driver.");
    return text;
}

/* ---- choosing an exit ---- */

int may_use_exit(int slot) {
    char ip[16];
    ip_of(ip,slot);
    if (!strcmp(ip,A.myIp)) return 0;
    Device *d=own_device(ip);
    if (d) return !d->blocked;
    d=shared_device(ip);
    return d && d->exitNode;
}
static void name_exit(void) {
    char ip[16];
    if (!chosen.slot) return;
    ip_of(ip,chosen.slot);
    Device *d=own_device(ip);
    if (!d) d=shared_device(ip);
    lstrcpynA(A.exitName,d?d->name:*A.exitName?A.exitName:ip,sizeof(A.exitName));
}
static void none_done(int ok) {
    A.full=net.routed;
    A.exit=EXIT_NONE;
    exit_state();
    if (!ok && !net.adapter) say(L("无法切换路由，虚拟网卡已关闭。","Route change failed. The adapter was closed."));
}
static void share_done(int ok) {
    if (ok) {
        A.exit=EXIT_SHARE; awaiting=0;
        save_always();
    } else {
        if (A.alwaysExit) { restored=GetTickCount(); wait_for_exit(); return; }
        reset_choice();
        A.exit=EXIT_NONE;
        say(L("出口不可用，已恢复本机网络。","Exit unavailable. Local routing restored."));
    }
    exit_state();
}
static void connect_done(int ok) {
    if (!ok) {
        clear_always();
        reset_choice();
        A.exit=net.routed?EXIT_REVOKED:EXIT_NONE;
        exit_state();
        choose_exit(NULL,0);
        say(L("列表已过期，已重新查找，请再次选择。","List expired. Choose a device again."));
        return;
    }
    chosen=net.selection;
    save_always();
}
static void connect_exit(int ok UNUSED) {
    const ClassicDevice *d=peer_at(goal);
    if (!d) { connect_done(0); return; }
    command(net.exitPeer || net.routed?EXIT_SWITCH:EXIT_CONNECT,d,connect_done);
}
void core_exit(int peer,int keep) {
    if (peer<0) {
        load_exit=1; /* removes the record in any case */
        clear_always();
        reset_choice();
        A.exit=EXIT_NONE;
        if (phase!=ON || A.changing) return;
        A.exit=EXIT_PENDING;
        if (net.providing) command(HOST_STOP,NULL,none_done);
        else if (net.adapter && (net.exitPeer || net.routed)) command(EXIT_STOP,NULL,none_done);
        else none_done(1);
        return;
    }
    if (phase!=ON || A.changing) return;
    if (peer && A.family==6) {
        say(L("当前系统仅支持 IPv4 出口，请改选「自动」或「仅 IPv4」。","This system supports IPv4 exits only. Choose Automatic or IPv4 only."));
        return;
    }
    if (peer && GetTickCount()-found_at>27000) {
        choose_exit(NULL,0);
        say(L("列表已过期，已重新查找，请再次选择。","List expired. Choose a device again."));
        return;
    }
    clear_always();
    reset_choice();
    A.alwaysExit=keep;
    goal=peer;
    A.exit=EXIT_PENDING;
    if (!peer) {
        A.providing=keep;
        if (net.exitPeer) { A.exit=EXIT_NONE; say(L("请先选择「无」，停止使用其他出口。","Select None before sharing.")); reset_choice(); A.alwaysExit=0; return; }
        command(HOST_START,NULL,share_done);
        return;
    }
    chosen.slot=peer;
    A.exitPeer=peer;
    name_exit();
    if (net.providing) command(HOST_STOP,NULL,connect_exit);
    else connect_exit(1);
}
void core_search_exits(void) {
    found_at=GetTickCount();
    search=1;
    refresh_devices(NULL,0);
    after(AT_TUNNEL,10,watch);
}
DO(toggle_always_exit) {
    if (A.working || A.changing || A.paused || A.exit==EXIT_PENDING || !A.session) return;
    if (A.alwaysExit) {
        clear_always();
        if (awaiting) { core_exit(-1,0); go_home(NULL,0); return; }
        A.providing=0;
    } else {
        if (A.exit==EXIT_SHARE) A.providing=1;
        if (!has_choice()) return;
        A.alwaysExit=1;
        save_always();
    }
    A.dirty=1;
}

/* ---- the adapter ---- */

static int keep_adapter;
static DO(elevate) {
    if (win_elevate()) quit(NULL,0);
    else say(adapter_fault());
}
static void adapter_done(int ok) {
    if (!net.adapter) {
        if (net.adapterError==TAP_PRIVILEGE && win_can_elevate())
            approve(L("启用虚拟网卡需要管理员权限。以管理员身份重新启动 hahascale？连接会短暂中断。",
                      "The virtual adapter needs administrator rights. Restart hahascale as administrator? The connection will drop briefly."),ACT0(elevate));
        else say(adapter_fault());
        return;
    }
    A.adapter=1;
    if (ok && keep_adapter) remember_adapter(1);
    update_tray();
}
static void adapter_restored(int ok UNUSED) {
    if (net.adapter) { A.adapter=1; update_tray(); return; }
    if (chosen.slot) { A.exit=EXIT_ADAPTER; exit_state(); }
    say(L("已连接，虚拟网卡未恢复。请检查权限和驱动后重新打开虚拟网卡。",
          "Connected, but the adapter was not restored. Check permissions and drivers, then turn the adapter on again."));
}
static DO(adapter_on) {
    if (A.working || A.changing || phase!=ON || A.adapter) return;
    keep_adapter=n;
    command(CARD_START,NULL,adapter_done);
}
static void ask_adapter(int keep) {
    approve(L("允许启用 10.203.0.0/16 虚拟网卡（TAP 驱动）？本次登录期间重连同一地址时会尝试恢复网卡。请只连接你信任的设备。",
              "Allow the virtual adapter (TAP driver) for 10.203.0.0/16? Reconnecting to the same address in this session will also restore the adapter. Only connect trusted devices."),
            ACT(adapter_on,NULL,keep));
}
static void adapter_gone(int ok UNUSED) { A.adapter=net.adapter; A.full=net.routed; exit_state(); }
static void adapter_off(void) {
    if (!providing()) { clear_always(); reset_choice(); A.exit=EXIT_NONE; }
    A.adapter=0; /* so that its end is no surprise */
    command(CARD_STOP,NULL,adapter_gone);
}
DO(toggle_adapter) {
    if (A.working || A.changing || !A.session || A.paused || phase!=ON || A.exit==EXIT_PENDING) return;
    say("");
    if (!A.adapter) { ask_adapter(0); return; }
    if (A.full) { say(L("请先将出口节点改为「无」。","Select None to stop using the exit first.")); return; }
    if (A.alwaysAdapter && !remember_adapter(0)) return;
    adapter_off();
}
DO(toggle_always_adapter) {
    if (A.working || A.changing || A.closing || A.paused || !binding[0]) return;
    if (!A.alwaysAdapter && !A.adapter) { ask_adapter(1); return; }
    say("");
    remember_adapter(!A.alwaysAdapter);
}

/* ---- what the tunnel reports ---- */

static void find_exit(void) {
    /* Not more often than the exits are offered. */
    if (!awaiting || A.changing || A.working || A.stale || A.exit!=EXIT_RECOVER) return;
    if (restored && GetTickCount()-restored<8000) return;
    if (A.providing) {
        if (!A.alwaysExit || net.providing) return;
        restored=GetTickCount();
        A.exit=EXIT_PENDING;
        command(HOST_START,NULL,share_done);
    } else if (chosen.slot && net.adapter && !net.providing && (!net.exitPeer || net.exitState==LEASE_FAILED)) {
        restored=GetTickCount();
        command(EXIT_RESTORE,NULL,NULL);
    }
}
static void lease_failed(void) {
    const ClassicDevice *d=peer_at(chosen.slot);
    if (!A.alwaysExit && !(awaiting && !net.routed)) {
        /* Local routes return only when the user says so. */
        reset_choice();
        if (net.routed) {
            if (A.exit==EXIT_REVOKED) return;
            A.exit=EXIT_REVOKED;
            exit_state();
            say(L("出口已停止。选择「无」恢复本机网络，或选择另一个出口。","Exit stopped. Select None for your local connection or choose another exit."));
        } else {
            command(EXIT_STOP,NULL,none_done);
            say(L("出口不可用，已恢复本机网络。","Exit unavailable. Local routing restored."));
        }
        return;
    }
    if (A.stale) return;
    if (d && (strcmp(d->id,chosen.id) || !!d->shared!=!!chosen.shared || (d->shared && !d->exitNode))) { decline_restore(); return; }
    /* An exit that is still offered but whose grant is another one. */
    if (chosen.shared && awaiting && d && d->online && restored && restored!=judged) {
        judged=restored;
        if (++refused>2) { decline_restore(); return; }
    }
    if (A.exit!=EXIT_RECOVER) wait_for_exit();
}
static void sync_exit(void) {
    ExitState to=A.exit;
    int full=A.full;
    A.full=net.routed;
    if (A.full!=full) A.dirty=1;
    if (net.providing) {
        to=net.providerWaiting?(A.alwaysExit?EXIT_RECOVER:EXIT_PAUSED):EXIT_SHARE;
        if (to==EXIT_SHARE) awaiting=0;
    } else if (A.exit==EXIT_SHARE || (A.exit==EXIT_PAUSED && A.exitPeer<=0)) {
        if (A.alwaysExit) { wait_for_exit(); return; }
        reset_choice();
        to=EXIT_NONE;
        say(L("出口不可用，已恢复本机网络。","Exit unavailable. Local routing restored."));
    } else if (net.exitPeer && chosen.slot==net.exitPeer) {
        switch (net.exitState) {
        case LEASE_FAILED: lease_failed(); return;
        case LEASE_READY:
            if (!net.routed) {
                if (net.adapterError==TAP_OK) { to=EXIT_PENDING; break; }
                to=EXIT_ADAPTER;
                break;
            }
            to=EXIT_PEER; awaiting=refused=0;
            break;
        case LEASE_PAUSED: to=EXIT_PAUSED; break;
        case LEASE_RECHECK: to=awaiting?EXIT_RECOVER:EXIT_PAUSED; break;
        case LEASE_WAIT: to=net.routed && !awaiting?EXIT_PAUSED:EXIT_PENDING; break;
        }
    } else if (chosen.slot && !awaiting && A.exit!=EXIT_ADAPTER) {
        /* Its routes could not be set, or it was dropped. */
        if (A.alwaysExit && net.adapterError==TAP_OK) { wait_for_exit(); return; }
        to=EXIT_ADAPTER;
        reset_choice(); clear_always();
    }
    if (to!=A.exit) { A.exit=to; exit_state(); }
}
static void sync_adapter(void) {
    if (A.adapter==net.adapter) return;
    int lost=A.adapter && !net.adapter;
    A.adapter=net.adapter; A.dirty=1;
    if (!lost) return;
    A.full=0;
    if (!providing()) {
        if (A.alwaysExit && chosen.slot) wait_for_exit();
        else { reset_choice(); A.exit=EXIT_NONE; }
    }
    go_home(NULL,0);
    say(L("虚拟网卡已停止。","Adapter stopped."));
    update_tray();
}
static struct { int on,slot,shared; unsigned id; Ping last; Device share; } test;
static void sync_ping(void) {
    if (!test.on || net.pingPeer!=test.slot) return;
    const ClassicDevice *d=peer_at(test.slot);
    Ping p={net.pingSent,net.pingReceived,0,0,0,-1,!net.pingActive,-1};
    if (net.pingReceived) {
        p.average=(int)((net.pingTotalMs+net.pingReceived/2)/net.pingReceived);
        p.min=net.pingMin; p.max=net.pingMax;
    }
    if (net.pingMs>=0) p.last=net.pingMs;
    if (d) p.direct=test.shared?(shared_probe(&test.share)==1):d->sent;
    if (!memcmp(&p,&test.last,sizeof(p))) return;
    if (p.count==test.last.count && !p.end && test.last.count) return;
    test.last=p;
    if (p.end) test.on=0;
    ping_update(test.id,p);
}
static int direct_mode;      /* the one asked for */
static DWORD direct_since;
static void sync_direct(void) {
    int n=0;
    for (int i=0;i<net.count;i++) n+=net.devices[i].direct!=0;
    if (n!=A.directCount || !A.directCapable) { A.directCount=n; A.directCapable=1; A.dirty=1; }
    if (!A.directPending) return;
    if (net.directMode==direct_mode) { A.directPending=0; A.directShare=direct_mode; A.dirty=1; }
    else if (GetTickCount()-direct_since>5000) {
        A.directPending=0; A.directShare=net.directMode; A.dirty=1;
        say(L("无法保存设置，请重试。","Could not save the setting. Try again."));
    }
}
static void sync_offers(void) {
    if (!page_is("exit")) return;
    for (int i=0;i<net.count;i++) {
        const ClassicDevice *d=net.devices+i;
        int known=0;
        if (!d->exitOffered || !may_use_exit(d->slot)) continue;
        for (int j=0;j<A.offerCount;j++) known|=A.offers[j]==d->slot;
        if (known || A.offerCount==63) continue;
        A.offers[A.offerCount++]=d->slot;
        A.searching=0; A.dirty=1;
    }
}
static char open_reason[300];
static void tunnel_ended(void) {
    if (net.error==HS_ERROR_LOCK)
        lstrcpynA(open_reason,L("无法读取设备锁，未连接。","Could not read the lock, so nothing was connected."),sizeof(open_reason));
    memset(&net,0,sizeof(net));
    phase=IDLE;
    test.on=0;
    A.directCapable=A.directPending=A.directCount=0;
    A.adapter=A.full=0;
    if (order.action) { memset(&order,0,sizeof(order)); A.changing=0; }
}
static void connection_lost(const char *reason);
static void watch(void) {
    if (phase==IDLE) return;
    after(AT_TUNNEL,200,watch);
    classic_snapshot(&net);
    if (phase==STOPPING || net.state==HS_OFF) {
        if (net.state!=HS_OFF) return;
        int was=phase;
        void (*f)(void)=stopped;
        void (*g)(int)=opened;
        int full=A.full;
        cancel(AT_TUNNEL);
        tunnel_ended();
        stopped=NULL; opened=NULL;
        A.dirty=1;
        if (was==STOPPING) { if (f) f(); }
        else if (was==OPENING) { if (g) g(0); }
        else {
            A.full=full;
            connection_lost(L("连接中断。","Connection interrupted."));
        }
        return;
    }
    if (phase==OPENING) {
        if (net.state!=HS_ON || !net.self) return;
        void (*g)(int)=opened;
        phase=ON; opened=NULL;
        if (g) g(1);
        return;
    }
    if (order.action) run_order();
    if (phase!=ON) return;
    if (!order.action) {
        if (search && !net.networkBusy && classic_network(EXIT_SEARCH,NULL)) search=0;
        sync_adapter();
        if (!order.action) sync_exit();
        find_exit();
    }
    sync_offers();
    sync_direct();
    sync_ping();
    remote_tick();
}
static void stop_tunnel(void (*then)(void)) {
    opened=NULL;
    if (phase==IDLE) { if (then) then(); return; }
    stopped=then;
    if (phase!=STOPPING) { phase=STOPPING; classic_logout(); }
    after(AT_TUNNEL,30,watch);
}

/* ---- answers for the pages ---- */

Path core_path(const char *ip) {
    Path p={0,0,-1,-1,0,WAY_NONE};
    const ClassicDevice *d=phase==ON?peer_at(slot_of(ip)):NULL;
    if (!d) return p;
    p.direct=p.verified=d->direct!=0;
    p.sent=d->sent;
    p.changed=d->changed;
    p.way=d->direct==1?WAY_V4:d->direct?WAY_LAN:d->fallback?WAY_FALLBACK:d->probing?WAY_PROBE:WAY_LOCAL;
    if (!p.direct && p.way==WAY_LOCAL && d->shared && !net.directMode) p.way=WAY_NONE;
    return p;
}
int core_exit_path(const char *ip) {
    const ClassicDevice *d=phase==ON?peer_at(slot_of(ip)):NULL;
    if (!d) return -1;
    return d->direct?1:d->slot==net.exitPeer?0:-1;
}
int core_safety(const char *ip,char code[64]) {
    const ClassicDevice *d=phase==ON?peer_at(slot_of(ip)):NULL;
    code[0]=0;
    if (!d || !d->code[0]) return -1;
    lstrcpynA(code,d->code,64);
    return d->changed!=0;
}
void core_trust(const char *ip) {
    const ClassicDevice *d=phase==ON?peer_at(slot_of(ip)):NULL;
    if (d) classic_network(TRUST_DEVICE,d);
}
void core_ping(const char *ip,const Device *share,int count,unsigned id) {
    Ping none={0,0,0,0,0,-1,1,-1};
    int slot=slot_of(ip);
    int how=!share?PING_OWN:shared_probe(share)==1?PING_DIRECT:PING_EXIT;
    /* The page and the command line do not end each other's test. */
    if (test.on && (test.id^id)&CONSOLE_PING) { ping_update(id,none); return; }
    memset(&test,0,sizeof(test));
    test.id=id; test.slot=slot; test.last.last=-9;
    if (share) { test.shared=1; test.share=*share; test.share.meta=NULL; }
    if (phase==ON && classic_probe(slot,count,how)) { test.on=1; return; }
    ping_update(id,none);
}
void core_stop_ping(void) { classic_stop_ping(); }
void core_direct(DirectShare mode) {
    int saved=mode==SHARE_ALWAYS?save_direct(1):save_direct(0);
    A.directFailed=0; A.dirty=1;
    if (!saved) {
        say(L("无法保存设置，请重试。","Could not save the setting. Try again."));
        if (mode==SHARE_ALWAYS) return;
        /* The consent ends now, even though its record stays. */
        A.directFailed=1;
    }
    if (phase!=ON) { if (mode==SHARE_OFF) A.directShare=SHARE_OFF; return; }
    direct_mode=(int)mode;
    if (!classic_set_direct((int)mode)) return;
    A.directPending=1;
    direct_since=GetTickCount();
}

/* ---- devices ---- */

static int tunnel_row(const cJSON *d) {
    return jyes(d,"tunnel") && hex_id(jstr(d,"id")) && slot_of(jstr(d,"ip"));
}
static int row_blocked(const cJSON *d) {
    return jyes(d,"blocked") || jyes(d,"pendingApproval") || jyes(d,"adminBlocked") || jyes(d,"accountDisabled");
}
static int same_text(const char *a,const char *b) {
    WCHAR x[200],y[200];
    return MultiByteToWideChar(CP_UTF8,0,a,-1,x,200) && MultiByteToWideChar(CP_UTF8,0,b,-1,y,200) && !lstrcmpiW(x,y);
}
static void fill_device(Device *d,cJSON *row) {
    memset(d,0,sizeof(*d));
    lstrcpynA(d->id,jstr(row,"id"),sizeof(d->id));
    lstrcpynA(d->ip,jstr(row,"ip"),sizeof(d->ip));
    lstrcpynA(d->ipv6,jstr(row,"ipv6"),sizeof(d->ipv6));
    lstrcpynA(d->name,jstr(row,"name"),sizeof(d->name));
    lstrcpynA(d->os,jstr(row,"os"),sizeof(d->os));
    d->slot=slot_of(d->ip);
    d->online=jyes(row,"online");
    d->favorite=jyes(row,"favorite");
    d->blocked=row_blocked(row);
    d->meta=row;
}
static int before(const void *a,const void *b) {
    const Device *x=a,*y=b;
    int mine=!strcmp(y->ip,A.myIp)-!strcmp(x->ip,A.myIp);
    WCHAR p[200]={0},q[200]={0};
    if (mine) return mine;
    if (x->favorite!=y->favorite) return y->favorite-x->favorite;
    if (x->online!=y->online) return y->online-x->online;
    MultiByteToWideChar(CP_UTF8,0,x->name,-1,p,199); MultiByteToWideChar(CP_UTF8,0,y->name,-1,q,199);
    CharLowerW(p); CharLowerW(q);
    return wcscmp(p,q);
}
static void clear_devices(void) {
    for (int i=0;i<A.deviceCount;i++) cJSON_Delete(A.devices[i].meta);
    for (int i=0;i<A.sharedCount;i++) cJSON_Delete(A.shared[i].meta);
    A.deviceCount=A.sharedCount=0;
    A.dirty=1;
}
static int rows_ok(const cJSON *rows) {
    const cJSON *d,*e;
    if (!cJSON_IsArray(rows) || cJSON_GetArraySize(rows)>4096) return 0;
    cJSON_ArrayForEach(d,rows) {
        const char *id=jstr(d,"id"),*name=jstr(d,"name");
        if (!id[strspn(id," ")] || strlen(id)>540 || !name[strspn(name," ")] || strlen(name)>1536 ||
            strlen(jstr(d,"ip"))>384 || cJSON_GetArraySize(FIELD(d,"labels"))>128) return 0;
        for (e=rows->child;e!=d;e=e->next) if (!strcmp(jstr(e,"id"),id)) return 0;
    }
    return 1;
}
static void take_devices(cJSON *rows) {
    WireLogin login;
    int n=cJSON_GetArraySize(rows);
    wire_account(&login);
    clear_devices();
    A.devices=realloc(A.devices,(n+1)*sizeof(Device));
    A.shared=realloc(A.shared,(n+1)*sizeof(Device));
    if (!A.devices || !A.shared) abort();
    cJSON *next;
    for (cJSON *d=rows->child;d;d=next) {
        next=d->next;
        const char *owner=jstr(d,"ownerId");
        if (!tunnel_row(d) || jyes(d,"shared") || strcmp(jstr(d,"owner"),login.username) || (*owner && strcmp(owner,login.account))) continue;
        fill_device(&A.devices[A.deviceCount++],cJSON_DetachItemViaPointer(rows,d));
    }
    for (cJSON *d=rows->child;d;d=next) {
        next=d->next;
        const char *owner=jstr(d,"owner"),*access=jstr(d,"access"),*ip=jstr(d,"ip");
        if (!tunnel_row(d) || !jyes(d,"shared") || !owner[strspn(owner," ")] || same_text(owner,login.username) ||
            !strcmp(jstr(d,"ownerId"),login.account) || !*access || (!strcmp(access,"none") && !jyes(d,"exitNode")) ||
            row_blocked(d) || jyes(d,"ownerBlocked") || !strcmp(ip,A.myIp) || own_device(ip) || shared_device(ip)) continue;
        Device *to=&A.shared[A.sharedCount];
        fill_device(to,cJSON_DetachItemViaPointer(rows,d));
        lstrcpynA(to->owner,owner,sizeof(to->owner));
        lstrcpynA(to->access,access,sizeof(to->access));
        to->exitNode=jyes(d,"exitNode");
        A.sharedCount++;
    }
    SecureZeroMemory(&login,sizeof(login));
    qsort(A.devices,A.deviceCount,sizeof(Device),before);
}
static const char *refresh_failed(void) { return L("更新列表失败，已暂停 Ping。","Refresh failed. Ping paused."); }
static void devices_came(Call *c) {
    if (c->sid!=A.sid || A.closing) return;
    A.loading=0; A.dirty=1;
    if (A.paused || A.working) return;
    if (c->r.status==401 && wire_expired()) { session_over(); return; }
    cJSON *rows=FIELD(c->r.data,"devices");
    if (c->r.ok && rows_ok(rows)) {
        take_devices(rows);
        A.stale=0;
        name_exit();
        if (A.bubble && !strcmp(A.bubble,refresh_failed())) say("");
    } else {
        A.stale=1;
        say(refresh_failed());
    }
    if (A.signedFirst && !A.persistent)
        say(L("系统安全存储不可用，本次登录仅在程序运行时有效。","Secure storage unavailable. Sign-in lasts until you quit."));
    A.signedFirst=0;
    check_ping();
    if (!A.stale) remote_sync();
}
static void load_devices(void) {
    if (A.paused || A.working || A.closing || A.loading || !A.session || !has_login()) return;
    A.loading=1; A.dirty=1;
    start_call(new_call("devices",NULL,devices_came),wire_account(NULL));
    classic_reload(NULL);
}
DO(refresh_devices) { load_devices(); }
static void pinned(Reply *r,int here,const char *s UNUSED,int n UNUSED) {
    if (r->expired) { session_over(); return; }
    if (!r->ok || !jyes(r->data,"ok")) { if (here) say(L("未能保存置顶状态。","Could not update pinned devices.")); return; }
    if (here) go_home(NULL,0);
    load_devices();
}
DO(pin) {
    Device *d=own_device(s);
    char path[100];
    if (!d || !A.session || A.paused || A.working) return;
    cJSON *body=cJSON_CreateObject();
    cJSON_AddBoolToObject(body,"favorite",!d->favorite);
    snprintf(path,sizeof(path),"devices/%s/edit",d->id);
    api_call(path,body,pinned,NULL,0);
}

/* ---- polling ---- */

static void refresh_routes(void) {
    if (!A.session || A.closing || A.paused || !win_visible()) return;
    A.dirty=1;
    after(AT_ROUTES,2000,refresh_routes);
}
static void poll(void) {
    after(AT_POLL,A.pollEvery*1000,poll);
    load_devices();
    check_release(0);
}
void update_polling(void) {
    if (!A.pollEvery) return;
    int every=!win_visible()?18:page_is("ping")?4:8;
    if (awaiting) every=min(every,max(A.delay,5));
    if (win_visible() && !waiting(AT_ROUTES)) after(AT_ROUTES,2000,refresh_routes);
    if (A.pollEvery==every) return;
    A.pollEvery=every;
    after(AT_POLL,every*1000,poll);
}
static void start_polling(void) {
    A.pollEvery=18;
    after(AT_POLL,18000,poll);
    update_polling();
}
static void stop_polling(void) { A.pollEvery=0; cancel(AT_POLL); cancel(AT_ROUTES); }

/* ---- the connection ---- */

static int unchecked; /* a restored sign-in the server has not confirmed */
static HANDLE browser_cancel;
static void new_session(void) { A.session=1; A.sid++; A.working=1; A.dirty=1; }

static void left_done(Call *c) { if (c->account==wire_account(NULL)) wire_forget(); }
static char leave_note[600];
static int leave_keep,leave_aside; /* aside: another sign-in takes its place */
static void gone(void) {
    unsigned account=wire_account(NULL);
    if (!leave_keep || leave_aside) { store_write(SAVED_LOGIN,NULL,NULL,0); A.directShare=SHARE_OFF; }
    if (account && !wire_expired() && (!leave_keep || !A.persistent)) start_call(new_call("logout",cJSON_CreateObject(),left_done),account);
    else if (!A.closing) wire_forget();
    A.working=0; A.frozen=0;
    if (A.closing) { win_destroy(); return; }
    A.persistent=A.wantsConnection=A.admin=0;
    login(NULL,0);
    say(leave_note);
    update_tray();
}
static void leave(const char *note,int keep) {
    lstrcpynA(leave_note,note,sizeof(leave_note));
    leave_keep=keep; leave_aside=0;
    cancel(AT_RETRY);
    if (!keep) clear_always();
    A.alwaysExit=0; load_exit=0;
    A.alwaysAdapter=0; binding[0]=0;
    suspend_exit(0);
    A.working=1; A.autoAttempt=0;
    stop_polling();
    stop_test();
    A.paused=0; A.loading=0; A.saving=0; A.signingIn=0;
    popup_off();
    end_pair(1);
    A.session=0; A.sid++;
    cJSON_Delete(A.prefs); A.prefs=NULL;
    A.myIp[0]=0;
    A.exit=EXIT_NONE;
    A.offerCount=0;
    clear_devices();
    A.filter=0;
    put("search","");
    stop_tunnel(gone);
}
void session_over(void) { if (!A.closing) leave(L("登录已过期，请重新登录。","Session expired. Sign in again."),0); }
DO(quit) {
    if (A.closing) return;
    if (browser_cancel) SetEvent(browser_cancel);
    A.closing=1; A.frozen=1;
    popup_off();
    leave("",1);
}
static DO(sign_out_now) { if (!A.working && !A.closing && A.session) leave("",0); }
DO(sign_out) {
    if (A.working || !A.session) return;
    approve(L("断开网络并清除本机的登录状态？","Disconnect and clear your saved sign-in?"),ACT0(sign_out_now));
}

int retrying(void) { return waiting(AT_RETRY); }
static int may_retry(void) { return A.reconnect && A.paused && !A.closing && A.session && has_login() && A.wantsConnection; }
static void change_connection(int automatic);
static int schedule_retry(void);
static void retry(void) {
    if (!may_retry()) update_tray();
    else if (A.working || A.changing || A.saving) schedule_retry();
    else change_connection(1);
}
static int schedule_retry(void) {
    cancel(AT_RETRY);
    if (A.autoAttempt || !may_retry()) return 0;
    after(AT_RETRY,A.delay*1000,retry);
    return 1;
}
void reconnect_changed(void) { schedule_retry(); }

static char lost_note[600];
static int dropped;
static void lost(void) {
    A.working=0;
    int queued=schedule_retry();
    if (settings_open() && !(dropped && page_is("account-share"))) { A.frozen=0; A.dirty=1; update_tray(); }
    else go_home(NULL,0);
    if (queued) {
        int n=(int)strlen(lost_note);
        snprintf(lost_note+n,sizeof(lost_note)-n," %d%s",A.delay,L(" 秒后自动重试。","s until retry."));
    }
    say(lost_note);
}
static void connection_lost(const char *reason) {
    if (A.closing) return;
    cancel(AT_RETRY);
    snprintf(lost_note,sizeof(lost_note),"%s%s",reason,
             A.full?L(" 远端出口已断开，设备可能恢复本机网络。"," Remote exit disconnected. Local routing may resume."):"");
    if (!A.session || !has_login()) {
        char note[600];
        snprintf(note,sizeof(note),"%.500s %s",lost_note,L("请重新登录。","Sign in again."));
        leave(note,0);
        return;
    }
    dropped=!A.paused;
    A.working=1; A.autoAttempt=0;
    stop_polling();
    stop_test();
    A.paused=1; A.loading=0; A.signingIn=0;
    suspend_exit(A.wantsConnection);
    A.offerCount=0;
    clear_devices();
    A.myIp[0]=0;
    stop_tunnel(lost);
}
static void connected(int ok) {
    WireLogin user;
    int automatic=A.autoAttempt,own;
    if (A.closing) return;
    if (ok && automatic && !(A.reconnect && A.wantsConnection)) ok=0;
    if (!ok) { connection_lost(open_reason); return; }
    int fresh=(page_is("login") || page_is("browser-login")) && !load_exit && !A.paused;
    ip_of(A.myIp,net.self);
    own=bind_device();
    if (fresh) { load_exit=1; clear_always(); }
    else restore_choice();
    if (wire_account(&user)) { A.admin=user.admin; lstrcpynA(A.account,user.username,sizeof(A.account)); }
    SecureZeroMemory(&user,sizeof(user));
    A.signedFirst=fresh;
    A.paused=0; A.signingIn=0; unchecked=0;
    A.wantsConnection=1;
    A.persistent=remember(1);
    A.directShare=(DirectShare)net.directMode;
    A.alwaysAdapter=own && A.persistent && adapter_wanted();
    A.working=0; A.autoAttempt=0;
    cancel(AT_RETRY);
    start_polling();
    if (automatic && settings_open()) {
        if (page_is("account") && !A.prefs) open_account(NULL,0);
        say(L("已重新连接。","Reconnected."));
    } else { go_home(NULL,0); say(""); }
    A.frozen=0; A.dirty=1;
    update_tray();
    if (A.alwaysAdapter) command(CARD_START,NULL,adapter_restored);
    load_devices();
}
static void open_tunnel(void) {
    int mode=direct_saved()?HS_DIRECT_ALWAYS:A.directShare==SHARE_ONCE?HS_DIRECT_ONCE:HS_DIRECT_OFF;
    WireLogin user;
    wire_account(&user);
    remote_attach(user.account);
    SecureZeroMemory(&user,sizeof(user));
    if (!classic_connect(mode)) { connected(0); return; }
    phase=OPENING;
    opened=connected;
    after(AT_TUNNEL,100,watch);
}
static void me_came(Call *c) {
    WireLogin login;
    if (c->sid!=A.sid || A.closing || !A.working) return;
    cJSON *user=FIELD(c->r.data,"user");
    wire_account(&login);
    int same=c->r.ok && !strcmp(jstr(user,"id"),login.account) && !strcmp(jstr(user,"username"),login.username) &&
             !strcmp(jstr(c->r.data,"mode"),"local") && !jyes(c->r.data,"demo");
    if (same && login.admin!=!strcmp(jstr(user,"role"),"admin")) A.admin=!login.admin;
    SecureZeroMemory(&login,sizeof(login));
    if (same) { unchecked=0; open_tunnel(); return; }
    if (c->r.ok) wire_forget(); /* the name or the account is another one */
    connection_lost(open_reason);
}
/* Opens the tunnel of the current sign-in, checking a restored one first. */
static void resume(const char *reason) {
    lstrcpynA(open_reason,reason,sizeof(open_reason));
    if (unchecked) start_call(new_call("me",NULL,me_came),wire_account(NULL));
    else open_tunnel();
}
static void paused(void) {
    A.paused=1;
    stop_test();
    A.offerCount=0;
    for (int i=0;i<A.deviceCount;i++) A.devices[i].online=0;
    A.working=0; A.autoAttempt=0; A.loading=0;
    A.frozen=0;
    go_home(NULL,0);
    say("");
    update_tray();
}
/* The saved state must say "paused" before the connection is gone. */
static int pause_login(void) {
    A.wantsConnection=0;
    return !A.persistent || remember(0);
}
static void change_connection(int automatic) {
    if (!A.session || A.working || A.changing || A.closing || A.autoAttempt || (automatic && !may_retry())) return;
    cancel(AT_RETRY);
    A.autoAttempt=automatic;
    A.working=1;
    stop_polling();
    if (!automatic) A.frozen=1;
    say(A.paused?L("正在重新连接…","Reconnecting…"):L("正在断开…","Disconnecting…"));
    update_tray();
    if (A.paused) {
        A.wantsConnection=1;
        resume(L("连接中断。","Connection interrupted."));
        return;
    }
    suspend_exit(1);
    if (!pause_login()) { leave(L("连接已关闭。","Connection closed."),0); return; }
    stop_tunnel(paused);
}
static DO(disconnect) { if (!A.paused) change_connection(0); }
DO(toggle_connection) {
    if (A.working || A.changing || A.closing || !A.session) return;
    if (A.paused || (!A.full && A.exit==EXIT_NONE && !A.adapter)) { change_connection(0); return; }
    approve(!has_choice()?L("断开组网也会停止出口和虚拟网卡。继续吗？","Disconnecting also stops exit sharing and the virtual adapter. Continue?"):
        L("断开后将使用本机网络。下次在本次登录中连接时，会尝试恢复同一出口。若不想恢复，请先选择「无」。继续吗？",
          "Disconnecting restores local routing. Reconnecting in this session will retry the same exit. Select None first to forget it. Continue?"),
        ACT0(disconnect));
}
DO(stop_retry) {
    if (!A.session || busy() || !A.paused || A.closing) return;
    int own=!A.autoAttempt;
    int ok=pause_login();
    /* An attempt under way notices this when it is answered. */
    if (!own) return;
    cancel(AT_RETRY);
    if (ok) go_home(NULL,0);
    else leave(L("请重新登录。","Please sign in again."),0);
}

/* ---- for remote.c and the command ---- */

const ClassicSnapshot *core_net(void) { return &net; }
const char *core_binding(void) { return binding; }
const char *core_phase(void) { return phase==ON?"on":phase==OPENING?"connecting":"off"; }
int core_slot(const char *ip) { return slot_of(ip); }
int core_settled(void) { return !A.changing && !A.working && A.exit!=EXIT_PENDING; }
int core_sharing(void) { return providing() || (A.exit==EXIT_PENDING && order.action==HOST_START); }
int core_chosen(char ip[16]) {
    ip[0]=0;
    if (chosen.slot) ip_of(ip,chosen.slot);
    return chosen.slot;
}
int core_keep(const char *ip) {
    ExitSelection to={0};
    const Device *own=own_device(ip);
    const ClassicDevice *d;
    to.slot=slot_of(ip);
    if (phase!=ON || !to.slot || !strcmp(ip,A.myIp) || !may_use_exit(to.slot)) return 0;
    if (own) lstrcpynA(to.id,own->id,sizeof(to.id));
    else {
        d=peer_at(to.slot);
        if (!d || !d->shared || !d->share[0]) return 0;
        to.shared=1; to.version=d->version; to.until=d->until;
        memcpy(to.id,d->id,sizeof(to.id)); memcpy(to.share,d->share,sizeof(to.share));
    }
    reset_choice();
    chosen=to;
    A.exitPeer=to.slot;
    name_exit();
    A.alwaysExit=1;
    save_always();
    wait_for_exit();
    return 1;
}
int core_adapter(int on,int keep) {
    if (A.working || A.changing || phase!=ON || A.exit==EXIT_PENDING || !!on==A.adapter) return 0;
    if (on) adapter_on(NULL,keep);
    else {
        if (A.alwaysAdapter && !remember_adapter(0)) return 0;
        adapter_off();
    }
    return 1;
}
int core_connect(int on) {
    if (!A.session || A.working || A.changing || A.closing || A.autoAttempt || !!on!=A.paused) return 0;
    change_connection(0);
    return 1;
}
DO(core_sign_out) { sign_out_now(NULL,0); }

/* ---- signing in ---- */

static void login_came(Call *c) {
    if (c->sid!=A.sid || A.closing) return;
    if (!c->r.ok || !wire_adopt(c->r.data)) { connection_lost(open_reason); return; }
    unchecked=0;
    A.wantsConnection=1;
    open_tunnel();
}
void core_login(const char *user,const char *password,const char *invite) {
    cJSON *body=cJSON_CreateObject();
    cJSON_AddStringToObject(body,"username",user);
    wire_forget();
    new_session();
    lstrcpynA(open_reason,invite?
        L("注册或连接未完成。请检查用户名、注册码和网络，已注册的账号请直接登录。","Registration or connection did not finish. Check the username, registration code and network. If already registered, sign in."):
        L("未能连接。请核对账号、网络、设备审批和解压目录。","Could not connect. Check your account, network, device approval and extracted files."),sizeof(open_reason));
    Call *c=new_call("salt",body,login_came);
    c->s=_strdup(user); c->password=_strdup(password); c->code=invite?_strdup(invite):NULL;
    start_call(c,0);
}

typedef struct { HANDLE cancel; unsigned sid; char code[10],name[200]; cJSON *reply; int approved; } Browser;
static void browser_code(void *p) {
    Browser *b=p;
    if (b->sid==A.sid && !A.closing && WaitForSingleObject(b->cancel,0)!=WAIT_OBJECT_0) browser_page(b->code);
    A.dirty=1;
}
static void browser_done(void *p) {
    Browser *b=p;
    int stop=WaitForSingleObject(b->cancel,0)==WAIT_OBJECT_0;
    int here=b->sid==A.sid && !A.closing;
    int ok=b->approved && wire_adopt(b->reply);
    if (browser_cancel==b->cancel) browser_cancel=NULL;
    if (here && ok && !stop) {
        WireLogin user;
        if (wire_account(&user)) lstrcpynA(A.account,user.username,sizeof(A.account));
        SecureZeroMemory(&user,sizeof(user));
        unchecked=0;
        A.wantsConnection=1;
        lstrcpynA(open_reason,L("浏览器登录未完成。请检查网络、登录码有效期和设备审批，然后重试。",
            "Browser sign-in did not finish. Check your connection, code expiry and device approval, then retry."),sizeof(open_reason));
        open_tunnel();
    } else if (here) {
        leave(stop?"":L("浏览器登录未完成。请检查网络、登录码有效期和设备审批，然后重试。",
            "Browser sign-in did not finish. Check your connection, code expiry and device approval, then retry."),0);
    }
    CloseHandle(b->cancel);
    cJSON_Delete(b->reply);
    free(b);
}
static int code_ok(const char *s) {
    if (strlen(s)!=9 || s[4]!='-') return 0;
    for (int i=0;i<9;i++) if (i!=4 && !(s[i]>='A' && s[i]<='Z') && !(s[i]>='0' && s[i]<='9')) return 0;
    return 1;
}
static unsigned __stdcall browser_thread(void *p) {
    Browser *b=p;
    WireReply r;
    char body[120]="";
    DWORD from=GetTickCount();
    cJSON *name=cJSON_CreateObject();
    cJSON_AddStringToObject(name,"deviceName",b->name);
    char *text=cJSON_PrintUnformatted(name);
    cJSON_Delete(name);
    wire_call(&r,"device-login/start",text,0);
    cJSON_free(text);
    const char *device=jstr(r.data,"deviceCode"),*user=jstr(r.data,"userCode");
    int interval=jint(r.data,"interval"),life=jint(r.data,"expiresIn");
    int started=r.ok && strlen(device)==64 && strspn(device,"0123456789abcdef")==64;
    int going=started && code_ok(user) && interval>=1 && interval<=15 && life>=1 && life<=300;
    if (started) snprintf(body,sizeof(body),"{\"deviceCode\":\"%s\"}",device);
    if (going) { strcpy(b->code,user); win_post(browser_code,b); }
    cJSON_Delete(r.data);
    while (going) {
        if (WaitForSingleObject(b->cancel,interval*1000)==WAIT_OBJECT_0 || GetTickCount()-from>=(DWORD)life*1000) break;
        wire_call(&r,"device-login/poll",body,0);
        const char *status=jstr(r.data,"status");
        if (r.ok && !strcmp(status,"approved")) { b->reply=r.data; b->approved=1; break; }
        int more=r.ok && jyes(r.data,"ok") && !strcmp(status,"pending");
        cJSON_Delete(r.data);
        if (!more) break;
    }
    if (started && !b->approved) { wire_call(&r,"device-login/cancel",body,0); cJSON_Delete(r.data); }
    SecureZeroMemory(body,sizeof(body));
    win_post(browser_done,b);
    InterlockedDecrement(&running);
    return 0;
}
void core_browser_login(void) {
    Browser *b=calloc(1,sizeof(*b));
    WCHAR host[MAX_COMPUTERNAME_LENGTH+1];
    DWORD n=MAX_COMPUTERNAME_LENGTH+1;
    if (!b) abort();
    if (!GetComputerNameW(host,&n) || !WideCharToMultiByte(CP_UTF8,0,host,-1,b->name,sizeof(b->name),NULL,NULL)) strcpy(b->name,"Windows");
    b->cancel=CreateEventW(NULL,TRUE,FALSE,NULL);
    wire_forget();
    new_session();
    A.signingIn=1;
    b->sid=A.sid;
    browser_cancel=b->cancel;
    browser_page("");
    if (!spawn(browser_thread,b)) win_post(browser_done,b);
}
void core_cancel_login(void) { if (browser_cancel) SetEvent(browser_cancel); }

/* ---- start and end ---- */

static void restore_login(void) {
    WireLogin login;
    int wants=0;
    if (!load_login(&login,&wants)) return;
    new_session();
    A.frozen=1;
    wire_restore(&login);
    lstrcpynA(A.account,login.username,sizeof(A.account));
    SecureZeroMemory(&login,sizeof(login));
    A.persistent=1; unchecked=1; load_exit=1;
    A.wantsConnection=wants;
    A.paused=!(A.reconnect && wants);
    if (A.paused) {
        A.working=0; A.frozen=0;
        go_home(NULL,0);
        update_tray();
        return;
    }
    say(L("正在恢复连接…","Reconnecting…"));
    update_tray();
    resume(L("暂时无法连接。","Unable to connect."));
}
void core_start(void) {
    store_clean_update();
    restore_login();
}

/* ---- other accounts of this user, for the command ---- */

static void kept_name(WCHAR name[40],const char *account) { wsprintfW(name,L"vpn\\%S.login",account); }
static int kept_login(const char *account,WireLogin *login) {
    WCHAR name[40];
    unsigned char raw[512];
    int connect;
    memset(login,0,sizeof(*login));
    kept_name(name,account);
    int n=store_read(name,login_purpose(0),(char*)raw,sizeof(raw));
    int ok=n>0 && decode_login(raw,n,0,login,&connect) && !strcmp(login->account,account);
    SecureZeroMemory(raw,sizeof(raw));
    return ok;
}
static int keep_login(const WCHAR *name,const WireLogin *login,int connect) {
    unsigned char raw[512];
    int n=encode_login(login,connect,raw);
    int ok=store_write(name,login_purpose(0),(char*)raw,n);
    SecureZeroMemory(raw,sizeof(raw));
    return ok;
}
int core_put_aside(char account[25]) {
    WireLogin login;
    WCHAR name[40];
    account[0]=0;
    if (!A.session) return 1;
    int ok=wire_account(&login) && !wire_expired() && login.until>wall();
    if (ok) {
        kept_name(name,login.account);
        ok=keep_login(name,&login,1);
        strcpy(account,login.account);
    }
    SecureZeroMemory(&login,sizeof(login));
    if (ok) { leave("",1); leave_aside=1; }
    return ok;
}
int core_resume(const char *account) {
    WireLogin login;
    WCHAR name[40];
    if (A.session || A.working || !kept_login(account,&login)) return 0;
    int ok=keep_login(SAVED_LOGIN,&login,1);
    SecureZeroMemory(&login,sizeof(login));
    if (!ok) return 0;
    kept_name(name,account);
    store_write(name,NULL,NULL,0);
    restore_login();
    return 1;
}
cJSON *core_accounts(void) {
    cJSON *list=cJSON_CreateArray();
    char kept[64][25];
    WireLogin login;
    unsigned now=A.session?wire_account(&login):0;
    for (int i=now?-1:0,n=store_logins(kept,64);i<n;i++) {
        WireLogin other;
        if (i>=0 && ((now && !strcmp(kept[i],login.account)) || !kept_login(kept[i],&other))) continue;
        cJSON *row=cJSON_CreateObject();
        cJSON_AddStringToObject(row,"id",i<0?login.account:other.account);
        cJSON_AddStringToObject(row,"name",i<0?login.username:other.username);
        cJSON_AddBoolToObject(row,"current",i<0);
        cJSON_AddItemToArray(list,row);
        if (i>=0) SecureZeroMemory(&other,sizeof(other));
    }
    SecureZeroMemory(&login,sizeof(login));
    return list;
}
int core_drop_account(const char *account,WireLogin *login) {
    WCHAR name[40];
    int ok=kept_login(account,login);
    kept_name(name,account);
    store_write(name,NULL,NULL,0);
    return ok;
}
void core_stop(void) {
    if (browser_cancel) SetEvent(browser_cancel);
    if (phase!=IDLE) classic_shutdown();
    for (int i=0;i<30 && running;i++) Sleep(100);
}

/* ---- updates ---- */

typedef struct { ClassicRelease r; char words[2][600]; } News;
/* Only an installed program is replaced without being asked. */
static int auto_update(void) {
    WCHAR path[MAX_PATH+16];
    DWORD n=GetModuleFileNameW(NULL,path,MAX_PATH);
    if (!A.autoUpdate || !n || n>=MAX_PATH) return 0;
    lstrcpyW(wcsrchr(path,'\\')+1,L"Uninstall.exe");
    return GetFileAttributesW(path)!=INVALID_FILE_ATTRIBUTES;
}
static void news_came(void *p) {
    News *n=p;
    int known=n->r.state==REVIEW_NEW || n->r.state==REVIEW_CURRENT;
    A.checking=0; A.dirty=1;
    if (n->r.github!=A.updateGithub) {
        /* Chosen anew in the meantime. */
        int asked=A.askedRelease;
        A.askedRelease=0; A.checked=0;
        free(n);
        check_release(asked);
        return;
    }
    if (known) {
        A.release=n->r.state==REVIEW_NEW;
        A.found=n->r;
        memcpy(A.words,n->words,sizeof(A.words));
    }
    int asked=A.askedRelease && page_is("account");
    if (asked)
        say(!known?L("暂时无法检查更新，请稍后重试。","Couldn't check for updates. Try again later."):
            A.release?"":L("已是最新版本。","You're up to date."));
    A.askedRelease=0;
    free(n);
    if (known && !asked && auto_update()) install_update(NULL,0);
}
static unsigned __stdcall news_thread(void *p) {
    News *n=p;
    release_fetch(&n->r,n->r.github);
    if (n->r.state==REVIEW_NEW) {
        cJSON *doc=wire_public("/api/release-notice");
        cJSON *own=FIELD(doc,"windows");
        const char *zh=jstr(own,"zh"),*en=jstr(own,"en");
        lstrcpynA(n->words[0],*zh?zh:en,sizeof(n->words[0]));
        lstrcpynA(n->words[1],*en?en:zh,sizeof(n->words[1]));
        cJSON_Delete(doc);
    }
    win_post(news_came,n);
    InterlockedDecrement(&running);
    return 0;
}
void check_release(int manual) {
    int alone=auto_update();
    if (A.closing || A.demo || A.updating || (!manual && (!A.background || (!alone && !win_visible())))) return;
    int recent=A.checked && GetTickCount()-(DWORD)A.checked<6*3600*1000;
    if (!manual && (recent || (!alone && !A.updateCheck))) return;
    if (manual) { A.askedRelease=1; say(L("正在检查更新…","Checking for updates…")); }
    if (A.checking) return;
    A.checked=max(GetTickCount(),1);
    News *n=calloc(1,sizeof(*n));
    if (!n) abort();
    A.checking=1;
    n->r.state=REVIEW_FAILED;
    n->r.github=A.updateGithub;
    if (!spawn(news_thread,n)) win_post(news_came,n);
}
DO(later_release) { A.release=0; A.checked=GetTickCount(); A.dirty=1; }

/* Downloads the version of the notice and hands over to its installer. */
enum { SETUP_RUNS, SETUP_MISSING, SETUP_DAMAGED, SETUP_UNSAVED, SETUP_STUCK };
static int packageSize,packagePercent; /* of the one download */
static void percent_came(void *p) { if (A.updating) { A.updating=(int)(INT_PTR)p+1; A.dirty=1; } }
static void got_bytes(int n) {
    int now=(int)(n*100LL/packageSize);
    if (now!=packagePercent) win_post(percent_came,(void*)(INT_PTR)(packagePercent=now));
}
static void setup_came(void *p) {
    static const char *const notes[][2]={
        {"安装程序正在更新 hahascale。","The installer is updating hahascale."},
        {"下载失败，请检查网络后重试。","Download failed. Check your connection and try again."},
        {"文件校验失败，没有更新。","Checksum mismatch. Nothing was updated."},
        {"无法保存安装包。","Could not save the package."},
        {"无法打开安装程序。","Could not start the installer."}};
    A.updating=0;
    later_release(NULL,0);
    say(notes[(INT_PTR)p][english]);
}
static unsigned __stdcall setup_thread(void *p) {
    ClassicRelease *r=p;
    WCHAR path[MAX_PATH];
    int damaged;
    INT_PTR result;
    char *data=release_download(r,got_bytes,&damaged);
    if (!data) result=damaged?SETUP_DAMAGED:SETUP_MISSING;
    else if (!store_update(r->filename,data,r->size,path)) result=SETUP_UNSAVED;
    else result=win_run_setup(path)?SETUP_RUNS:SETUP_STUCK;
    free(data);
    free(r);
    win_post(setup_came,(void*)result);
    InterlockedDecrement(&running);
    return 0;
}
DO(install_update) {
    if (!A.release || A.updating || A.demo) return;
    ClassicRelease *r=malloc(sizeof(*r));
    if (!r) abort();
    *r=A.found;
    packageSize=r->size; packagePercent=0;
    A.updating=1; A.dirty=1;
    if (!spawn(setup_thread,r)) { free(r); setup_came((void*)SETUP_MISSING); }
}
