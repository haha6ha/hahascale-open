/* `hahascale` in a command prompt: the names, options and words of
 * Windows/client/src/cli.rs. It asks the running program and starts it when
 * needed, see console.c. */
#include <winsock2.h>
#include <windows.h>
#include <process.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cJSON.h"
#include "offer.h"
#include "pipe.h"
#include "release.h"
#include "store.h"
#include "wire.h"

#define UNUSED __attribute__((unused))
#define L(zh,en) (english?(en):(zh))
#define FIELD(o,k) cJSON_GetObjectItemCaseSensitive((o),(k))
#ifdef CLASSIC_LOOPBACK_TEST
int classic_test_port;
#endif
int english=1;

/* ---- output ---- */

static WCHAR *wide(const char *s) {
    int n=MultiByteToWideChar(CP_UTF8,0,s,-1,NULL,0);
    WCHAR *w=malloc((n+1)*sizeof(WCHAR));
    if (!w) abort();
    w[0]=0;
    MultiByteToWideChar(CP_UTF8,0,s,-1,w,n);
    return w;
}
static char *narrow(const WCHAR *w,UINT page) {
    int n=WideCharToMultiByte(page,0,w,-1,NULL,0,NULL,NULL);
    char *s=malloc(n+1);
    if (!s) abort();
    s[0]=0;
    WideCharToMultiByte(page,0,w,-1,s,n,NULL,NULL);
    return s;
}
static int terminal(DWORD which) { DWORD mode; return GetConsoleMode(GetStdHandle(which),&mode); }
/* A console shows Unicode. Everything else gets the code page of the console. */
static void emit(DWORD which,const char *text) {
    HANDLE to=GetStdHandle(which);
    DWORD done;
    int extra=0,n=0;
    for (const char *p=text;*p;p++) extra+=*p=='\n';
    char *lines=malloc(strlen(text)+extra+1);
    if (!lines) abort();
    for (const char *p=text;*p;p++) { if (*p=='\n') lines[n++]='\r'; lines[n++]=*p; }
    lines[n]=0;
    WCHAR *w=wide(lines);
    if (terminal(which)) {
        int size=lstrlenW(w);
        for (int at=0;at<size;at+=8000) WriteConsoleW(to,w+at,min(8000,size-at),&done,NULL);
    } else {
        UINT page=GetConsoleOutputCP();
        char *data=narrow(w,page?page:CP_UTF8);
        WriteFile(to,data,(DWORD)strlen(data),&done,NULL); /* the reader may have gone */
        free(data);
    }
    free(w); free(lines);
}
static const char *vform(const char *f,va_list v) {
    static char text[4][4096];
    static int at;
    char *out=text[at=(at+1)%4];
    vsnprintf(out,4095,f,v);
    out[4095]=0;
    return out;
}
__attribute__((format(printf,1,2))) static const char *form(const char *f,...) {
    va_list v;
    va_start(v,f);
    const char *s=vform(f,v);
    va_end(v);
    return s;
}
__attribute__((format(printf,1,2))) static void put(const char *f,...) {
    va_list v;
    va_start(v,f);
    emit(STD_OUTPUT_HANDLE,vform(f,v));
    va_end(v);
    emit(STD_OUTPUT_HANDLE,"\n");
}
static void note(const char *text) { emit(STD_ERROR_HANDLE,text); emit(STD_ERROR_HANDLE,"\n"); }
__attribute__((noreturn)) static void stop(const char *text) { note(text); ExitProcess(1); }

static const char *str(const cJSON *v,const char *name) { const char *s=cJSON_GetStringValue(FIELD(v,name)); return s?s:""; }
static int yes(const cJSON *v,const char *name) { return cJSON_IsTrue(FIELD(v,name)); }
static int is(const cJSON *v,const char *name,const char *text) { return !strcmp(str(v,name),text); }
typedef struct { char *text; size_t n,size; } Buffer;
static void grow(Buffer *b,const char *s) {
    size_t n=strlen(s);
    if (b->n+n+1>b->size) { b->size=(b->n+n+1)*2; b->text=realloc(b->text,b->size); if (!b->text) abort(); }
    memcpy(b->text+b->n,s,n+1);
    b->n+=n;
}
static void line(Buffer *b,int deep) { grow(b,"\n"); while (deep--) grow(b,"  "); }
static void pretty(Buffer *b,const cJSON *v,int deep) {
    if ((cJSON_IsArray(v) || cJSON_IsObject(v)) && v->child) {
        int list=cJSON_IsArray(v);
        const cJSON *k;
        grow(b,list?"[":"{");
        cJSON_ArrayForEach(k,v) {
            if (k!=v->child) grow(b,",");
            line(b,deep+1);
            if (!list) {
                cJSON *name=cJSON_CreateString(k->string);
                char *s=cJSON_PrintUnformatted(name);
                grow(b,s); grow(b,": ");
                cJSON_free(s); cJSON_Delete(name);
            }
            pretty(b,k,deep+1);
        }
        line(b,deep);
        grow(b,list?"]":"}");
        return;
    }
    char *s=cJSON_PrintUnformatted(v);
    grow(b,s?s:"null");
    cJSON_free(s);
}
static void put_json(const cJSON *v) {
    Buffer b={0},ascii={0};
    pretty(&b,v,0);
    grow(&b,"\n");
    if (terminal(STD_OUTPUT_HANDLE)) emit(STD_OUTPUT_HANDLE,b.text);
    else {
        /* Only ASCII, so that no code page can damage it on its way to a script. */
        WCHAR *w=wide(b.text);
        char one[8];
        for (WCHAR *p=w;*p;p++) {
            snprintf(one,sizeof(one),*p<128?"%c":"\\u%04x",*p);
            grow(&ascii,one);
        }
        emit(STD_OUTPUT_HANDLE,ascii.text);
        free(w); free(ascii.text);
    }
    free(b.text);
}
/* Padded by characters, not bytes. */
static const char *pad(const char *s,int width) {
    int n=0;
    for (const char *p=s;*p;p++) n+=(*p&0xc0)!=0x80;
    return form("%.3000s%*s",s,max(0,width-n),"");
}
static WCHAR *lower(const char *s) { WCHAR *w=wide(s); CharLowerW(w); return w; }
static int same(const char *a,const char *b) {
    WCHAR *x=lower(a),*y=lower(b);
    int r=!lstrcmpW(x,y);
    free(x); free(y);
    return r;
}
static int contains(const char *text,const char *part) {
    WCHAR *x=lower(text),*y=lower(part);
    int r=wcsstr(x,y)!=NULL;
    free(x); free(y);
    return r;
}

/* ---- options ---- */

typedef enum { FLAG, SWITCH, TEXT, ONE } Kind; /* SWITCH: true if named alone, or --name=false */
typedef struct { const char *name,*other; Kind kind; const char *valueZh,*valueEn,*zh,*en; } Opt; /* ONE: valueZh has the choices */
enum { MANY=64 };
typedef struct { int count,items; const char *name[MANY],*value[MANY],*item[MANY]; } Args;
typedef struct {
    const char *name,*zh,*en,*itemsZh,*itemsEn;
    int least,most;
    const Opt *options[3];
    int (*run)(const Args*);
} Entry;
static const Opt SETTINGS[]={
    {"exit-node","",TEXT,"设备","DEVICE","整机使用这台设备的公网出口，填 IP 或名称，留空停用","send internet traffic through this device, by IP or name. Empty stops it"},
    {"advertise-exit-node","",SWITCH,0,0,"把本机用作出口节点","offer this device as an exit node"},
    {"hostname","",TEXT,"名称","NAME","本机在设备列表中的名称","the name of this device in the device list"},
    {"exit-node-protocol","",ONE,"auto|ipv4",0,"出口使用的协议，此版本仅支持 IPv4","protocols for the exit. This edition supports IPv4 only"},
    {"direct-sharing","",ONE,"off|once|always",0,"与其他账号的设备直连","direct connections with devices of other accounts"},
    {"adapter","",SWITCH,0,0,"虚拟网卡，关闭后其他应用不能访问私人网络","the virtual adapter. Without it, other apps cannot reach the network"},
    {"shields-up","",SWITCH,0,0,"拒绝其他设备主动连入本机","refuse connections that other devices open to this one"},
    {"update-check","",SWITCH,0,0,"启动时检查新版本，默认开启","look for a new version at the start, on by default"},
    {"auto-update","",SWITCH,0,0,"自动下载并安装新版本","download and install new versions by itself"},
    {"accept-dns","",SWITCH,0,0,"用设备名访问其他设备，默认开启","reach other devices by name, on by default"},
    {"accept-routes","",SWITCH,0,0,"访问其他设备共享的子网","reach the subnets that other devices share"},
    {"advertise-routes","",TEXT,"网段","SUBNETS","共享本机所在的局域网，多个用逗号隔开，留空停用。需要在用户中心批准","share local networks, separated by commas. Empty stops it. They need approval in the user center"},
    {"report-posture","",SWITCH,0,0,"向用户中心上报本机序列号","show the serial number of this computer in the user center"},
    {"accept-risk","",ONE,"lose-ssh|all",0,"Windows 上不需要，可以照写","not needed on Windows, accepted for scripts"},
    {"yes","",FLAG,0,0,"同上","same"},{0}};
#define OPTIONS(...) ((const Opt[]){__VA_ARGS__,{0}})
#define JSON_OPT {"json","",FLAG,0,0,"输出 JSON","print JSON"}
#define TIMEOUT_OPT {"timeout","",TEXT,"时长","DURATION","最长等待时间，例如 30s，默认不限","longest wait, for example 30s. No limit by default"}
#define YES_OPT {"yes","",FLAG,0,0,"不再询问","do not ask"}
/* Of other editions. Refused by name, so that no script believes they worked. */
static const char *const OTHERS[]={"cert","appc-routes","bugreport","completion","dns","file","funnel","licenses","metrics","nc","netns","service",
    "syspolicy","systray","trust","web","debug",0};
static const char *const REFUSED[]={"advertise-connector","ssh","version","advertise-tags","auth-key","authkey","exit-node-allow-lan-access","icmp","login-server",
    "netfilter-mode","nickname","operator","peerapi","qr","relay-server-port","size","snat-subnet-routes","stateful-filtering","tsmp","unattended","webclient",0};
static int listed(const char *const *list,const char *name) { for (;*list;list++) if (!strcmp(*list,name)) return 1; return 0; }

static const char *text(const Args *a,const char *name) { /* the last one counts, NULL without */
    for (int i=a->count-1;i>=0;i--) if (!strcmp(a->name[i],name)) return a->value[i];
    return NULL;
}
static int has(const Args *a,const char *name,const char *value) { const char *s=text(a,name); return s && !strcmp(s,value); }
static int on(const Args *a,const char *name) { return has(a,name,"true"); }
static int unless_off(const Args *a,const char *name) { return !has(a,name,"false"); }
static const char *truth(const char *s) {
    if (!s) return NULL;
    if (!_stricmp(s,"true") || !strcmp(s,"1") || !_stricmp(s,"t")) return "true";
    if (!_stricmp(s,"false") || !strcmp(s,"0") || !_stricmp(s,"f")) return "false";
    return NULL;
}
static int among(const char *choices,const char *value) {
    size_t n=strlen(value);
    for (const char *p=choices;n && p;p=strchr(p,'|')) {
        if (*p=='|') p++;
        if (!strncmp(p,value,n) && (!p[n] || p[n]=='|')) return 1;
    }
    return 0;
}
/* 1 fine, 0 the help is wanted, -1 wrong with the reason in error. As in
 * Tailscale, one dash and two mean the same. */
static int parse(const Entry *e,int n,char **argv,Args *a,const char **error) {
    int plain=0;
    memset(a,0,sizeof(*a));
    *error=L("参数太多。","Too many arguments.");
    for (int i=0;i<n;i++) {
        char *word=argv[i],name[64];
        if (plain || word[0]!='-' || !word[1]) {
            if (a->items==MANY) return -1;
            a->item[a->items++]=word;
            continue;
        }
        const char *from=word+1+(word[1]=='-'),*value=strchr(from,'=');
        if (!*from) { plain=1; continue; }
        lstrcpynA(name,from,sizeof(name));
        if (value && value-from<(int)sizeof(name)) name[value-from]=0;
        if (value) value++;
        if (!strcmp(name,"h") || !strcmp(name,"help")) return 0;
        const Opt *o=NULL;
        for (int k=0;k<3 && e->options[k] && !o;k++)
            for (const Opt *p=e->options[k];p->name && !o;p++) if (!strcmp(p->name,name) || (*p->other && !strcmp(p->other,name))) o=p;
        if (!o) {
            *error=listed(REFUSED,name)?form(L("极致兼容版不支持 --%s，未更改任何设置。","The Ultra Compatible edition does not support --%s. Nothing was changed."),name):
                form(L("没有这个选项：%.500s","Unknown option: %.500s"),word);
            return -1;
        }
        const char *next=i+1<n?argv[i+1]:NULL;
        if (o->kind==FLAG || o->kind==SWITCH) {
            if (!value && o->kind==SWITCH && truth(next)) { value=next; i++; }
            value=value?truth(value):"true";
        } else {
            if (!value && next) { value=next; i++; }
            if (o->kind==ONE && value && !among(o->valueZh,value)) value=NULL;
        }
        if (!value) {
            *error=form(L("--%s 的值无效。见 hahascale %s --help。","Invalid value for --%s. See hahascale %s --help."),o->name,e->name);
            return -1;
        }
        if (a->count==MANY) return -1;
        a->name[a->count]=o->name;
        a->value[a->count++]=value;
    }
    if (a->items<e->least || a->items>e->most) {
        *error=form(L("用法：hahascale %s %s","Usage: hahascale %s %s"),e->name,L(e->itemsZh,e->itemsEn));
        return -1;
    }
    return 1;
}
/* 90, 90s, 2m or 1h in ms, 0 for no limit. */
static ULONGLONG duration(const char *s) {
    char *end;
    unsigned long n=strtoul(s,&end,10);
    unsigned long unit=!*end || !strcmp(end,"s")?1:!strcmp(end,"m")?60:!strcmp(end,"h")?3600:0;
    if (*s<'0' || *s>'9' || !unit || n>=(1ul<<31)/unit)
        stop(form(L("时长无效：%.100s。例如 30s、2m。","Invalid duration: %.100s. Use for example 30s or 2m."),s));
    return (ULONGLONG)n*unit*1000;
}
static ULONGLONG ticks(void) { /* GetTickCount without its end after 49 days */
    static DWORD last;
    static ULONGLONG high;
    DWORD now=GetTickCount();
    if (now<last) high+=1ull<<32;
    last=now;
    return high+now;
}

/* ---- the running program ---- */

static volatile LONG interrupted;
/* Ctrl+C sets a flag, so that the program hears that the command has ended. */
static BOOL WINAPI on_interrupt(DWORD kind) { interrupted=1; return kind==CTRL_C_EVENT || kind==CTRL_BREAK_EVENT; }

static int raised(void) {
    HANDLE token;
    TOKEN_ELEVATION_TYPE type=TokenElevationTypeDefault; /* also before Vista */
    DWORD n;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) return 0;
    GetTokenInformation(token,TokenElevationType,&type,sizeof(type),&n);
    CloseHandle(token);
    return type==TokenElevationTypeFull;
}
/* Not by the session: on XP the first user has number 0. */
static int no_desktop(void) {
    USEROBJECTFLAGS f={0};
    DWORD n;
    return !GetUserObjectInformationW(GetProcessWindowStation(),UOI_FLAGS,&f,sizeof(f),&n) || !(f.dwFlags&WSF_VISIBLE);
}
static int start(const WCHAR *path,const WCHAR *argument) {
    WCHAR command[MAX_PATH+40],folder[MAX_PATH];
    STARTUPINFOW s={0};
    PROCESS_INFORMATION p;
    s.cb=sizeof(s);
    wsprintfW(command,L"\"%s\" %s",path,argument);
    lstrcpynW(folder,path,MAX_PATH);
    *wcsrchr(folder,'\\')=0;
    /* It inherits no handles. Otherwise a pipe from this command would never end. */
    if (!CreateProcessW(path,command,NULL,NULL,FALSE,0,NULL,folder,&s,&p)) return 0;
    CloseHandle(p.hThread);
    CloseHandle(p.hProcess);
    return 1;
}
static void launch(const WCHAR *argument) {
#ifdef CLASSIC_LOOPBACK_TEST
    (void)argument; (void)start;
    stop("TEST: not running");
#else
    WCHAR path[MAX_PATH],*end;
    DWORD n=GetModuleFileNameW(NULL,path,MAX_PATH);
    if (!n || n>=MAX_PATH-20) ExitProcess(1);
    for (int i=0;i<2;i++) if ((end=wcsrchr(path,'\\'))) *end=0;
    lstrcatW(path,L"\\hahascale.exe");
    if (no_desktop()) stop(L("hahascale 没有运行，而这里没有桌面。请先在桌面上打开 hahascale。","hahascale is not running, and there is no desktop here. Open hahascale on the desktop first."));
    /* The window must not run as administrator. */
    if (raised()) stop(L("hahascale 没有运行。请先打开它，或在不是管理员的命令行窗口中运行。","hahascale is not running. Open it first, or use a command prompt that is not an administrator."));
    if (!start(path,argument)) {
        DWORD e=GetLastError();
        char *name=narrow(path,CP_UTF8);
        stop(form(L("无法启动 %.800s：%lu","Could not start %.800s: %lu"),name,e));
    }
#endif
}
static int running(void) {
#ifdef CLASSIC_LOOPBACK_TEST
    return 0;
#else
    HANDLE only=OpenMutexW(SYNCHRONIZE,FALSE,L"Local\\P2PLink-Desktop-731bfa89");
    if (only) CloseHandle(only);
    return only!=NULL;
#endif
}
/* Sends one request. show gets every message before the last. NULL after
 * Ctrl+C. The pipe is closed. */
static cJSON *talk_until(HANDLE pipe,cJSON *request,void (*show)(const cJSON*)) {
    const char *gone=L("hahascale 已退出。","hahascale has quit.");
    char *out=cJSON_PrintUnformatted(request),*data=NULL,*end;
    int n=0,size=0;
    cJSON *last=NULL;
    cJSON_Delete(request);
    if (!out || !pipe_write(pipe,out,(int)strlen(out),5000) || !pipe_write(pipe,"\n",1,5000)) stop(gone);
    cJSON_free(out);
    while (!last && !interrupted) {
        if (size-n<65537) { size=n+131072; data=realloc(data,size); if (!data) abort(); }
        int k=pipe_read(pipe,data+n,65536,200);
        if (k==PIPE_LATE) continue;
        if (k<=0) stop(gone);
        n+=k;
        while (!last && (end=memchr(data,'\n',n))) {
            *end++=0;
            cJSON *reply=cJSON_Parse(data);
            const char *error=cJSON_GetStringValue(FIELD(reply,"error"));
            n-=(int)(end-data);
            if (error) stop(error);
            memmove(data,end,n);
            if (yes(reply,"done")) { cJSON_DeleteItemFromObjectCaseSensitive(reply,"done"); last=reply; break; }
            if (!yes(reply,"wait") && show) show(reply);
            cJSON_Delete(reply);
        }
    }
    free(data);
    CloseHandle(pipe);
    return last;
}
static cJSON *request(const char *what) { cJSON *o=cJSON_CreateObject(); cJSON_AddStringToObject(o,"do",what); return o; }
static HANDLE open_pipe(void) {
    HANDLE pipe=pipe_connect();
    if (pipe) return pipe;
    if (GetLastError()==ERROR_ACCESS_DENIED) stop(L("无法确认 hahascale 正在由当前用户运行。","Could not make sure that hahascale runs as this user."));
    int was=running(); /* just started by the user, or a version without the command */
    if (!was) launch(L"--background");
    ULONGLONG end=ticks()+(was?5000:20000);
    while (ticks()<end && !interrupted) {
        Sleep(200);
        if (!(pipe=pipe_connect())) continue;
        /* It connects by itself if it was connected before. */
        for (;;) {
            cJSON *state=talk_until(pipe,request("status"),NULL);
            int busy=is(state,"state","connecting");
            cJSON_Delete(state);
            if (busy) Sleep(300);
            pipe=pipe_connect();
            if (!pipe || !busy || interrupted || ticks()>=end) break;
        }
        if (pipe) return pipe;
    }
    if (interrupted) ExitProcess(130);
    stop(L("hahascale 没有响应。如果正在运行旧版本，请退出后重新打开。","hahascale does not answer. If an older version is running, quit it and open it again."));
}
static cJSON *talk(cJSON *o,void (*show)(const cJSON*)) {
    cJSON *reply=talk_until(open_pipe(),o,show);
    if (!reply) ExitProcess(130);
    return reply;
}
static cJSON *ask(const char *what) { return talk(request(what),NULL); }
/* Without starting the program. NULL: it does not run. */
static cJSON *look(void) {
    HANDLE pipe=pipe_connect();
    return pipe?talk_until(pipe,request("status"),NULL):NULL;
}

/* ---- words ---- */

static const char *exit_line(const cJSON *reply) {
    const cJSON *e=FIELD(reply,"exit");
    const char *name=str(e,"name"),*ip=str(e,"ip"),*blocked=yes(e,"blocked")?L("，公网流量已暂停",". Internet traffic is paused"):"";
    if (is(e,"state","none")) return L("未使用","None");
    if (is(e,"state","share")) return L("本机正在提供出口","This device is an exit node");
    if (is(e,"state","changed") || is(e,"state","revoked"))
        return form("%s%s",L("设备或授权已变更，请重新选择","The device or its grant changed. Choose again"),blocked);
    if (!strcmp(ip,"share")) return L("本机出口，等待启用","This device, waiting");
    name=!*name || !strcmp(name,ip)?ip:form("%s (%s)",name,ip);
    if (is(e,"state","on")) return name;
    return form("%s%s%s",name,L("，等待对方",", waiting for the device"),blocked);
}
static void device_line(const cJSON *d,const char *what) {
    const char *owner=str(d,"owner");
    put("%s  %s  %s  %s%s%s",pad(str(d,"ip"),15),pad(str(d,"name"),24),pad(str(d,"os"),8),what,*owner?L("  共享自 ","  shared by "):"",owner);
}
static int order(const void *a,const void *b) {
    const cJSON *x=*(cJSON*const*)a,*y=*(cJSON*const*)b;
    int v;
    if ((v=yes(y,"me")-yes(x,"me"))) return v;
    if ((v=!!*str(x,"owner")-!!*str(y,"owner"))) return v;
    if ((v=yes(y,"online")-yes(x,"online"))) return v;
    WCHAR *p=wide(str(x,"name")),*q=wide(str(y,"name"));
    v=lstrcmpiW(p,q);
    free(p); free(q);
    return v;
}
static int find_text(const cJSON *list,const char *s) {
    const cJSON *v;
    cJSON_ArrayForEach(v,list) if (cJSON_IsString(v) && !strcmp(v->valuestring,s)) return 1;
    return 0;
}
/* The texts of a list that are not in without. */
static void joined(Buffer *b,const cJSON *list,const cJSON *without,const char *between) {
    const cJSON *v;
    grow(b,"");
    cJSON_ArrayForEach(v,list) {
        if (!cJSON_IsString(v) || find_text(without,v->valuestring)) continue;
        if (b->n) grow(b,between);
        grow(b,v->valuestring);
    }
}
static void net_row(const char *title,const cJSON *list,const cJSON *without) {
    Buffer b={0};
    joined(&b,list,without,", ");
    if (b.n) put("%s%s",title,b.text);
    free(b.text);
}
static void show_status(const cJSON *reply) {
    const char *state=str(reply,"state"),*user=str(reply,"user");
    const cJSON *net=FIELD(reply,"network"),*extra=FIELD(reply,"extra"),*d;
    const char *title=!strcmp(state,"on")?L("已连接","Connected"):!strcmp(state,"down")?L("已断开。运行 hahascale up 重新连接。","Disconnected. Run hahascale up to reconnect."):
        !strcmp(state,"login")?L("正在等待浏览器确认登录","Waiting for browser approval"):
        !strcmp(state,"waiting") || !strcmp(state,"connecting")?L("正在重连…","Reconnecting…"):L("未登录。运行 hahascale up 登录。","Signed out. Run hahascale up to sign in.");
    put("%s%s%s",title,*user?"  ·  ":"",user);
    if (strcmp(state,"on")) return;
    put("IP        %s%s",str(reply,"ip"),yes(reply,"adapter")?"":L("  （虚拟网卡未启用）","  (adapter off)"));
    put("%s%s",L("出口节点  ","Exit node "),exit_line(reply));
    if (yes(reply,"shields")) put("%s",L("拒绝连入  已开启","Shields   up"));
    net_row(L("共享子网  ","Sharing   "),FIELD(net,"shared"),NULL);
    net_row(L("等待批准  ","Waiting   "),FIELD(net,"offered"),FIELD(net,"shared"));
    net_row(L("可用子网  ","Subnets   "),FIELD(net,"used"),NULL);
    if (yes(net,"failed")) put("%s",L("设备名或子网未能完全启用，请重新开启虚拟网卡。","Device names or subnets are not fully on. Turn the adapter off and on."));
    cJSON_ArrayForEach(d,FIELD(extra,"unsigned"))
        put(L("新设备 %s 还没有签名，不能互访。核对后运行 hahascale lock sign %s","The new device %s is not signed and cannot connect. To allow it, run hahascale lock sign %s"),str(d,"name"),str(d,"ip"));
    cJSON_ArrayForEach(d,FIELD(extra,"remote"))
        put(L("用户中心请求开启 %s。查看并决定：hahascale approve","The user center asks for %s. To look and decide: hahascale approve"),str(d,"name"));
    put("%s","");
    int n=cJSON_GetArraySize(FIELD(reply,"devices")),i=0;
    const cJSON **rows=malloc((n+1)*sizeof(*rows));
    if (!rows) abort();
    cJSON_ArrayForEach(d,FIELD(reply,"devices")) rows[i++]=d;
    qsort(rows,n,sizeof(*rows),order);
    for (i=0;i<n;i++) device_line(rows[i],yes(rows[i],"me")?L("本机","this device"):yes(rows[i],"online")?str(rows[i],"path"):L("离线","offline"));
    free(rows);
}
static void show_code(const cJSON *reply) {
    put("%s\n\n    %s\n",L("请在任意设备的浏览器打开：","Open this page in a browser on any device:"),str(reply,"url"));
    put("%s\n\n    %s\n",L("登录后输入这个登录码并允许：","Sign in, enter this code and approve:"),str(reply,"code"));
    put("%s",L("登录码 5 分钟内有效，请勿发给他人。正在等待…","The code expires in 5 minutes. Keep it private. Waiting…"));
}
static int confirm(const char *question) {
    char answer[20]="";
    emit(STD_OUTPUT_HANDLE,question);
    if (!fgets(answer,sizeof(answer),stdin)) return 0;
    answer[strcspn(answer," \r\n")]=0;
    return !_stricmp(answer,"y") || !_stricmp(answer,"yes");
}

/* ---- commands ---- */

static const cJSON *own(const cJSON *reply) {
    const cJSON *d;
    cJSON_ArrayForEach(d,FIELD(reply,"devices")) if (yes(d,"me")) return d;
    return NULL;
}
/* One row of the status by address or name. */
static const cJSON *device(const cJSON *reply,const char *target) {
    const cJSON *d,*found=NULL;
    cJSON_ArrayForEach(d,FIELD(reply,"devices")) {
        if (!*target || (!same(str(d,"ip"),target) && !same(str(d,"ipv6"),target) && !same(str(d,"name"),target))) continue;
        if (found) stop(L("有多台同名设备，请改用 IP。","Several devices have this name. Use the IP address."));
        found=d;
    }
    if (!found && !is(reply,"state","on")) stop(L("尚未连接。","Not connected."));
    if (!found) stop(form(L("没有找到设备：%.400s","No such device: %.400s"),target));
    return found;
}
/* The settings that up, login and set have in common. */
static cJSON *settings(const Args *a) {
    cJSON *set=cJSON_CreateObject();
    int share=on(a,"advertise-exit-node");
    const char *exit=text(a,"exit-node"),*name=text(a,"hostname");
    if (share && exit && *exit) stop(L("本机不能同时使用出口节点和提供出口节点。","This device cannot use an exit node and be one at the same time."));
    if (name) {
        int n=0;
        for (;*name;name++) n+=(*name&0xc0)!=0x80;
        if (n>48) stop(L("设备名最多 48 个字符。","Use up to 48 characters for the device name."));
    }
    for (const Opt *o=SETTINGS;o->name;o++) {
        const char *v=text(a,o->name);
        /* An exit in use ends anyway when this device becomes one. */
        if (!v || !strcmp(o->name,"accept-risk") || !strcmp(o->name,"yes") || (share && !strcmp(o->name,"exit-node"))) continue;
        if (o->kind==SWITCH) cJSON_AddBoolToObject(set,o->name,!strcmp(v,"true"));
        else cJSON_AddStringToObject(set,o->name,v);
    }
    return set;
}
static int chosen(const cJSON *set) { return *str(set,"exit-node") || yes(set,"advertise-exit-node"); }
/* An exit needs a moment to answer. */
static int finish(cJSON *reply,int wait) {
    ULONGLONG end=ticks()+12000;
    while (wait && (is(FIELD(reply,"exit"),"state","wait") || is(FIELD(reply,"exit"),"state","pending")) && ticks()<end && !interrupted) {
        Sleep(500);
        cJSON_Delete(reply);
        reply=ask("status");
    }
    show_status(reply);
    cJSON_Delete(reply);
    return 1;
}
static unsigned __stdcall time_out(void *p) {
    DWORD seconds=(DWORD)(UINT_PTR)p;
    for (;seconds;seconds--) Sleep(1000);
    stop(L("等待超时。","Timed out."));
}
static void add_default(cJSON *set,const char *name,cJSON *v) {
    if (FIELD(set,name)) cJSON_Delete(v);
    else cJSON_AddItemToObject(set,name,v);
}
static int go_up(const Args *a,int login) {
    cJSON *set=settings(a),*o=request("up");
    const char *limit=text(a,"timeout");
    int exit=chosen(set);
    if (on(a,"reset")) {
        static const char *const off[]={"shields-up","auto-update","accept-routes","report-posture"};
        for (int i=0;i<4;i++) add_default(set,off[i],cJSON_CreateFalse());
        add_default(set,"update-check",cJSON_CreateTrue());
        add_default(set,"accept-dns",cJSON_CreateTrue());
        add_default(set,"exit-node-protocol",cJSON_CreateString("auto"));
        add_default(set,"direct-sharing",cJSON_CreateString("off"));
        add_default(set,"advertise-routes",cJSON_CreateString(""));
        if (!exit) {
            add_default(set,"exit-node",cJSON_CreateString(""));
            add_default(set,"advertise-exit-node",cJSON_CreateFalse());
            add_default(set,"adapter",cJSON_CreateFalse());
        }
    }
    DWORD seconds=limit?(DWORD)(duration(limit)/1000):0;
    if (seconds) CloseHandle((HANDLE)_beginthreadex(NULL,0,time_out,(void*)(UINT_PTR)seconds,0,NULL));
    cJSON_AddBoolToObject(o,"login",login || on(a,"force-reauth"));
    cJSON_AddItemToObject(o,"set",set);
    return finish(talk(o,show_code),exit);
}
static int up(const Args *a) { return go_up(a,0); }
static int login(const Args *a) { return go_up(a,1); }
static int down(const Args *a UNUSED) { cJSON_Delete(ask("down")); return 1; }
static int logout(const Args *a UNUSED) { cJSON_Delete(ask("logout")); return 1; }
static int change(const Args *a) {
    cJSON *set=settings(a),*o=request("set");
    int exit=chosen(set);
    if (!set->child) stop(L("请指定要更改的设置，见 hahascale set --help。","Name a setting to change. See hahascale set --help."));
    cJSON_AddItemToObject(o,"set",set);
    return finish(talk(o,NULL),exit);
}
static int accounts(const Args *a) {
    int remove=a->items && !strcmp(a->item[0],"remove");
    const char *target=remove?a->items>1?a->item[1]:"":a->items==1 && !on(a,"list")?a->item[0]:"";
    cJSON *o=request(remove?"forget":"switch"),*reply;
    const cJSON *v;
    if (remove && !*target) stop(L("请指定账号。","Name an account."));
    cJSON_AddStringToObject(o,"target",target);
    reply=talk(o,NULL);
    if (!cJSON_GetArraySize(FIELD(reply,"accounts"))) put("%s",L("没有已登录的账号。","No accounts are signed in."));
    cJSON_ArrayForEach(v,FIELD(reply,"accounts")) put("%s  %s%s",str(v,"id"),str(v,"name"),yes(v,"current")?" *":"");
    return 1;
}
/* One word for cmd and PowerShell. A device name has no double quotes worth keeping. */
static const char *quoted(const char *v) {
    char out[1000];
    int n=0;
    if (v[strspn(v,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:/")]==0) return v;
    for (;*v && n<999;v++) if (*v!='"') out[n++]=*v;
    out[n]=0;
    return form("\"%s\"",out);
}
static int get(const Args *a) {
    cJSON *reply=ask("status"),*rows=cJSON_CreateObject();
    const cJSON *e=FIELD(reply,"exit"),*s=FIELD(reply,"settings"),*v;
    int share=is(e,"ip","share");
    Buffer nets={0},line={0};
#define COPY(name,from) cJSON_AddItemToObject(rows,name,from?cJSON_Duplicate(from,1):cJSON_CreateNull())
#define WORD(name,from) cJSON_AddStringToObject(rows,name,from)
    joined(&nets,FIELD(s,"advertise-routes"),NULL,",");
    COPY("accept-dns",FIELD(s,"accept-dns"));
    COPY("accept-routes",FIELD(s,"accept-routes"));
    COPY("adapter",FIELD(reply,"adapter_always"));
    cJSON_AddBoolToObject(rows,"advertise-exit-node",share);
    WORD("advertise-routes",nets.text);
    WORD("direct-sharing",str(reply,"share"));
    WORD("exit-node",share?"":str(e,"ip"));
    WORD("exit-node-protocol",cJSON_GetNumberValue(FIELD(e,"family"))==4?"ipv4":"auto");
    WORD("hostname",str(own(reply),"name"));
    COPY("report-posture",FIELD(s,"report-posture"));
    COPY("shields-up",FIELD(reply,"shields"));
    COPY("update-check",FIELD(reply,"update_check"));
    COPY("auto-update",FIELD(reply,"auto_update"));
#define PLAIN(v) (cJSON_IsString(v)?v->valuestring:cJSON_IsTrue(v)?"true":cJSON_IsFalse(v)?"false":"null")
    if (a->items && strcmp(a->item[0],"all")) {
        if (!(v=FIELD(rows,a->item[0]))) stop(form(L("没有这个设置：%.400s","No such setting: %.400s"),a->item[0]));
        if (on(a,"json")) put_json(v); else put("%s",PLAIN(v));
    } else if (on(a,"json")) put_json(rows);
    else if (on(a,"set-flags")) {
        cJSON_ArrayForEach(v,rows) { if (line.n) grow(&line," "); grow(&line,form("--%s=%s",v->string,quoted(PLAIN(v)))); }
        put("%s",line.text);
    } else cJSON_ArrayForEach(v,rows) put("%-20s %s",v->string,PLAIN(v));
    return 1;
}
static int status(const Args *a) {
    cJSON *reply=ask("status"),*rows=FIELD(reply,"devices"),*d=rows?rows->child:NULL,*next;
    for (;d;d=next) {
        next=d->next;
        if (!(yes(d,"me")?unless_off(a,"self"):unless_off(a,"peers") && (yes(d,"online") || !on(a,"active"))))
            cJSON_Delete(cJSON_DetachItemViaPointer(rows,d));
    }
    if (on(a,"json")) put_json(reply); else show_status(reply);
    return is(reply,"state","on");
}
static struct { int sent,received,average,direct,changed; } seen;
static void show_ping(const cJSON *reply) {
    const cJSON *v=FIELD(reply,"ping"),*last=FIELD(v,"last");
    int sent=v?(int)cJSON_GetNumberValue(FIELD(v,"sent")):0;
    if (!sent || sent==seen.sent) { /* the last answer may repeat the one before */
        if (sent) seen.received=(int)cJSON_GetNumberValue(FIELD(v,"received"));
        return;
    }
    put("%s  #%d  %s  %s",str(v,"ip"),sent,cJSON_IsNumber(last)?form("%d ms",last->valueint):L("超时","timeout"),str(v,"path"));
    seen.sent=sent;
    seen.received=(int)cJSON_GetNumberValue(FIELD(v,"received"));
    seen.average=(int)cJSON_GetNumberValue(FIELD(v,"average"));
    seen.direct=yes(v,"direct");
    seen.changed=yes(v,"key_changed");
}
static int ping(const Args *a) {
    const char *c=text(a,"c");
    char *end="";
    unsigned long count=c?strtoul(c,&end,10):10;
    int until=unless_off(a,"until-direct");
    cJSON *o=request("ping"),*reply;
    if (c && (*c<'0' || *c>'9' || *end || count>1000000000)) stop(L("次数无效。","Invalid count."));
    cJSON_AddStringToObject(o,"target",a->item[0]);
    cJSON_AddNumberToObject(o,"count",count);
    cJSON_AddBoolToObject(o,"until_direct",until);
    reply=talk_until(open_pipe(),o,show_ping);
    if (reply) show_ping(reply);
    if (!seen.sent) {
        if (!interrupted) stop(L("没有收到结果，请重试。","No result. Try again."));
        return 0;
    }
    put(L("成功 %d / %d%s","%d of %d received%s"),seen.received,seen.sent,seen.received?form(L("，平均 %d ms",", average %d ms"),seen.average):"");
    if (seen.changed) put("%s",L("加密密钥已变化，互访已停止。请在 hahascale 窗口的设备详情中核对安全码。","The encryption key changed, so the connection is stopped. Compare the safety code in the device details of the hahascale window."));
    else if (until && !seen.direct) put("%s",L("未建立直连，正在使用中继。","No direct connection. The relay is in use."));
    return seen.received>0;
}
static int show_ip(const Args *a) {
    cJSON *reply=ask("status");
    const char *ip=str(reply,"ip"),*expected=text(a,"assert");
    if (!*ip) stop(L("尚未连接。","Not connected."));
    const cJSON *d=device(reply,a->items?a->item[0]:ip);
    const char *v4=str(d,"ip"),*v6=str(d,"ipv6");
    if (expected) {
        if (strcmp(expected,v4) && strcmp(expected,v6)) stop(form(L("IP 不一致：%s","Different address: %s"),v4));
        return 1;
    }
    if (on(a,"6")) v4="";
    if (on(a,"4") || (on(a,"1") && *v4)) v6="";
    if (!*v4 && !*v6) stop(L("没有这种地址。","No such address."));
    if (*v4) put("%s",v4);
    if (*v6) put("%s",v6);
    return 1;
}
static int whois(const Args *a) {
    char target[420];
    lstrcpynA(target,a->item[0]+(a->item[0][0]=='['),sizeof(target));
    target[strcspn(target,"]")]=0;
    char *colon=strchr(target,':');
    if (colon && !strchr(colon+1,':')) *colon=0;
    cJSON *reply=ask("status");
    const cJSON *d=device(reply,target);
    const char *owner=str(d,"owner");
    if (on(a,"json")) { put_json(d); return 1; }
    put("%s%s",L("设备  ","Device  "),str(d,"name"));
    put("IP    %s%s%s",str(d,"ip"),*str(d,"ipv6")?"  ":"",str(d,"ipv6"));
    put("%s%s",L("系统  ","System  "),str(d,"os"));
    put("%s%s",L("所有者  ","Owner  "),*owner?owner:L("当前账号","this account"));
    if (*str(d,"safety")) {
        put("%s%s",L("安全码  ","Safety code  "),str(d,"safety"));
        put("%s",yes(d,"key_changed")?
            L("加密密钥已变化，互访已停止。请在 hahascale 窗口的设备详情中核对安全码。","Its encryption key changed, so the connection is stopped. Compare the safety code in the device details of the hahascale window."):
            L("端到端加密。另一台设备显示相同的安全码，就说明没有人冒充。","End-to-end encrypted. If the other device shows the same code, nobody is impersonating it."));
    }
    return 1;
}
static int whoami(const Args *a) {
    cJSON *reply=ask("status");
    const cJSON *me=own(reply);
    if (!is(reply,"state","on")) stop(L("尚未连接。","Not connected."));
    if (on(a,"json")) {
        static const char *const names[]={"id","name","ip","ipv6","os"};
        cJSON *o=cJSON_CreateObject();
        cJSON_AddStringToObject(o,"user",str(reply,"user"));
        for (int i=0;i<5;i++) cJSON_AddStringToObject(o,names[i],str(me,names[i]));
        put_json(o);
        return 1;
    }
    put("%s%s",L("设备  ","Device   "),str(me,"name"));
    put("%s%s",L("账号  ","Account  "),str(reply,"user"));
    put("IP%s%s%s%s",L("    ","       "),str(reply,"ip"),*str(me,"ipv6")?"  ":"",str(me,"ipv6"));
    return 1;
}
/* Until the connection and, if it is always on, the adapter are ready. Never starts the program. */
static int wait_ready(const Args *a) {
    const char *limit=text(a,"timeout");
    ULONGLONG ms=limit?duration(limit):0,end=ticks()+ms;
    for (;;) {
        cJSON *reply=look();
        int ready=is(reply,"state","on") && (yes(reply,"adapter") || !yes(reply,"adapter_always"));
        cJSON_Delete(reply);
        if (ready) return 1;
        if (interrupted) ExitProcess(130);
        if (ms && ticks()>=end) stop(L("等待超时。","Timed out."));
        Sleep(500);
    }
}
static int rank(const cJSON *d) { return !yes(d,"exit_direct")*4+!yes(d,"direct")*2+!yes(d,"relayed"); }
static int exit_nodes(const Args *a) {
    int suggest=a->items && !strcmp(a->item[0],"suggest"),shown=0;
    const char *filter=text(a,"filter");
    if (a->items && !suggest && strcmp(a->item[0],"list")) stop(L("用法：hahascale exit-node [list | suggest]","Usage: hahascale exit-node [list | suggest]"));
    cJSON *state=ask("status");
    const cJSON *now=FIELD(state,"exit"),*d,*best=NULL;
    if (is(now,"ip","share")) { put("%s",L("本机正在提供出口，此时不能查询其他出口。","This device is an exit node, so it cannot look for others.")); return 1; }
    const cJSON *rows=FIELD(ask("exits"),"exits");
    if (suggest) {
        cJSON_ArrayForEach(d,rows) if (!best || rank(d)<rank(best)) best=d;
        if (!best) stop(L("没有可用的出口节点。","No exit nodes found."));
        put("%s%s (%s)  %s",L("建议：","Suggested: "),str(best,"name"),str(best,"ip"),str(best,"path"));
        put("%s%s",L("使用：hahascale set --exit-node=","To use it: hahascale set --exit-node="),str(best,"ip"));
        return 1;
    }
    if (!cJSON_GetArraySize(rows)) {
        put("%s",L("没有可用的出口节点。请在另一台设备上开启“本机出口”，或运行 hahascale set --advertise-exit-node。",
            "No exit nodes found. Turn on the exit on another device, or run hahascale set --advertise-exit-node there."));
        return 1;
    }
    cJSON_ArrayForEach(d,rows) {
        if (filter && !contains(str(d,"name"),filter) && !contains(str(d,"ip"),filter) && !contains(str(d,"os"),filter)) continue;
        shown=1;
        device_line(d,!strcmp(str(d,"ip"),str(now,"ip")) && is(now,"state","on")?L("使用中","in use"):str(d,"path"));
    }
    if (!shown) put("%s",L("没有符合条件的出口节点。","No exit node matches."));
    else put("\n%s",L("使用：hahascale set --exit-node=设备","To use one: hahascale set --exit-node=DEVICE"));
    return 1;
}
static int six;
static unsigned __stdcall reach_six(void *p UNUSED) { six=wire_reach(1); return 0; }
static cJSON *milliseconds(int v) { return v<0?cJSON_CreateNull():cJSON_CreateNumber(v); }
static const char *reached(int v) { return v<0?L("不可用","no"):form("%d ms",v); }
static int check_network(const Args *a) {
    HANDLE other=(HANDLE)_beginthreadex(NULL,0,reach_six,NULL,0,NULL);
    int four=wire_reach(0),direct=0,relayed=0;
    if (other) { WaitForSingleObject(other,INFINITE); CloseHandle(other); }
    cJSON *reply=look(); /* works without the program too */
    const cJSON *udp=FIELD(reply,"udp"),*d;
    cJSON_ArrayForEach(d,FIELD(reply,"devices")) { direct+=yes(d,"direct"); relayed+=yes(d,"relayed"); }
    if (text(a,"format")) {
        cJSON *o=cJSON_CreateObject();
        cJSON_AddItemToObject(o,"ipv4",milliseconds(four));
        cJSON_AddItemToObject(o,"ipv6",milliseconds(six));
        cJSON_AddItemToObject(o,"udp",udp?cJSON_Duplicate(udp,1):cJSON_CreateNull());
        cJSON_AddNumberToObject(o,"direct",direct);
        cJSON_AddNumberToObject(o,"relay",relayed);
        put_json(o);
        cJSON_Delete(o); cJSON_Delete(reply);
        return 1;
    }
    put("%s%s",L("控制端 IPv4  ","Server IPv4  "),reached(four));
    put("%s%s",L("控制端 IPv6  ","Server IPv6  "),reached(six));
    put("UDP  %s",cJSON_IsTrue(udp)?L("可用","yes"):L("连接后才能检测","known once connected"));
    if (is(reply,"state","on")) put(L("直连设备 %d 台，中继设备 %d 台","%d direct, %d relayed devices"),direct,relayed);
    cJSON_Delete(reply);
    return four>=0 || six>=0;
}
static int netcheck(const Args *a) {
    const char *every=text(a,"every");
    ULONGLONG ms=every?max(1000,duration(every)):0;
    for (;;) {
        int good=check_network(a);
        if (!every) return good;
        for (ULONGLONG next=ticks()+ms;ticks()<next && !interrupted;) Sleep(100);
        if (interrupted) return good;
        if (!text(a,"format")) put("%s","");
    }
}
static int approve(const Args *a) {
    cJSON *reply=ask("status"),*all=FIELD(FIELD(reply,"extra"),"remote"),*o;
    const cJSON *row,*v;
    int deny=on(a,"deny");
    if (!cJSON_GetArraySize(all)) { put("%s",L("没有待批准的请求。","Nothing is waiting.")); return 1; }
    put("%s",L("用户中心请求在本机开启：","The user center asks this computer for:"));
    cJSON_ArrayForEach(row,all) {
        put("  %s",str(row,"name"));
        cJSON_ArrayForEach(v,FIELD(row,"adds")) put("    %s",cJSON_IsString(v)?v->valuestring:"");
    }
    int allow=!deny && (on(a,"yes") || confirm(L("只批准你自己刚才提出的请求。全部批准？[y/N] ","Approve only what you asked for yourself. Approve all of it? [y/N] ")));
    if (!allow && !deny) {
        put("%s",L("没有批准，请求仍在等待。拒绝请运行 hahascale approve --deny。","Not approved. The request still waits. To refuse it, run hahascale approve --deny."));
        return 0;
    }
    o=request("approve");
    cJSON_AddItemToObject(o,"requests",cJSON_Duplicate(all,1));
    cJSON_AddBoolToObject(o,"yes",allow);
    cJSON_Delete(talk(o,NULL));
    put("%s",allow?L("已批准。","Approved."):L("已拒绝。","Refused."));
    return 1;
}
/* The first 20 digits in groups of four, to compare by eye. */
static const char *short_key(const char *key) { return strlen(key)<20?key:form("%.4s %.4s %.4s %.4s %.4s",key,key+4,key+8,key+12,key+16); }
static void describe_lock(const cJSON *s) {
    const cJSON *v;
    int active=yes(s,"on");
    put("%s",active?L("设备锁：已开启","Lock: on"):L("设备锁：未开启","Lock: off"));
    put(L("本机的签名公钥：%s","Signing key of this device: %s"),str(s,"key"));
    if (active) {
        put("%s",yes(s,"signer")?L("本机是签名设备。","This device signs."):L("本机不是签名设备。","This device does not sign."));
        put("%s",L("签名设备：","Signing keys:"));
        cJSON_ArrayForEach(v,FIELD(s,"signers")) put("  %s",cJSON_IsString(v)?v->valuestring:"");
    }
    if (cJSON_GetArraySize(FIELD(s,"devices"))) put("%s",L("设备（密钥用于核对）：","Devices, with their keys to compare:"));
    cJSON_ArrayForEach(v,FIELD(s,"devices"))
        put("  %s  %s  %s  %s%s",pad(str(v,"ip"),15),short_key(str(v,"key")),!active?"":yes(v,"signed")?L("已签名","signed"):L("未签名","not signed"),
            str(v,"name"),yes(v,"me")?L("（本机）"," (this device)"):"");
    if (cJSON_GetArraySize(FIELD(s,"secrets"))) {
        put("\n%s",L("解除密钥，每个都能关闭设备锁。只显示这一次，请离线保存：","Disablement secrets. Each one turns the lock off. They are shown only now, keep them offline:"));
        cJSON_ArrayForEach(v,FIELD(s,"secrets")) put("  %s",cJSON_IsString(v)?v->valuestring:"");
    }
    if (yes(s,"trouble")) put("\n%s",L("部分设备尚未签名，请用 hahascale lock sign 补签。","Some devices are not signed yet. Use hahascale lock sign for them."));
}
static cJSON *lock_act(cJSON *act) {
    cJSON *o=request("lock");
    cJSON_AddItemToObject(o,"act",act);
    return cJSON_DetachItemFromObjectCaseSensitive(talk(o,NULL),"lock");
}
static int lock(const Args *a) {
    const char *what=a->items?a->item[0]:"status";
    int more=a->items-1;
    cJSON *act=request(what),*s;
    const cJSON *d,*one=NULL;
    if (!strcmp(what,"init") || ((!strcmp(what,"add") || !strcmp(what,"remove")) && more>0)) cJSON_AddItemToObject(act,"keys",cJSON_CreateStringArray(a->item+1,more));
    else if (!strcmp(what,"sign") && more==1) cJSON_AddStringToObject(act,"target",a->item[1]);
    else if (!strcmp(what,"disable") && more==1) cJSON_AddStringToObject(act,"secret",a->item[1]);
    else if (strcmp(what,"status") || more>0)
        stop(L("用法：hahascale lock [status | init 密钥… | sign 设备 | add 密钥… | remove 密钥… | disable 解除密钥]","Usage: hahascale lock [status | init KEY… | sign DEVICE | add KEY… | remove KEY… | disable SECRET]"));
    if (!strcmp(what,"init") && !on(a,"yes")) {
        describe_lock(lock_act(request("status")));
        put("\n%s",L("开启后，只有签过名的设备能互访。上面的设备会全部签名，请先核对。旧版客户端不会执行设备锁。",
            "With the lock, only signed devices can connect. All devices above will be signed, so look at them first. Older clients do not enforce the lock."));
        if (!confirm(L("开启设备锁？[y/N] ","Turn the lock on? [y/N] "))) return 0;
    }
    if (!strcmp(what,"sign") && !on(a,"yes")) {
        int found=0;
        s=lock_act(request("status"));
        cJSON_ArrayForEach(d,FIELD(s,"devices"))
            if (same(str(d,"id"),a->item[1]) || same(str(d,"ip"),a->item[1]) || same(str(d,"name"),a->item[1])) { one=d; found++; }
        if (found==1) {
            put("%s  %s\n%s%s",str(one,"name"),str(one,"ip"),L("密钥  ","Key  "),short_key(str(one,"key")));
            put("%s",L("请在那台设备上运行 hahascale lock 或查看它的设备锁信息，确认密钥相同。","On that device, run hahascale lock and check that it shows the same key."));
            if (!confirm(L("密钥一致，允许这台设备？[y/N] ","Are the keys the same? Allow this device? [y/N] "))) return 0;
            cJSON_AddStringToObject(act,"key",str(one,"key"));
        }
    }
    s=lock_act(act);
    if (on(a,"json")) put_json(s); else describe_lock(s);
    return 1;
}
/* The file of the cluster with the address of the device, see Native/Serve/src/kube.rs. */
static char *kube_rewrite(const char *yaml,const char *host,const char **error) {
    Buffer b={0};
    int found=0;
    grow(&b,"");
    for (const char *p=yaml;*p;) {
        int full=(int)strcspn(p,"\n"),n=full,space=0;
        int end=p[full]=='\n';
        if (n && p[n-1]=='\r') n--;
        while (space<n && (p[space]==' ' || p[space]=='\t')) space++;
        int dash=n-space>=2 && !strncmp(p+space,"- ",2)?2:0,at=space+dash;
        while (at<n && p[at]==' ') at++;
        const char *eol=end && p[full-(full>0)]=='\r' && full?"\r\n":"\n";
        if (n-at>=7 && !strncmp(p+at,"server:",7)) {
            const char *v=p+at+7;
            v+=strspn(v," \t"); v+=strspn(v,"\"'");
            if (strncmp(v,"https://",8)) { found=0; break; }
            if (found++) { *error=L("这个文件有多个集群。请先用 kubectl config view --minify --flatten 导出其中一个。","This file has several clusters. Export one of them with kubectl config view --minify --flatten first."); free(b.text); return NULL; }
            grow(&b,form("%*s%sserver: https://%s:6443%s%*stls-server-name: kubernetes%s",space,"",dash?"- ":"",host,eol,space+dash,"",eol));
        } else if (dash || n-at<16 || strncmp(p+at,"tls-server-name:",16)) {
            char *copy=malloc(full+2);
            if (!copy) abort();
            memcpy(copy,p,full+end); copy[full+end]=0;
            grow(&b,copy);
            free(copy);
        }
        p+=full+end;
    }
    if (found==1) return b.text;
    *error=L("这不是可用的 kubeconfig：没有找到 server: https://…。","This is not a usable kubeconfig: there is no server: https://….");
    free(b.text);
    return NULL;
}
static int configure(const Args *a) {
    const char *from=text(a,"from"),*error="";
    WCHAR folder[MAX_PATH],*path,name[420];
    if (strcmp(a->item[0],"kubeconfig") || !from) stop(L("用法：hahascale configure kubeconfig 设备 --from 文件","Usage: hahascale configure kubeconfig DEVICE --from FILE"));
    cJSON *reply=ask("status");
    const cJSON *d=device(reply,a->item[1]);
    FILE *f=_wfopen(path=wide(from),L"rb");
    char *yaml=calloc(1,1024*1024+1);
    if (!yaml) abort();
    if (!f || !fread(yaml,1,1024*1024,f)) stop(form(L("无法读取 %.800s","Could not read %.800s"),from));
    fclose(f); free(path);
    char *changed=kube_rewrite(yaml,str(d,"ip"),&error);
    if (!changed) stop(error);
    MultiByteToWideChar(CP_UTF8,0,str(d,"name"),-1,name,420);
    for (WCHAR *p=name;*p;p++) if (!IsCharAlphaNumericW(*p)) *p='-';
    DWORD n=GetEnvironmentVariableW(L"USERPROFILE",folder,MAX_PATH-10);
    if (!n || n>=MAX_PATH-10) folder[0]=0;
    lstrcatW(folder,L"\\.kube");
    CreateDirectoryW(folder,NULL);
    path=malloc(sizeof(WCHAR)*(MAX_PATH+460));
    if (!path) abort();
    lstrcpyW(path,folder); lstrcatW(path,L"\\hahascale-"); lstrcatW(path,name); lstrcatW(path,L".yaml");
    char *shown=narrow(path,CP_UTF8);
    size_t size=strlen(changed);
    f=_wfopen(path,L"wb");
    int ok=f && fwrite(changed,1,size,f)==size;
    if (f && fclose(f)) ok=0;
    if (!ok) stop(form(L("无法写入 %.1500s","Could not write %.1500s"),shown));
    put(L("已写入 %s\n在集群设备 %s 上运行：hahascale serve --tcp=6443 6443（需要完整版客户端）\n在本机使用：kubectl --kubeconfig \"%s\" get nodes",
          "Wrote %s\nOn the device of the cluster, %s, run: hahascale serve --tcp=6443 6443 (with the full client)\nThen use here: kubectl --kubeconfig \"%s\" get nodes"),shown,str(d,"name"),shown);
    return 1;
}
static void add_argument(Buffer *b,const char *s) { /* as CommandLineToArgvW reads it */
    int slashes=0;
    grow(b," \"");
    for (;;s++) {
        char one[2]={*s,0};
        if (*s=='\\') { slashes++; grow(b,"\\"); continue; }
        if (*s=='"' || !*s) for (;slashes;slashes--) grow(b,"\\");
        if (*s=='"') grow(b,"\\");
        slashes=0;
        if (!*s) break;
        grow(b,one);
    }
    grow(b,"\"");
}
static int ssh(int n,char **argv) {
    WCHAR *path=malloc(65536),exe[MAX_PATH],old[MAX_PATH];
    DWORD size,code=255;
    if (!path) abort();
    if (!n || argv[0][0]=='-') {
        note(L("用法：hahascale ssh [用户@]设备 [ssh 的参数或命令]","Usage: hahascale ssh [USER@]DEVICE [ARGUMENTS OR COMMAND FOR SSH]"));
        return 2;
    }
    /* Not from the current folder. A 32-bit program sees System32 of 64-bit
     * Windows, where the client of Windows 10 is, under another name. */
    size=GetEnvironmentVariableW(L"PATH",path,32768);
    int found=size && size<32768 && SearchPathW(path,L"ssh",L".exe",MAX_PATH,exe,NULL);
    free(path);
    if (!found) {
        size=GetWindowsDirectoryW(old,MAX_PATH-40);
        lstrcatW(old,L"\\Sysnative\\OpenSSH\\ssh.exe");
        lstrcpyW(exe,old);
        found=size && GetFileAttributesW(exe)!=INVALID_FILE_ATTRIBUTES;
    }
    if (!found) stop(L("没有找到 ssh 程序。请安装 OpenSSH 客户端并添加到 PATH。Windows 10 可在“可选功能”中添加。","The ssh program is missing. Install an OpenSSH client and add it to PATH. Windows 10 has it under Optional features."));
    char *at=strrchr(argv[0],'@');
    cJSON *reply=ask("status");
    const cJSON *d=device(reply,at?at+1:argv[0]);
    Buffer b={0};
    grow(&b,"ssh");
    /* The name in known_hosts stays the same when the address changes. */
    add_argument(&b,"-o"); add_argument(&b,form("HostKeyAlias=hahascale-%s",str(d,"id")));
    if (at) { *at=0; if (*argv[0]) { add_argument(&b,"-l"); add_argument(&b,argv[0]); } }
    add_argument(&b,str(d,"ip"));
    for (int i=1;i<n;i++) add_argument(&b,argv[i]);
    STARTUPINFOW s={0};
    PROCESS_INFORMATION p;
    s.cb=sizeof(s);
    if (b.n>30000 || !CreateProcessW(exe,wide(b.text),NULL,NULL,TRUE,0,NULL,NULL,&s,&p)) stop(form("ssh: %lu",GetLastError()));
    WaitForSingleObject(p.hProcess,INFINITE);
    GetExitCodeProcess(p.hProcess,&code);
    return (int)code;
}
static int github(const Args *a) {
    char saved[20]="";
    const char *s=text(a,"source");
    if (!s) { int n=store_read(L"update-source.txt",NULL,saved,19); saved[max(n,0)]=0; s=saved; }
    return !strncmp(s,"github",6);
}
static ClassicRelease newest(const Args *a) {
    ClassicRelease r;
    release_fetch(&r,github(a));
    if (r.state!=REVIEW_NEW && r.state!=REVIEW_CURRENT) stop(L("暂时无法检查更新，请检查网络。","Could not check for updates. Check your connection."));
    return r;
}
static const char *number(const ClassicRelease *r) { return form("%d.%d.%d-r%d",r->version[0],r->version[1],r->version[2],r->version[3]); }
static int update(const Args *a) {
    ClassicRelease r=newest(a);
    WCHAR path[MAX_PATH];
    int damaged;
    if (r.state==REVIEW_CURRENT) { put("%s%s",L("已是最新版本 ","Up to date: "),CLASSIC_FULL_VERSION); return 1; }
    put("%s%s → %s",L("可更新：","Update: "),CLASSIC_FULL_VERSION,number(&r));
    if (on(a,"dry-run")) return 1;
    if (raised() || no_desktop()) stop(L("请在桌面上的普通命令行窗口中更新，不要用管理员窗口。","Update from a normal command prompt on the desktop, not as administrator."));
    if (!on(a,"yes") && !confirm(L("更新会重启 hahascale，网络会短暂中断。继续？[y/N] ","Updating restarts hahascale and briefly disconnects. Continue? [y/N] "))) return 0;
    put("%s",L("正在下载…","Downloading…"));
    char *data=release_download(&r,NULL,&damaged);
    if (!data) stop(damaged?L("校验失败，文件未使用。请稍后重试。","Checksum mismatch. The file was not used. Try again later."):L("下载失败，请检查网络后重试。","Download failed. Check your network and try again."));
    if (!store_update(r.filename,data,r.size,path) || !start(path,L"--update")) stop(L("无法打开安装程序。","Could not open the installer."));
    put("%s",L("安装程序已打开，完成后 hahascale 会自动重启。","The installer is open. hahascale restarts when it is done."));
    return 1;
}
/* ---- offers to the own devices ---- */

static void show_serve(const cJSON *reply,int as_json) {
    const cJSON *all=FIELD(FIELD(reply,"extra"),"serve");
    const char *ip=str(reply,"ip");
    if (as_json) { put_json(all); return; }
    if (!cJSON_GetArraySize(all)) put("%s",L("没有共享。例如 hahascale serve 3000。","Nothing is served. Try hahascale serve 3000."));
    char *s=offer_describe(all,*ip?ip:L("本机IP","THIS-DEVICE"));
    emit(STD_OUTPUT_HANDLE,s);
    free(s);
}
static void show_held(const cJSON *reply) {
    show_serve(reply,0);
    put("%s",L("按 Ctrl+C 停止。加 --bg 可在后台一直提供。","Press Ctrl+C to stop. With --bg it stays in the background."));
}
static int serve(const Args *a) {
    static const char *const kinds[]={"http","https","tcp","tls-terminated-tcp"};
    const char *kind="http",*path=text(a,"set-path"),*one=a->items?a->item[0]:NULL,*two=a->items>1?a->item[1]:NULL,*error;
    int named=0,port=80,tcp;
    for (int i=0;i<4;i++) if (text(a,kinds[i])) {
        kind=kinds[i]; named++;
        const char *s=text(a,kind);
        port=*s && strlen(s)<6 && !s[strspn(s,"0123456789")]?atoi(s):0;
    }
    if (named>1) stop(L("--http、--https、--tcp 和 --tls-terminated-tcp 只能选一个。","Use only one of --http, --https, --tcp and --tls-terminated-tcp."));
    if (port<1 || port>65535) stop(L("端口无效。","Invalid port."));
    tcp=!strcmp(kind,"tcp");
    if (strcmp(kind,"http") && !tcp) stop(L("极致兼容版不支持用 HTTPS 提供，请改用 http 或 tcp。","The Ultra Compatible edition cannot serve with HTTPS. Use http or tcp."));
    if (tcp && path) stop(L("--set-path 只用于网页。","--set-path is for web pages only."));
    if (!two && (!one || !strcmp(one,"status"))) { show_serve(ask("status"),on(a,"json")); return 1; }
    cJSON *o=request("serve");
    if (!two && !strcmp(one,"reset")) {
        cJSON_AddTrueToObject(o,"reset");
        talk(o,NULL);
        put("%s",L("已停止全部共享。","Nothing is served any more."));
        return 1;
    }
    cJSON_AddNumberToObject(o,"port",port);
    if (path) cJSON_AddStringToObject(o,"path",path);
    if (two?!strcmp(two,"off"):!strcmp(one,"off")) {
        talk(o,NULL);
        put("%s",L("已停止。","Stopped."));
        return 1;
    }
    if (two) stop(L("用法：hahascale serve [目标 [off] | status | reset]","Usage: hahascale serve [TARGET [off] | status | reset]"));
    cJSON *to=offer_target(one,tcp,&error);
    if (!to) stop(error);
    cJSON_AddItemToObject(o,"target",to);
    if (on(a,"bg")) {
        show_serve(talk(o,NULL),0);
        put(L("停止：hahascale serve --%s=%d off","To stop it: hahascale serve --%s=%d off"),kind,port);
        return 1;
    }
    cJSON_AddTrueToObject(o,"hold");
    talk_until(open_pipe(),o,show_held);
    return 1;
}
static int drive(const Args *a) {
    const char *what=a->items?a->item[0]:"list";
    cJSON *o;
    if (a->items<2 && !strcmp(what,"list")) {
        const cJSON *reply=ask("status"),*all=FIELD(FIELD(reply,"extra"),"drive"),*row;
        const char *ip=str(reply,"ip");
        if (on(a,"json")) { put_json(all); return 1; }
        if (!cJSON_GetArraySize(all)) { put("%s",L("没有共享的文件夹。例如 hahascale drive share 照片 C:\\照片。","No folders are shared. Try hahascale drive share photos C:\\Photos.")); return 1; }
        cJSON_ArrayForEach(row,all) put("%s %s",pad(row->string,20),str(row,"path"));
        if (*ip) put("\n%s\n  Windows  \\\\%s@%d\\DavWWWRoot\n  Linux    dav://%s:%d/\n  macOS    http://%s:%d/",
                     L("在同账号的其他设备上打开：","Open it on another device of this account:"),ip,DRIVE_PORT,ip,DRIVE_PORT,ip,DRIVE_PORT);
        return 1;
    }
    o=request("drive");
    if (a->items>1) cJSON_AddStringToObject(o,"name",a->item[1]);
    if (a->items==3 && !strcmp(what,"share")) {
        char path[1024];
        if (!offer_folder(a->item[2],path,sizeof(path))) stop(form(L("不是文件夹：%.800s","Not a folder: %.800s"),a->item[2]));
        cJSON_AddStringToObject(o,"path",path);
    } else if (a->items==3 && !strcmp(what,"rename")) cJSON_AddStringToObject(o,"rename",a->item[2]);
    else if (a->items==2 && !strcmp(what,"unshare")) cJSON_AddTrueToObject(o,"remove");
    else stop(L("用法：hahascale drive [list | share 名称 路径 | rename 旧名称 新名称 | unshare 名称]","Usage: hahascale drive [list | share NAME PATH | rename OLD NEW | unshare NAME]"));
    talk(o,NULL);
    put("%s",*what=='s'?L("已共享。同账号的设备可以读取和修改这个文件夹，打开方法见 hahascale drive list。","Shared. The devices of this account can read and change this folder. See hahascale drive list for how to open it."):
        *what=='r'?L("已改名。","Renamed."):L("已停止共享。","No longer shared."));
    return 1;
}
static int version(const Args *a) {
    cJSON *o=cJSON_CreateObject(),*reply=on(a,"daemon")?ask("status"):NULL;
    cJSON_AddStringToObject(o,"version",CLASSIC_FULL_VERSION);
    if (on(a,"upstream")) { ClassicRelease r=newest(a); cJSON_AddStringToObject(o,"upstream",number(&r)); }
    if (reply) cJSON_AddStringToObject(o,"daemon",str(reply,"version"));
    if (on(a,"json")) { put_json(o); return 1; }
    if (reply) put("Client: %s\nDaemon: %s",CLASSIC_FULL_VERSION,str(reply,"version")); else put("%s",CLASSIC_FULL_VERSION);
    if (FIELD(o,"upstream")) put("%s%s",L("最新版本  ","Newest  "),str(o,"upstream"));
    return 1;
}

static const Entry ENTRIES[]={
    {"up","登录并连接，之后在后台保持连接","sign in, connect and stay connected in the background","","",0,0,
        {SETTINGS,OPTIONS(TIMEOUT_OPT,{"force-reauth","",FLAG,0,0,"重新登录","sign in again"},
            {"reset","",FLAG,0,0,"没有写出的设置恢复默认","return settings that are not named to their defaults"})},up},
    {"down","断开连接，保留登录","disconnect and stay signed in","","",0,0,{0},down},
    {"login","登录另一个账号，原账号可用 switch 切回","sign in to another account. switch returns to the first","","",0,0,{SETTINGS,OPTIONS(TIMEOUT_OPT)},login},
    {"logout","断开并退出登录","disconnect and sign out","","",0,0,{0},logout},
    {"switch","切换已登录的账号","change to another signed-in account","[账号 | remove 账号]","[ACCOUNT | remove ACCOUNT]",0,2,
        {OPTIONS({"list","",FLAG,0,0,"列出账号","list the accounts"})},accounts},
    {"set","更改设置","change settings","","",0,0,{SETTINGS},change},
    {"get","查看当前设置","show the current settings","[设置]","[SETTING]",0,1,
        {OPTIONS(JSON_OPT,{"set-flags","",FLAG,0,0,"输出成 set 命令的选项","print them as options for set"})},get},
    {"status","查看连接和设备","show the connection and devices","","",0,0,
        {OPTIONS(JSON_OPT,{"active","",FLAG,0,0,"只显示在线设备","show online devices only"},{"peers","",SWITCH,0,0,"显示其他设备","show other devices"},
            {"self","",SWITCH,0,0,"显示本机","show this device"})},status},
    {"ping","测试到一台设备的延迟和路径","measure the delay and path to a device","设备","DEVICE",1,1,
        {OPTIONS({"c","count",TEXT,"N","N","最多次数，默认 10，0 表示持续","most attempts, 10 by default, 0 for no limit"},
            {"until-direct","",SWITCH,0,0,"建立直连后停止，默认开启","stop once the connection is direct, on by default"})},ping},
    {"ip","显示私网 IP","print private IP addresses","[设备]","[DEVICE]",0,1,
        {OPTIONS({"4","",FLAG,0,0,"只显示 IPv4","IPv4 only"},{"6","",FLAG,0,0,"只显示 IPv6","IPv6 only"},{"1","",FLAG,0,0,"只显示一个","one address only"},
            {"assert","",TEXT,"IP","IP","与此 IP 不同时返回错误","fail unless this is the address"})},show_ip},
    {"exit-node","列出可用的出口节点","list the available exit nodes","[list | suggest]","[list | suggest]",0,1,
        {OPTIONS({"filter","",TEXT,"文字","TEXT","list：只列出名称、地址或系统含有这些文字的设备","list: only devices with this text in the name, address or system"})},exit_nodes},
    {"serve","把本机的端口、网页或文件夹给同账号的设备访问","offer a port, page or folder of this computer to the devices of this account",
        "[目标 [off] | status | reset]","[TARGET [off] | status | reset]",0,2,
        {OPTIONS({"bg","",FLAG,0,0,"在后台一直提供，重启后仍有效","keep it after this command and after a restart"},
            {"http","",TEXT,"端口","PORT","其他设备访问的端口，默认 80","the port for the other devices, 80 by default"},
            {"tcp","",TEXT,"端口","PORT","原样转发 TCP，例如 --tcp=5432 5432","forward plain TCP, for example --tcp=5432 5432"},
            {"set-path","",TEXT,"路径","PATH","放在这个路径下，默认 /","serve under this path, / by default"},
            {"https","",TEXT,"端口","PORT","此版本不支持","not in this edition"},{"tls-terminated-tcp","",TEXT,"端口","PORT","此版本不支持","not in this edition"},YES_OPT,JSON_OPT)},serve},
    {"drive","把文件夹共享给同账号的设备，可在文件管理器中打开","share folders with the devices of this account, for their file managers",
        "[list | share 名称 路径 | rename 旧名称 新名称 | unshare 名称]","[list | share NAME PATH | rename OLD NEW | unshare NAME]",0,3,{OPTIONS(JSON_OPT)},drive},
    {"lock","设备锁：只有你签过名的设备才能互访","the lock: only devices that you signed can connect",
        "[status | init 密钥… | sign 设备 | add 密钥… | remove 密钥… | disable 解除密钥]","[status | init KEY… | sign DEVICE | add KEY… | remove KEY… | disable SECRET]",0,17,{OPTIONS(JSON_OPT,YES_OPT)},lock},
    {"approve","查看并批准用户中心的请求","look at and approve what the user center asks for","","",0,0,
        {OPTIONS({"yes","",FLAG,0,0,"全部批准，不再询问","approve everything without a question"},{"deny","",FLAG,0,0,"全部拒绝","refuse everything"})},approve},
    {"configure","为 kubectl 写配置","write a configuration for kubectl","kubeconfig 设备","kubeconfig DEVICE",2,2,
        {OPTIONS({"from","",TEXT,"文件","FILE","从集群设备复制来的配置文件","the file that you copied from the device of the cluster"})},configure},
    {"ssh","用系统的 ssh 登录一台设备","sign in to a device with the ssh of this system","[用户@]设备 [ssh 的参数]","[USER@]DEVICE [ARGUMENTS FOR SSH]",0,MANY,{0},NULL},
    {"whois","查看一个私网 IP 属于谁","show who a private IP belongs to","IP","IP",1,1,{OPTIONS(JSON_OPT)},whois},
    {"whoami","查看本机的账号和地址","show the account and address of this device","","",0,0,{OPTIONS(JSON_OPT)},whoami},
    {"wait","等到连接就绪，供脚本使用","wait until connected, for scripts","","",0,0,{OPTIONS(TIMEOUT_OPT)},wait_ready},
    {"netcheck","检查本机网络","check the network of this computer","","",0,0,
        {OPTIONS({"format","",ONE,"json",0,"输出 JSON","print JSON"},
            {"every","",TEXT,"时长","DURATION","每隔这段时间再检查一次，例如 30s，按 Ctrl+C 停止","check again after this time, for example 30s, until Ctrl+C"})},netcheck},
    {"version","显示版本","print the version","","",0,0,
        {OPTIONS(JSON_OPT,{"daemon","",FLAG,0,0,"同时显示正在运行的客户端的版本","include the running client"},{"upstream","",FLAG,0,0,"同时显示最新版本","include the newest version"})},version},
    {"update","更新 hahascale","update hahascale","","",0,0,
        {OPTIONS({"source","",ONE,"site|github",0,"下载来源：官网或 GitHub，默认使用设置中的选择","where to download: the official website or GitHub, by default as chosen in the settings"},
            {"dry-run","",FLAG,0,0,"只检查，不更新","check only"},YES_OPT)},update},{0}};

static void help(const Entry *e) {
    if (!e) {
        put("hahascale %s\n\n%s\n",CLASSIC_FULL_VERSION,L("用法：hahascale 命令 [选项]","Usage: hahascale COMMAND [OPTIONS]"));
        for (e=ENTRIES;e->name;e++) put("  %-11s%s",e->name,L(e->zh,e->en));
        put("\n%s",L("不带命令时打开窗口。查看命令的选项：hahascale 命令 --help","Without a command, the window opens. For the options of a command: hahascale COMMAND --help"));
        return;
    }
    put("%s\n",L(e->zh,e->en));
    put("%shahascale %s %s",L("用法：","Usage: "),e->name,L(e->itemsZh,e->itemsEn));
    for (int k=0;k<3 && e->options[k];k++) for (const Opt *o=e->options[k];o->name;o++)
        put("  %s%s%s%s%s%s\n        %s",o->name[1]?"--":"-",o->name,*o->other?", --":"",o->other,
            o->kind==SWITCH?"[=true|false]":o->kind==FLAG?"":" ",o->kind==TEXT?L(o->valueZh,o->valueEn):o->kind==ONE?o->valueZh:"",L(o->zh,o->en));
}
static const Entry *find(const char *name) { for (const Entry *e=ENTRIES;e->name;e++) if (!strcmp(e->name,name)) return e; return NULL; }
static int run(int n,char **argv) {
    if (!n) { launch(L""); return 0; }
    const char *name=argv[0],*error;
    if (!strcmp(name,"help") || !strcmp(name,"-h") || !strcmp(name,"--help") || !strcmp(name,"-help") || !strcmp(name,"/?")) { help(n>1?find(argv[1]):NULL); return 0; }
    if (!strcmp(name,"--version") || !strcmp(name,"-version")) name="version";
    const Entry *e=find(name);
    Args a;
    if (!e) {
        note(listed(OTHERS,name)?form(L("极致兼容版不支持 hahascale %s，未更改任何设置。","The Ultra Compatible edition does not support hahascale %s. Nothing was changed."),name):
            form(L("没有这个命令：%.400s。见 hahascale help。","Unknown command: %.400s. See hahascale help."),name));
        return 2;
    }
    if (!e->run && !(n>1 && (!strcmp(argv[1],"-h") || !strcmp(argv[1],"--help")))) return ssh(n-1,argv+1); /* the other words are for ssh */
    int r=parse(e,n-1,argv+1,&a,&error);
    if (r<0) { note(error); return 2; }
    if (!r || !e->run) { help(e); return 0; }
    r=e->run(&a);
    return interrupted?130:!r;
}
int wmain(int argc,WCHAR **wargv) {
    WSADATA wsa;
    char saved[20]="",**argv=calloc(argc+1,sizeof(char*));
    if (!argv) return 1;
    SetConsoleCtrlHandler(on_interrupt,TRUE);
#ifdef CLASSIC_LOOPBACK_TEST
    classic_test_port=getenv("HAHASCALE_TEST_PORT")?atoi(getenv("HAHASCALE_TEST_PORT")):1;
#endif
    /* English until another language is chosen, as in settings.c. */
    int n=store_read(L"ui-language.txt",NULL,saved,19);
    saved[max(n,0)]=0;
    english=strncmp(saved,"zh",2) && (strncmp(saved,"system",6) || PRIMARYLANGID(GetUserDefaultUILanguage())!=LANG_CHINESE);
    if (WSAStartup(MAKEWORD(2,2),&wsa) || !wire_init()) return 1;
    wire_language(english);
    for (int i=1;i<argc;i++) argv[i-1]=narrow(wargv[i],CP_UTF8);
    ExitProcess(run(argc-1,argv));
}
