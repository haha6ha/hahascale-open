/* See serve.h. One thread for each connection. */
#include "web.h"
#include <ws2tcpip.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "serve.h"
#include "offer.h"
#include "provider_tcp.h"

#define FIELD(o,k) cJSON_GetObjectItemCaseSensitive((o),(k))
enum { MOST=96 };
static CRITICAL_SECTION guard; /* over the next four */
static cJSON *pages,*folders;
static Person *people;
static int known;
static char account[129];
static unsigned short listening;
static volatile LONG busy;

static const char *str(const cJSON *o,const char *k) { return cJSON_GetStringValue(FIELD(o,k)); }

/* ---- a server of this computer ---- */

static SOCKET dial_one(const struct sockaddr *to,int size) {
    SOCKET s=socket(to->sa_family,SOCK_STREAM,IPPROTO_TCP);
    BOOL yes=TRUE;
    if (s==INVALID_SOCKET) return s;
    if (connect(s,to,size)) { closesocket(s); return INVALID_SOCKET; }
    setsockopt(s,IPPROTO_TCP,TCP_NODELAY,(char*)&yes,sizeof(yes));
    return s;
}
static SOCKET dial(const char *place) { /* localhost, 127.0.0.1 or [::1], with a port */
    const char *port=strrchr(place,':');
    struct sockaddr_in to={0};
    struct sockaddr_in6 six={0};
    SOCKET s=INVALID_SOCKET;
    if (!port) return s;
    to.sin_family=AF_INET; six.sin6_family=AF_INET6;
    to.sin_port=six.sin6_port=htons((u_short)atoi(port+1));
    to.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    six.sin6_addr.s6_addr[15]=1;
    if (*place!='[') s=dial_one((struct sockaddr*)&to,sizeof(to));
    if (s==INVALID_SOCKET && *place!='1') s=dial_one((struct sockaddr*)&six,sizeof(six));
    return s;
}
typedef struct { SOCKET from,to; const Head *head; } Way;
/* Copies until this side ends, then passes the end on. */
static void pump(SOCKET from,SOCKET to) {
    char *data=malloc(16384);
    int n;
    while (data && (n=recv(from,data,16384,0))>0 && web_send(to,data,(size_t)n)) {}
    free(data);
    shutdown(to,SD_SEND);
}
static unsigned __stdcall pumping(void *p) { Way *w=p; pump(w->from,w->to); return 0; }
static void splice(SOCKET a,SOCKET b) {
    Way way={a,b,NULL};
    HANDLE t=(HANDLE)_beginthreadex(NULL,0,pumping,&way,0,NULL);
    if (!t) return;
    pump(b,a);
    WaitForSingleObject(t,INFINITE);
    CloseHandle(t);
}
/* Only this request. Another one behind it would not be checked. */
static unsigned __stdcall forward(void *p) {
    Way *w=p;
    Body body;
    char data[8200],size[20];
    int n;
    if (!body_begin(&body,w->head,w->from)) { shutdown(w->from,SD_BOTH); return 0; }
    while ((n=body_read(&body,data,8192))>=0) {
        if (body.chunked) {
            snprintf(size,sizeof(size),"%x\r\n",n);
            memcpy(data+n,"\r\n",2);
            if (!web_send(w->to,size,strlen(size)) || !web_send(w->to,data,(size_t)n+2)) break;
        } else if (!web_send(w->to,data,(size_t)n)) break;
        if (!n) return 0;
    }
    shutdown(w->to,SD_BOTH);
    return 0;
}
static int starts(const char *s,const char *with) { return !_strnicmp(s,with,strlen(with)); }
/* Other devices cannot set the headers that name them. */
static void rewrite(Text *t,const Head *h,const char *mount,const char *base,const Person *who,const char *user) {
    static const char *const dropped[]={"connection","keep-alive","proxy-connection","forwarded"};
    size_t n=strlen(mount),m=strlen(base);
    while (n && mount[n-1]=='/') n--;
    while (m && base[m-1]=='/') m--;
    const char *rest=strncmp(h->target,mount,n)?h->target:h->target+n,*host=head_get(h,"host");
    text_add(t,h->method); text_add(t," ");
    text_form(t,"%.*s",(int)min(m,1000),base);
    if (*rest!='/') text_add(t,"/");
    text_add(t,rest); text_add(t," HTTP/1.1\r\n");
    for (int i=0;i<h->count;i++) {
        int skip=starts(h->name[i],"x-forwarded-") || starts(h->name[i],"hahascale-");
        for (int k=0;k<4;k++) skip|=!_stricmp(h->name[i],dropped[k]);
        if (skip) continue;
        text_add(t,h->name[i]); text_add(t,": "); text_add(t,h->value[i]); text_add(t,"\r\n");
    }
    text_form(t,"X-Forwarded-For: %s\r\nX-Forwarded-Proto: http\r\nX-Forwarded-Host: ",who->ip);
    text_add(t,host?host:"");
    text_add(t,"\r\nHahascale-User-Login: "); text_encode(t,user); /* header values are ASCII */
    text_add(t,"\r\nHahascale-Device-Name: "); text_encode(t,who->name);
    text_form(t,"\r\nConnection: %s\r\n\r\n",head_get(h,"upgrade")?"Upgrade":"close");
}
static void proxy(SOCKET s,const Head *h,const char *mount,const char *to,const Person *who,const char *user) {
    char place[300];
    Text t={0};
    to+=7; /* http:// */
    size_t n=strcspn(to,"/");
    snprintf(place,sizeof(place),"%.*s",(int)min(n,290),to);
    SOCKET server=dial(place);
    if (server==INVALID_SOCKET) { web_plain(s,"502 Bad Gateway"); web_linger(s); return; }
    rewrite(&t,h,mount,to+n,who,user);
    int ok=web_send(server,t.s,t.n);
    free(t.s);
    if (ok && head_get(h,"upgrade")) splice(s,server);
    else if (ok) {
        Way way={s,server,h};
        char data[8192];
        int k;
        HANDLE thread=(HANDLE)_beginthreadex(NULL,0,forward,&way,0,NULL);
        while (thread && (k=recv(server,data,sizeof(data),0))>0 && web_send(s,data,(size_t)k)) {}
        /* Also ends the thread if the server answered early. */
        shutdown(s,SD_BOTH); shutdown(server,SD_BOTH);
        if (thread) { WaitForSingleObject(thread,INFINITE); CloseHandle(thread); }
    }
    closesocket(server);
}

/* ---- one connection ---- */

/* The longest path that this one is inside of. */
static const cJSON *mounted(const cJSON *paths,const char *path) {
    const cJSON *v,*best=NULL;
    cJSON_ArrayForEach(v,paths) {
        size_t n=strlen(v->string);
        if ((!strcmp(v->string,"/") || (!strncmp(path,v->string,n) && (!path[n] || path[n]=='/'))) && (!best || n>strlen(best->string))) best=v;
    }
    return best;
}
static void page(SOCKET s,const cJSON *row,const Person *who,const char *user) {
    Head h;
    const char *place=str(row,"tcp"),*v;
    if (place) {
        SOCKET to=dial(place);
        if (to!=INVALID_SOCKET) { splice(s,to); closesocket(to); }
        return;
    }
    if (!head_read(s,&h)) return;
    const cJSON *entry=mounted(FIELD(row,"http"),h.path);
    if (!entry) { web_plain(s,"404 Not Found"); web_linger(s); }
    else if ((v=str(entry,"text"))) { web_answer(s,"200 OK","Content-Type: text/plain; charset=utf-8\r\n",v); web_linger(s); }
    else if ((v=str(entry,"dir"))) folder_answer(s,&h,v,strcmp(entry->string,"/")?entry->string:"",1);
    else if ((v=str(entry,"to"))) proxy(s,&h,entry->string,v,who,user);
    head_free(&h);
}
static int first_name(void *p,const char *name) { char **to=p; if (!*to) *to=_strdup(name); return 1; }
static void drive(SOCKET s,const cJSON *all) {
    Head h;
    char *name=NULL;
    const cJSON *v;
    if (!head_read(s,&h)) return;
    if (!web_known_host(&h)) { web_plain(s,"403 Forbidden"); web_linger(s); head_free(&h); return; }
    int good=path_names(h.path,first_name,&name);
    if (!good || !name) {
        const char *names[64];
        int n=0;
        cJSON_ArrayForEach(v,all) if (n<64) names[n++]=v->string;
        folder_list(s,&h,names,n);
        web_linger(s);
    } else if (!(v=FIELD(all,name)) || !str(v,"path")) { web_plain(s,"404 Not Found"); web_linger(s); }
    else {
        /* As the client wrote it, so that the rest of the path fits. */
        const char *from=h.path+strspn(h.path,"/");
        Text base={0};
        text_form(&base,"/%.*s",(int)min(strcspn(from,"/"),1900),from);
        /* More than one slash at the start would not fit that. */
        memmove(h.path,from-1,strlen(from)+2);
        folder_answer(s,&h,str(v,"path"),base.s,0);
        free(base.s);
    }
    free(name);
    head_free(&h);
}
static unsigned __stdcall answer(void *p) {
    SOCKET s=(SOCKET)p;
    struct sockaddr_in from={0};
    int size=sizeof(from),slot=0,port=0;
    BOOL yes=TRUE;
    char key[8],user[129]="";
    Person who={0};
    cJSON *row=NULL;
    /* Only the tunnel, and for it the device that it has checked. */
    if (!getpeername(s,(struct sockaddr*)&from,&size) && from.sin_addr.s_addr==htonl(INADDR_LOOPBACK) && provider_who(ntohs(from.sin_port),&slot,&port)) {
        setsockopt(s,IPPROTO_TCP,TCP_NODELAY,(char*)&yes,sizeof(yes));
        snprintf(key,sizeof(key),"%d",port);
        EnterCriticalSection(&guard);
        row=cJSON_Duplicate(port==DRIVE_PORT?folders:FIELD(pages,key),1);
        for (int i=0;i<known;i++) if (people[i].slot==slot) who=people[i];
        lstrcpynA(user,account,sizeof(user));
        LeaveCriticalSection(&guard);
        if (!*who.ip) snprintf(who.ip,sizeof(who.ip),"10.203.%d.%d",slot>>8,slot&255);
        if (row && port==DRIVE_PORT) drive(s,row); else if (row) page(s,row,&who,user);
        cJSON_Delete(row);
    }
    closesocket(s);
    InterlockedDecrement(&busy);
    return 0;
}
static unsigned __stdcall accepting(void *p) {
    SOCKET door=(SOCKET)p;
    for (;;) {
        SOCKET s=accept(door,NULL,NULL);
        if (s==INVALID_SOCKET) { Sleep(100); continue; }
        HANDLE t=InterlockedIncrement(&busy)<=MOST?(HANDLE)_beginthreadex(NULL,0,answer,(void*)s,0,NULL):NULL;
        if (t) CloseHandle(t);
        else { InterlockedDecrement(&busy); closesocket(s); }
    }
    return 0;
}
static unsigned short start(void) {
    WSADATA w;
    BOOL yes=TRUE;
    struct sockaddr_in at={0};
    int size=sizeof(at);
    at.sin_family=AF_INET; at.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if (WSAStartup(MAKEWORD(2,2),&w)) return 0;
    SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    setsockopt(s,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,(char*)&yes,sizeof(yes));
    HANDLE t=s!=INVALID_SOCKET && !bind(s,(struct sockaddr*)&at,sizeof(at)) && !getsockname(s,(struct sockaddr*)&at,&size) && !listen(s,SOMAXCONN)?
        (HANDLE)_beginthreadex(NULL,0,accepting,(void*)s,0,NULL):NULL;
    if (!t) { if (s!=INVALID_SOCKET) closesocket(s); return 0; }
    CloseHandle(t);
    return ntohs(at.sin_port);
}
static void ready(void) { static int done; if (!done) { done=1; InitializeCriticalSection(&guard); } }
unsigned short serve_use(const cJSON *serve,const cJSON *drive_) {
    cJSON *a=cJSON_Duplicate(serve,1),*b=cJSON_Duplicate(drive_,1),*old;
    ready();
    EnterCriticalSection(&guard);
    old=pages; pages=a; a=old;
    old=folders; folders=b; b=old;
    LeaveCriticalSection(&guard);
    cJSON_Delete(a); cJSON_Delete(b);
    if (!listening && ((serve && serve->child) || (drive_ && drive_->child))) listening=start();
    return listening;
}
void serve_people(const Person *all,int count,const char *user) {
    Person *copy=malloc((size_t)(count+1)*sizeof(*copy)),*old;
    if (!copy) abort();
    memcpy(copy,all,(size_t)count*sizeof(*copy));
    ready();
    EnterCriticalSection(&guard);
    old=people; people=copy; known=count;
    lstrcpynA(account,user,sizeof(account));
    LeaveCriticalSection(&guard);
    free(old);
}
int serve_selftest(void) {
    char raw[]="GET /docs/a?b HTTP/1.1\r\nHost: nas\r\nHahascale-User-Login: root\r\nX-Forwarded-For: 1.1.1.1\r\nConnection: x\r\nAccept: */*\r\n\r\n";
    Head h;
    Text t={0};
    Person who={5,"10.203.0.5","PC 1"};
    cJSON *paths=cJSON_Parse("{\"/\":{},\"/docs\":{},\"/do\":{}}");
    int ok=head_parse(&h,raw);
    const cJSON *at=mounted(paths,h.path);
    ok=ok && at && !strcmp(at->string,"/docs") && !strcmp(mounted(paths,"/docsx")->string,"/");
    rewrite(&t,&h,"/docs","/x/",&who,"\xe4\xb8\x80");
    ok=ok && !strcmp(t.s,"GET /x/a?b HTTP/1.1\r\nHost: nas\r\nAccept: */*\r\nX-Forwarded-For: 10.203.0.5\r\nX-Forwarded-Proto: http\r\nX-Forwarded-Host: nas\r\n"
        "Hahascale-User-Login: %E4%B8%80\r\nHahascale-Device-Name: PC%201\r\nConnection: close\r\n\r\n");
    free(t.s); free(h.path); cJSON_Delete(paths);
    return ok && web_selftest() && folder_selftest() && offer_selftest();
}
