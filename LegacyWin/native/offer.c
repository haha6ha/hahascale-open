/* See offer.h. */
#include <winsock2.h>
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "offer.h"

#define L(zh,en) (english?(en):(zh))
#define FIELD(o,k) cJSON_GetObjectItemCaseSensitive((o),(k))
enum { MOST_PORTS=32, MOST_ITEMS=64 };
/* Used by this program itself: the panel, the test of a path, files, subnets, ssh, folders and exits. */
static const int reserved[]={5252,39991,39992,39993,39994,DRIVE_PORT,48373};

static const char *str(const cJSON *o,const char *name) { return cJSON_GetStringValue(FIELD(o,name)); }
__attribute__((format(printf,1,2))) static const char *say(const char *f,...) {
    static char text[900];
    va_list v;
    va_start(v,f);
    vsnprintf(text,sizeof(text)-1,f,v);
    va_end(v);
    return text;
}
static int starts(const char *s,const char *with) { return !strncmp(s,with,strlen(with)); }
static int number(const char *s) { /* of a port, 0 for anything else */
    int n=0;
    if (!*s || strlen(s)>5 || s[strspn(s,"0123456789")]) return 0;
    while (*s) n=n*10+*s++-'0';
    return n<65536?n:0;
}
/* As in Tailscale, only this computer itself. */
static int local(const char *place) {
    const char *at=strrchr(place,':');
    static const char *const hosts[]={"localhost","127.0.0.1","[::1]"};
    if (!at || !number(at+1)) return 0;
    for (int i=0;i<3;i++) if (strlen(hosts[i])==(size_t)(at-place) && starts(place,hosts[i])) return 1;
    return 0;
}
static int to_wide(const char *s,WCHAR *out,int size) { return MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s,-1,out,size); }
static int absolute(const char *p) {
    return ((((p[0]|32)>='a' && (p[0]|32)<='z') && p[1]==':' && (p[2]=='\\' || p[2]=='/')) || (p[0]=='\\' && p[1]=='\\' && p[2] && p[2]!='?' && p[2]!='.')) && strlen(p)<1024;
}
static int is_folder(const char *p) {
    WCHAR w[1024];
    DWORD a=to_wide(p,w,1024)?GetFileAttributesW(w):INVALID_FILE_ATTRIBUTES;
    return a!=INVALID_FILE_ATTRIBUTES && (a&FILE_ATTRIBUTE_DIRECTORY);
}
/* The full form of a path that exists, 0 for anything else. */
static int full_path(const char *s,char *out,int size) {
    WCHAR w[1024],full[1024];
    int n=to_wide(s,w,1024)?(int)GetFullPathNameW(w,1024,full,NULL):0;
    if (n<=0 || n>=1000 || GetFileAttributesW(full)==INVALID_FILE_ATTRIBUTES) return 0;
    if (n>3 && full[n-1]=='\\') full[n-1]=0;
    return WideCharToMultiByte(CP_UTF8,0,full,-1,out,size,NULL,NULL) && absolute(out);
}
int offer_folder(const char *value,char *out,int size) { return full_path(value,out,size) && is_folder(out); }
static cJSON *one(const char *name,const char *value) {
    cJSON *o=cJSON_CreateObject();
    cJSON_AddStringToObject(o,name,value);
    return o;
}
/* Names stay sorted, so that every list has one order. */
static void put(cJSON *o,const char *name,cJSON *v) {
    int at=0;
    cJSON *all=cJSON_CreateObject(),*k;
    cJSON_DeleteItemFromObjectCaseSensitive(o,name);
    while ((k=cJSON_DetachItemFromArray(o,0))) {
        if (!at && strcmp(name,k->string)<0) { cJSON_AddItemToObject(all,name,v); at=1; }
        cJSON_AddItemToObject(all,k->string,k);
    }
    if (!at) cJSON_AddItemToObject(all,name,v);
    while ((k=cJSON_DetachItemFromArray(all,0))) cJSON_AddItemToObject(o,k->string,k);
    cJSON_Delete(all);
}

cJSON *offer_target(const char *value,int tcp,const char **error) {
    char place[1024];
    *error=say(L("目标无效：%.300s。例如 3000、http://localhost:3000、C:\\www、text:你好。","Invalid target: %.300s. Use for example 3000, http://localhost:3000, C:\\www or text:hello."),value);
    if (strlen(value)>600) return NULL;
    for (const char *p=value;*p;p++) if ((unsigned char)*p<32 && !starts(value,"text:")) return NULL;
    if (tcp) {
        if (starts(value,"tcp://")) value+=6;
        snprintf(place,sizeof(place),number(value)?"127.0.0.1:%s":"%s",value);
        return local(place)?one("tcp",place):NULL;
    }
    if (starts(value,"text:")) return one("text",value+5);
    if (starts(value,"https://") || starts(value,"https+insecure://")) {
        *error=L("极致兼容版只能转到本机的 http 服务。","The Ultra Compatible edition can pass requests to http servers of this computer only.");
        return NULL;
    }
    int http=starts(value,"http://");
    if (!http && !number(value)) {
        if (full_path(value,place,sizeof(place))) return one("dir",place);
        if (!local(value)) return NULL;
    }
    char host[300],out[1400];
    if (number(value)) snprintf(place,sizeof(place),"127.0.0.1:%s",value);
    else snprintf(place,sizeof(place),"%s",value+(http?7:0));
    char *path=strchr(place,'/');
    if (path) *path++=0;
    if (strlen(place)>250) return NULL;
    snprintf(host,sizeof(host),strchr(place,':')?"%s":"%s:80",place);
    if (!local(host) || (path && strpbrk(path,"?# "))) return NULL;
    snprintf(out,sizeof(out),"http://%s/%s",host,path?path:"");
    return one("to",out);
}

int path_names(const char *path,int (*each)(void *p,const char *name),void *p) {
    while (*path) {
        char name[1024];
        WCHAR w[1024];
        int n=0;
        if (*path=='/') { path++; continue; }
        while (*path && *path!='/') {
            int c=(unsigned char)*path++;
            if (c=='%') {
                int v=0;
                for (int i=0;i<2;i++) {
                    c=*path?*path++:0;
                    int d=c>='0' && c<='9'?c-'0':(c|32)>='a' && (c|32)<='f'?(c|32)-'a'+10:-1;
                    if (d<0) return 0;
                    v=v*16+d;
                }
                c=v;
            }
            if (!c || c=='/' || n>=(int)sizeof(name)-1) return 0;
            name[n++]=(char)c;
        }
        name[n]=0;
        if (!strcmp(name,".") || !strcmp(name,"..") || !to_wide(name,w,1024)) return 0;
        if (each && !each(p,name)) return 0;
    }
    return 1;
}

static const char *bad(void) { return L("参数无效。","Invalid arguments."); }
static int good_entry(const cJSON *e,cJSON **clean) {
    const char *s;
    *clean=NULL;
    if ((s=str(e,"text")) && strlen(s)<4096) *clean=one("text",s);
    else if ((s=str(e,"to")) && starts(s,"http://") && strlen(s)<900) {
        char host[300];
        size_t n=strcspn(s+7,"/");
        if (n>=sizeof(host) || s[strcspn(s," \t\r\n")]) return 0;
        memcpy(host,s+7,n); host[n]=0;
        if (local(host)) *clean=one("to",s);
    } else if ((s=str(e,"dir")) && absolute(s)) *clean=one("dir",s);
    return *clean!=NULL;
}
static const char *serve_change(cJSON *all,const cJSON *q) {
    const cJSON *port=FIELD(q,"port"),*entry=FIELD(q,"target");
    const char *path=str(q,"path"),*place;
    char key[8],at[260];
    cJSON *row,*clean;
    if (cJSON_IsTrue(FIELD(q,"reset"))) { while (all->child) cJSON_Delete(cJSON_DetachItemViaPointer(all,all->child)); return NULL; }
    if (!cJSON_IsNumber(port) || port->valuedouble<1 || port->valuedouble>65535 || port->valuedouble!=port->valueint) return bad();
    for (int i=0;i<7;i++) if (reserved[i]==port->valueint)
        return say(L("端口 %d 由 hahascale 自己使用，请换一个。","hahascale uses port %d itself. Choose another one."),port->valueint);
    snprintf(key,sizeof(key),"%d",port->valueint);
    snprintf(at,sizeof(at),"%.258s",path?path:"/");
    if (at[0]!='/' || strlen(path?path:"")>256 || strpbrk(at,"?# ") || !path_names(at,NULL,NULL))
        return L("路径要以 / 开头，例如 /docs。","The path must begin with /, for example /docs.");
    for (int n=(int)strlen(at);n>1 && at[n-1]=='/';) at[--n]=0;
    row=FIELD(all,key);
    if (!entry || cJSON_IsNull(entry)) { /* everything on the port, or one path */
        cJSON *paths=path?FIELD(row,"http"):NULL;
        if (!row || (paths && !FIELD(paths,at)))
            return say(L("端口 %s 上没有这项共享。见 hahascale serve status。","Nothing like that is served on port %s. See hahascale serve status."),key);
        if (paths) cJSON_DeleteItemFromObjectCaseSensitive(paths,at);
        if (!paths || !paths->child) cJSON_DeleteItemFromObjectCaseSensitive(all,key);
        return NULL;
    }
    if (cJSON_IsTrue(FIELD(q,"tls"))) return L("极致兼容版不支持用 HTTPS 提供，请改用 http 或 tcp。","The Ultra Compatible edition cannot serve with HTTPS. Use http or tcp.");
    if ((place=str(entry,"tcp"))) {
        if (!local(place)) return bad();
        put(all,key,one("tcp",place));
    } else {
        if (!good_entry(entry,&clean)) return bad();
        if (!cJSON_IsObject(FIELD(row,"http"))) {
            cJSON *fresh=cJSON_CreateObject();
            cJSON_AddObjectToObject(fresh,"http");
            put(all,key,fresh);
        }
        put(FIELD(FIELD(all,key),"http"),at,clean);
        if (cJSON_GetArraySize(FIELD(FIELD(all,key),"http"))>64) return L("共享的项目太多。","Too many entries.");
    }
    return cJSON_GetArraySize(all)>MOST_PORTS?L("共享的项目太多。","Too many entries."):NULL;
}
/* A name that every system can show, without a separator. */
static int good_name(const char *name) {
    WCHAR w[130];
    int n=to_wide(name,w,130)-1,count=0;
    if (n<1 || name[0]=='.' || w[0]==' ' || w[n-1]==' ' || w[0]==0x3000 || w[n-1]==0x3000) return 0;
    for (int i=0;i<n;i++) {
        if (w[i]<32 || (w[i]>=127 && w[i]<160) || wcschr(L"/\\:*?\"<>|",w[i])) return 0;
        count+=(w[i]&0xfc00)!=0xdc00;
    }
    return count<=64;
}
static const char *drive_change(cJSON *all,const cJSON *q) {
    const char *name=str(q,"name"),*next=str(q,"rename"),*path=str(q,"path");
    if (!name) name="";
    if (cJSON_IsTrue(FIELD(q,"remove")) || next) {
        if (next && (!good_name(next) || FIELD(all,next))) return say(L("名称无效或已存在：%.300s","This name is invalid or taken: %.300s"),next);
        cJSON *row=cJSON_DetachItemFromObjectCaseSensitive(all,name);
        if (!row) return say(L("没有这个共享：%.300s","No such share: %.300s"),name);
        if (next) put(all,next,row); else cJSON_Delete(row);
        return NULL;
    }
    if (!good_name(name)) return L("共享名最多 64 个字符，不能以点开头，也不能含有 / \\ : * ? \" < > |。","A share name has up to 64 characters, no dot at the start, and none of / \\ : * ? \" < > |.");
    if (!path || !absolute(path) || cJSON_GetArraySize(all)>=MOST_ITEMS) return bad();
    put(all,name,one("path",path));
    return NULL;
}
cJSON *offer_change(int drive,const cJSON *now,const cJSON *request,const char **error) {
    cJSON *all=cJSON_IsObject(now)?cJSON_Duplicate(now,1):cJSON_CreateObject();
    *error=(drive?drive_change:serve_change)(all,request);
    if (!*error) return all;
    cJSON_Delete(all);
    return NULL;
}

/* ---- as lists ---- */

static int plain_text(const char *s,int most) { /* what the user center can show */
    WCHAR w[1100];
    int n=s?to_wide(s,w,1100)-1:0;
    for (int i=0;i<n;i++) if (w[i]<32 || (w[i]>=127 && w[i]<160)) return 0;
    return n>0 && n<=most;
}
static void add_item(cJSON *list,cJSON *v,int *size) {
    char *text=cJSON_PrintUnformatted(v);
    WCHAR *w=text?malloc((strlen(text)+1)*sizeof(WCHAR)):NULL;
    if (!w) abort();
    *size+=MultiByteToWideChar(CP_UTF8,0,text,-1,w,(int)strlen(text)+1);
    free(w); cJSON_free(text);
    if (*size<=16000 && cJSON_GetArraySize(list)<MOST_ITEMS) cJSON_AddItemToArray(list,v);
    else { *size=1<<20; cJSON_Delete(v); }
}
static const cJSON *next_port(const cJSON *serve,int after) {
    const cJSON *v,*best=NULL;
    cJSON_ArrayForEach(v,serve) if (number(v->string)>after && (!best || number(v->string)<number(best->string))) best=v;
    return best;
}
static void target_text(const cJSON *entry,char *out,int size) {
    const char *s=str(entry,"to");
    if (!s) s=str(entry,"dir");
    const char *text=str(entry,"text");
    snprintf(out,size,s?"%s%s":"text:%s%s",s?s:text?text:"","");
}
cJSON *offer_list(int drive,const cJSON *now) {
    cJSON *list=cJSON_CreateArray();
    const cJSON *row,*entry;
    char target[4200];
    int size=2;
    if (drive) {
        cJSON_ArrayForEach(row,now) if (plain_text(str(row,"path"),1024) && plain_text(row->string,64)) {
            cJSON *v=one("name",row->string);
            cJSON_AddStringToObject(v,"path",str(row,"path"));
            add_item(list,v,&size);
        }
        return list;
    }
    for (row=next_port(now,0);row;row=next_port(now,number(row->string))) {
        const char *place=str(row,"tcp");
        for (entry=place?row->child:cJSON_IsObject(FIELD(row,"http"))?FIELD(row,"http")->child:NULL;entry;entry=place?NULL:entry->next) {
            if (place) snprintf(target,sizeof(target),"%s",place); else target_text(entry,target,sizeof(target));
            if (!plain_text(target,1024) || (!place && !plain_text(entry->string,256))) continue;
            cJSON *v=cJSON_CreateObject();
            cJSON_AddNumberToObject(v,"port",number(row->string));
            cJSON_AddBoolToObject(v,"tls",0);
            cJSON_AddBoolToObject(v,"tcp",place!=NULL);
            cJSON_AddStringToObject(v,"path",place?"/":entry->string);
            cJSON_AddStringToObject(v,"target",target);
            add_item(list,v,&size);
        }
    }
    return list;
}
static int has(const cJSON *list,const cJSON *item) {
    const cJSON *v;
    cJSON_ArrayForEach(v,list) if (cJSON_Compare(v,item,1)) return 1;
    return 0;
}
int offer_added(int drive,const cJSON *now,const cJSON *list,char *out,int size) {
    cJSON *known=offer_list(drive,now);
    const cJSON *v;
    int n=0,shown=0;
    *out=0;
    cJSON_ArrayForEach(v,list) if (!has(known,v)) {
        int at=(int)strlen(out);
        if (++n>6 || size-at<300) continue;
        shown++;
        const char *path=str(v,drive?"path":"target"),*name=str(v,drive?"name":"path"),*gap=shown>1?"\n":"";
        if (!path) path="";
        if (!name || (!drive && !strcmp(name,"/"))) name="";
        if (drive) snprintf(out+at,size-at,"%s%.100s \xe2\x86\x92 %.150s",gap,name,path);
        else snprintf(out+at,size-at,"%s%s%s :%d%.60s \xe2\x86\x92 %.150s",gap,cJSON_IsTrue(FIELD(v,"tcp"))?"tcp":"http",cJSON_IsTrue(FIELD(v,"tls"))?"s":"",
                      cJSON_IsNumber(FIELD(v,"port"))?FIELD(v,"port")->valueint:0,name,path);
    }
    if (n>shown) { int at=(int)strlen(out); snprintf(out+at,size-at,L("\n另有 %d 项","\nand %d more"),n-shown); }
    cJSON_Delete(known);
    return n;
}
static int same_place(const cJSON *a,const cJSON *b) {
    const char *x=str(a,"path"),*y=str(b,"path");
    size_t n=x?strlen(x):0,m=y?strlen(y):0;
    while (n && x[n-1]=='/') n--;
    while (m && y[m-1]=='/') m--;
    return n==m && (!n || !memcmp(x,y,n)) && cJSON_Compare(FIELD(a,"port"),FIELD(b,"port"),1) &&
        cJSON_IsTrue(FIELD(a,"tcp"))==cJSON_IsTrue(FIELD(b,"tcp")) && cJSON_IsTrue(FIELD(a,"tls"))==cJSON_IsTrue(FIELD(b,"tls"));
}
static int step(int drive,cJSON **all,cJSON *request,const char **error) {
    cJSON *next=offer_change(drive,*all,request,error);
    cJSON_Delete(request);
    if (!next) return 0;
    cJSON_Delete(*all);
    *all=next;
    return 1;
}
static void carry(cJSON *to,const cJSON *from,const char *name) {
    const cJSON *v=FIELD(from,name);
    if (v) cJSON_AddItemToObject(to,name,cJSON_Duplicate(v,1));
}
cJSON *offer_wanted(int drive,const cJSON *now,const cJSON *list,const char **error) {
    cJSON *all=cJSON_IsObject(now)?cJSON_Duplicate(now,1):cJSON_CreateObject(),*known=offer_list(drive,now),*q,*made=NULL;
    const cJSON *v;
    int ok=1;
    cJSON_ArrayForEach(v,known) if (ok && !has(list,v)) {
        q=cJSON_CreateObject();
        carry(q,v,drive?"name":"port");
        if (drive) cJSON_AddTrueToObject(q,"remove"); else carry(q,v,"path");
        ok=step(drive,&all,q,error);
    }
    cJSON_ArrayForEach(v,list) if (ok && !has(known,v)) {
        q=cJSON_CreateObject();
        if (drive) {
            const char *path=str(v,"path");
            char full[1024];
            carry(q,v,"name");
            if (path && absolute(path) && offer_folder(path,full,sizeof(full))) cJSON_AddStringToObject(q,"path",full); else { *error=say(L("文件夹不存在：%.400s","No such folder: %.400s"),path?path:""); ok=0; }
        } else {
            const char *target=str(v,"target");
            cJSON *to=offer_target(target?target:"",cJSON_IsTrue(FIELD(v,"tcp")),error);
            carry(q,v,"port"); carry(q,v,"path"); carry(q,v,"tls");
            if (to && FIELD(to,"dir") && !absolute(target)) { cJSON_Delete(to); to=NULL; } /* from where? */
            if (to) cJSON_AddItemToObject(q,"target",to); else ok=0;
        }
        if (ok) ok=step(drive,&all,q,error); else cJSON_Delete(q);
    }
    /* Two items that exclude each other, for example a page and a plain port in one place. */
    if (ok && !drive) {
        made=offer_list(0,all);
        cJSON_ArrayForEach(v,list) {
            const cJSON *m;
            int there=0;
            cJSON_ArrayForEach(m,made) there|=same_place(m,v);
            if (!there) { ok=0; *error=L("这些共享互相冲突：同一个端口只能用一种方式。","These entries conflict. A port can be used in one way only."); }
        }
    }
    cJSON_Delete(made); cJSON_Delete(known);
    if (ok) return all;
    cJSON_Delete(all);
    return NULL;
}
char *offer_describe(const cJSON *serve,const char *ip) {
    size_t size=1,n=0;
    char *out=calloc(1,1),line[4700],target[4200];
    const cJSON *row,*entry;
    if (!out) abort();
#define ADD do { size_t k=strlen(line); size+=k; out=realloc(out,size); if (!out) abort(); memcpy(out+n,line,k+1); n+=k; } while (0)
    for (row=next_port(serve,0);row;row=next_port(serve,number(row->string))) {
        int port=number(row->string);
        if (str(row,"tcp")) {
            snprintf(line,sizeof(line),"tcp://%s:%d\n  \xe2\x86\x92 tcp://%s\n",ip,port,str(row,"tcp"));
            ADD;
            continue;
        }
        if (port==80) snprintf(line,sizeof(line),"http://%s\n",ip); else snprintf(line,sizeof(line),"http://%s:%d\n",ip,port);
        ADD;
        cJSON_ArrayForEach(entry,FIELD(row,"http")) {
            target_text(entry,target,sizeof(target));
            snprintf(line,sizeof(line),"  %.256s \xe2\x86\x92 %s\n",entry->string,target);
            ADD;
        }
    }
#undef ADD
    return out;
}
int offer_ports(const cJSON *serve,const cJSON *drive,unsigned short out[OFFER_PORTS]) {
    int n=0;
    for (const cJSON *row=next_port(serve,0);row && n<MOST_PORTS;row=next_port(serve,number(row->string))) out[n++]=(unsigned short)number(row->string);
    if (drive && drive->child) out[n++]=DRIVE_PORT;
    return n;
}

int offer_selftest(void) {
    static const struct { const char *value; int tcp; const char *want; } targets[]={
        {"3000",0,"{\"to\":\"http://127.0.0.1:3000/\"}"},{"http://localhost:3000/a",0,"{\"to\":\"http://localhost:3000/a\"}"},
        {"localhost:3000",0,"{\"to\":\"http://localhost:3000/\"}"},{"http://localhost",0,"{\"to\":\"http://localhost:80/\"}"},
        {"22",1,"{\"tcp\":\"127.0.0.1:22\"}"},{"text:a",0,"{\"text\":\"a\"}"},{"0",0,0},{"http://1.1.1.1:80",0,0},{"https://localhost",0,0},
        {"/none-such",0,0},{"example.com:80",1,0},{"70000",1,0},{"",0,0}};
    static const struct { int drive; const char *request,*want; } steps[]={
        {0,"{\"port\":80,\"target\":{\"to\":\"http://127.0.0.1:3000/\"}}","{\"80\":{\"http\":{\"/\":{\"to\":\"http://127.0.0.1:3000/\"}}}}"},
        {0,"{\"port\":80,\"path\":\"/d/\",\"target\":{\"dir\":\"C:\\\\srv\"}}","{\"80\":{\"http\":{\"/\":{\"to\":\"http://127.0.0.1:3000/\"},\"/d\":{\"dir\":\"C:\\\\srv\"}}}}"},
        {0,"{\"port\":81,\"target\":{\"to\":\"http://10.0.0.1:80/\"}}",0},{0,"{\"port\":39992,\"target\":{\"text\":\"x\"}}",0},
        {0,"{\"port\":81,\"path\":\"d\",\"target\":{\"text\":\"x\"}}",0},{0,"{\"port\":81,\"path\":\"/../d\",\"target\":{\"text\":\"x\"}}",0},
        {0,"{\"port\":80.5,\"target\":{\"text\":\"x\"}}",0},{0,"{\"port\":81,\"tls\":true,\"target\":{\"text\":\"x\"}}",0},
        {0,"{\"port\":80,\"path\":\"/\"}","{\"80\":{\"http\":{\"/d\":{\"dir\":\"C:\\\\srv\"}}}}"},{0,"{\"port\":80,\"path\":\"/\"}",0},
        {0,"{\"port\":80}","{}"},{0,"{\"port\":5432,\"target\":{\"tcp\":\"127.0.0.1:5432\"}}","{\"5432\":{\"tcp\":\"127.0.0.1:5432\"}}"},
        {0,"{\"port\":5432,\"target\":{\"tcp\":\"10.0.0.1:5432\"}}",0},{0,"{\"reset\":true}","{}"},
        {1,"{\"name\":\"b\",\"path\":\"C:\\\\x\"}","{\"b\":{\"path\":\"C:\\\\x\"}}"},{1,"{\"name\":\"a/b\",\"path\":\"C:\\\\x\"}",0},{1,"{\"name\":\"a\",\"path\":\"x\"}",0},
        {1,"{\"name\":\"a\",\"path\":\"\\\\\\\\?\\\\C:\\\\x\"}",0},{1,"{\"name\":\"b\",\"rename\":\"a\"}","{\"a\":{\"path\":\"C:\\\\x\"}}"},{1,"{\"name\":\"b\",\"remove\":true}",0},{1,"{\"name\":\"a\",\"remove\":true}","{}"}};
    static const char *const wrong[]={"/../a","/%2e%2e/a","/a%2fb","/%0","/%zz","/%00","/%+1","/%ff"};
    const char *error;
    cJSON *all[2]={cJSON_CreateObject(),cJSON_CreateObject()},*v,*w;
    int ok=path_names("/a//%E4%B8%80%20b/",NULL,NULL);
    for (int i=0;i<8;i++) ok=ok && !path_names(wrong[i],NULL,NULL);
    for (size_t i=0;i<sizeof(targets)/sizeof(*targets);i++) {
        v=offer_target(targets[i].value,targets[i].tcp,&error);
        w=targets[i].want?cJSON_Parse(targets[i].want):NULL;
        ok=ok && (w?cJSON_Compare(v,w,1):!v);
        cJSON_Delete(v); cJSON_Delete(w);
    }
    for (size_t i=0;i<sizeof(steps)/sizeof(*steps);i++) {
        cJSON *q=cJSON_Parse(steps[i].request);
        v=offer_change(steps[i].drive,all[steps[i].drive],q,&error);
        w=steps[i].want?cJSON_Parse(steps[i].want):NULL;
        ok=ok && (w?cJSON_Compare(v,w,1):!v);
        cJSON_Delete(q); cJSON_Delete(w);
        if (v) { cJSON_Delete(all[steps[i].drive]); all[steps[i].drive]=v; }
    }
    cJSON *now=cJSON_Parse("{\"80\":{\"http\":{\"/\":{\"text\":\"a\\nb\"},\"/x\":{\"to\":\"http://127.0.0.1:3000/\"}}},\"22\":{\"tcp\":\"127.0.0.1:22\"}}"),
        *list=offer_list(0,now),*more=cJSON_Parse("[{\"port\":80,\"tls\":false,\"tcp\":false,\"path\":\"/x\",\"target\":\"http://127.0.0.1:3000/\"},{\"port\":81,\"tls\":false,\"tcp\":false,\"path\":\"/\",\"target\":\"8080\"}]"),
        *both=cJSON_Parse("[{\"port\":1,\"tls\":false,\"tcp\":true,\"path\":\"/\",\"target\":\"22\"},{\"port\":1,\"tls\":false,\"tcp\":false,\"path\":\"/\",\"target\":\"22\"}]");
    char text[900];
    ok=ok && cJSON_GetArraySize(list)==2 && FIELD(list->child,"port")->valueint==22;
    ok=ok && offer_added(0,now,more,text,sizeof(text))==1 && !strcmp(text,"http :81 \xe2\x86\x92 8080");
    v=offer_wanted(0,now,list,&error); ok=ok && cJSON_Compare(v,now,1); cJSON_Delete(v);
    v=offer_wanted(0,now,more,&error);
    ok=ok && v && !FIELD(v,"22") && cJSON_GetArraySize(FIELD(FIELD(v,"80"),"http"))==2 && FIELD(v,"81"); cJSON_Delete(v);
    v=offer_wanted(0,now,both,&error); ok=ok && !v; cJSON_Delete(v);
    cJSON_Delete(now); cJSON_Delete(list); cJSON_Delete(more); cJSON_Delete(both); cJSON_Delete(all[0]); cJSON_Delete(all[1]);
    return ok;
}
