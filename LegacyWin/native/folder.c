/* Folders for the other devices as WebDAV, and folders of `serve` as web
 * pages. See web.h. Links inside a folder are neither followed nor listed:
 * XP cannot tell where one leads. */
#include "web.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "offer.h"

#define PART L".hahascale-part-"
#define XML "Content-Type: application/xml; charset=utf-8\r\n"
#define HTML "Content-Type: text/html; charset=utf-8\r\n"
enum { LONGEST=32000, PART_SIZE=16 };
static const char NONE[]="404 Not Found",FORBIDDEN[]="403 Forbidden",BAD[]="400 Bad Request",CONFLICT[]="409 Conflict",
    METHOD[]="405 Method Not Allowed",FAILED[]="500 Internal Server Error",GONE[]=""; /* GONE: the connection itself failed */

static char *narrow(const WCHAR *w) {
    int n=WideCharToMultiByte(CP_UTF8,0,w,-1,NULL,0,NULL,NULL);
    char *s=malloc((size_t)n+1);
    if (!s) abort();
    s[0]=0;
    WideCharToMultiByte(CP_UTF8,0,w,-1,s,n,NULL,NULL);
    return s;
}
static const char *trouble(void) {
    switch (GetLastError()) {
    case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: case ERROR_INVALID_NAME: return NONE;
    case ERROR_ACCESS_DENIED: case ERROR_WRITE_PROTECT: return FORBIDDEN;
    case ERROR_DISK_FULL: case ERROR_HANDLE_DISK_FULL: return "507 Insufficient Storage";
    default: return FAILED;
    }
}
static const char *sent(int ok) { return ok?NULL:GONE; }

/* ---- files ---- */

typedef struct { int folder,link; uint64_t size,time; } Info; /* time: of the file system */
static int surrogate(DWORD attributes,DWORD tag) { return (attributes&FILE_ATTRIBUTE_REPARSE_POINT) && (tag&0x20000000); }
static uint64_t both(DWORD high,DWORD low) { return (uint64_t)high<<32|low; }
static int info(const WCHAR *path,Info *to) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(path,GetFileExInfoStandard,&d)) return 0;
    *to=(Info){!!(d.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY),0,both(d.nFileSizeHigh,d.nFileSizeLow),both(d.ftLastWriteTime.dwHighDateTime,d.ftLastWriteTime.dwLowDateTime)};
    if (d.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) {
        /* Files kept in a cloud carry a mark too, but are no links. */
        WIN32_FIND_DATAW f;
        HANDLE h=FindFirstFileW(path,&f);
        to->link=h==INVALID_HANDLE_VALUE || surrogate(f.dwFileAttributes,f.dwReserved0);
        if (h!=INVALID_HANDLE_VALUE) FindClose(h);
    }
    return 1;
}
typedef struct { WCHAR *name; Info info; } Row;
typedef struct { Row *row; int count,size; } Rows;
static int by_name(const void *a,const void *b) { return wcscmp(((const Row*)a)->name,((const Row*)b)->name); }
static void rows_free(Rows *r) { for (int i=0;i<r->count;i++) free(r->row[i].name); free(r->row); memset(r,0,sizeof(*r)); }
/* path has room for LONGEST and keeps its text. */
static int rows_read(WCHAR *path,Rows *r) {
    WIN32_FIND_DATAW f;
    size_t n=wcslen(path);
    memset(r,0,sizeof(*r));
    wcscpy(path+n,path[n-1]=='\\'?L"*":L"\\*");
    HANDLE h=FindFirstFileW(path,&f);
    path[n]=0;
    if (h==INVALID_HANDLE_VALUE) return GetLastError()==ERROR_FILE_NOT_FOUND; /* an empty drive */
    do {
        if (!wcscmp(f.cFileName,L".") || !wcscmp(f.cFileName,L"..")) continue;
        if (r->count==r->size) { r->size=r->size*2+32; r->row=realloc(r->row,(size_t)r->size*sizeof(Row)); if (!r->row) abort(); }
        Row *one=r->row+r->count++;
        if (!(one->name=_wcsdup(f.cFileName))) abort();
        one->info=(Info){!!(f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY),surrogate(f.dwFileAttributes,f.dwReserved0),both(f.nFileSizeHigh,f.nFileSizeLow),
                         both(f.ftLastWriteTime.dwHighDateTime,f.ftLastWriteTime.dwLowDateTime)};
    } while (FindNextFileW(h,&f));
    FindClose(h);
    if (r->count) qsort(r->row,(size_t)r->count,sizeof(Row),by_name);
    return 1;
}
static int push(WCHAR *path,const WCHAR *name) { /* the old length, or 0 */
    size_t n=wcslen(path);
    if (n+wcslen(name)+4>=LONGEST) return 0;
    if (path[n-1]!='\\') wcscat(path,L"\\");
    wcscat(path,name);
    return (int)n;
}
static int remove_all(WCHAR *path,const Info *i) { /* a link alone, never what it leads to */
    Rows r;
    if (!i->folder) return DeleteFileW(path)!=0;
    if (!i->link) {
        if (!rows_read(path,&r)) return 0;
        int ok=1;
        for (int k=0;ok && k<r.count;k++) {
            int n=push(path,r.row[k].name);
            ok=n && remove_all(path,&r.row[k].info);
            if (n) path[n]=0;
        }
        DWORD e=GetLastError();
        rows_free(&r);
        SetLastError(e);
        if (!ok) return 0;
    }
    return RemoveDirectoryW(path)!=0;
}
static int copy_all(WCHAR *from,WCHAR *to,const Info *i,int deep) {
    Rows r;
    if (i->link) return 1; /* making one needs special rights */
    if (!i->folder) return CopyFileW(from,to,TRUE)!=0;
    if (!CreateDirectoryW(to,NULL)) return 0;
    if (!deep) return 1;
    if (!rows_read(from,&r)) return 0;
    int ok=1;
    for (int k=0;ok && k<r.count;k++) {
        int a=push(from,r.row[k].name),b=push(to,r.row[k].name);
        ok=a && b && copy_all(from,to,&r.row[k].info,1);
        if (a) from[a]=0;
        if (b) to[b]=0;
    }
    DWORD e=GetLastError();
    rows_free(&r);
    SetLastError(e);
    return ok;
}

/* ---- words ---- */

static const char *date(uint64_t time,int iso,char text[40]) { /* as in "Sun, 06 Nov 1994 08:49:37 GMT" */
    static const char *const week[]={"Sun","Mon","Tue","Wed","Thu","Fri","Sat"},
        *const month[]={"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
    FILETIME f={(DWORD)time,(DWORD)(time>>32)};
    SYSTEMTIME s;
    if (!FileTimeToSystemTime(&f,&s) || s.wMonth<1 || s.wMonth>12) { memset(&s,0,sizeof(s)); s.wYear=1970; s.wMonth=s.wDay=1; s.wDayOfWeek=4; }
    if (iso) snprintf(text,40,"%04d-%02d-%02dT%02d:%02d:%02dZ",s.wYear,s.wMonth,s.wDay,s.wHour,s.wMinute,s.wSecond);
    else snprintf(text,40,"%s, %02d %s %04d %02d:%02d:%02d GMT",week[s.wDayOfWeek%7],s.wDay,month[s.wMonth-1],s.wYear,s.wHour,s.wMinute,s.wSecond);
    return text;
}
static void mark(const Info *i,char out[50]) { snprintf(out,50,"\"0-%I64x-%I64x\"",i->size,i->time); }
static const char *kind(const char *name) {
    static const char *const kinds[][2]={{"html","text/html; charset=utf-8"},{"htm","text/html; charset=utf-8"},{"css","text/css; charset=utf-8"},
        {"js","text/javascript; charset=utf-8"},{"mjs","text/javascript; charset=utf-8"},{"txt","text/plain; charset=utf-8"},{"md","text/plain; charset=utf-8"},
        {"log","text/plain; charset=utf-8"},{"json","application/json"},{"xml","application/xml"},{"svg","image/svg+xml"},{"png","image/png"},{"jpg","image/jpeg"},
        {"jpeg","image/jpeg"},{"gif","image/gif"},{"webp","image/webp"},{"ico","image/x-icon"},{"pdf","application/pdf"},{"wasm","application/wasm"},
        {"woff2","font/woff2"},{"mp4","video/mp4"},{"webm","video/webm"},{"mp3","audio/mpeg"}};
    const char *end=strrchr(name,'.');
    for (size_t i=0;end && i<sizeof(kinds)/sizeof(*kinds);i++) if (!_stricmp(end+1,kinds[i][0])) return kinds[i][1];
    return "application/octet-stream";
}
static void multi_begin(Text *t) { text_add(t,"<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">"); }
static int multi_end(SOCKET s,Text *t) {
    text_add(t,"</D:multistatus>");
    int ok=web_answer(s,"207 Multi-Status",XML,t->s);
    free(t->s);
    return ok;
}
static void entry(Text *t,const char *href,const char *name,const Info *i) { /* href is safe already */
    char tag[50],day[40];
    text_add(t,"<D:response><D:href>"); text_add(t,href);
    text_add(t,"</D:href><D:propstat><D:prop><D:displayname>"); text_escape(t,name); text_add(t,"</D:displayname>");
    if (i && !i->folder) {
        mark(i,tag);
        text_form(t,"<D:resourcetype/><D:getcontentlength>%I64u</D:getcontentlength><D:getcontenttype>%s</D:getcontenttype><D:getetag>",i->size,kind(name));
        text_escape(t,tag); text_add(t,"</D:getetag>");
    } else text_add(t,"<D:resourcetype><D:collection/></D:resourcetype>");
    if (i) {
        text_form(t,"<D:getlastmodified>%s</D:getlastmodified>",date(i->time,0,day));
        text_form(t,"<D:creationdate>%s</D:creationdate>",date(i->time,1,day));
    }
    text_add(t,"<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>"
        "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
}
static int page(SOCKET s,const Head *h,const char *title,const char *rows) {
    Text t={0};
    text_add(&t,"<!doctype html><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>"); text_escape(&t,title);
    text_add(&t,"</title><h1>"); text_escape(&t,title); text_add(&t,"</h1><ul>"); text_add(&t,rows); text_add(&t,"</ul>");
    int ok=web_begin(s,"200 OK",HTML,t.n) && (!strcmp(h->method,"HEAD") || web_send(s,t.s,t.n));
    free(t.s);
    return ok;
}
static void link_row(Text *t,const char *before,const char *name,int folder) {
    text_form(t,"<li><a href=\"%s",before); text_encode(t,name); text_add(t,folder?"/\">":"\">");
    text_escape(t,name); text_add(t,folder?"/</a></li>":"</a></li>");
}
static int options(SOCKET s) {
    return web_answer(s,"200 OK","DAV: 1, 2\r\nMS-Author-Via: DAV\r\nAllow: OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK\r\n","");
}
static int shallow(const Head *h) { const char *d=head_get(h,"depth"); return d && !strcmp(d,"0"); }
/* The top: a list of the shares. */
int folder_list(SOCKET s,const Head *h,const char *const *names,int count) {
    Text t={0};
    if (!strcmp(h->method,"OPTIONS")) return options(s);
    if (!strcmp(h->method,"PROPFIND")) {
        multi_begin(&t);
        entry(&t,"/","",NULL);
        for (int i=0;i<count && !shallow(h);i++) {
            Text href={0};
            text_add(&href,"/"); text_encode(&href,names[i]); text_add(&href,"/");
            entry(&t,href.s,names[i],NULL);
            free(href.s);
        }
        return multi_end(s,&t);
    }
    if (strcmp(h->method,"GET") && strcmp(h->method,"HEAD")) return web_plain(s,FORBIDDEN);
    text_add(&t,"");
    for (int i=0;i<count;i++) link_row(&t,"/",names[i],1);
    int ok=page(s,h,"hahascale",t.s);
    free(t.s);
    return ok;
}

/* ---- paths ---- */

/* Whether Windows takes this as one name in a folder. A colon would open
 * another stream or drive, and the names of devices are no files. */
static int windows_name(const WCHAR *name) {
    static const WCHAR *const devices[]={L"con",L"prn",L"aux",L"nul",L"conin$",L"conout$"};
    WCHAR stem[10]=L"";
    size_t n=wcslen(name),k=wcscspn(name,L".");
    if (!n || n>255 || name[n-1]=='.' || name[n-1]==' ') return 0;
    for (size_t i=0;i<n;i++) if (name[i]<32 || (name[i]>=127 && name[i]<160) || wcschr(L"\\/:*?\"<>|",name[i])) return 0;
    while (k && name[k-1]==' ') k--;
    if (k>8) return 1;
    wcsncpy(stem,name,k);
    for (int i=0;i<6;i++) if (!_wcsicmp(stem,devices[i])) return 0;
    return !(k==4 && (!_wcsnicmp(stem,L"com",3) || !_wcsnicmp(stem,L"lpt",3)) && wcschr(L"0123456789\xb9\xb2\xb3",stem[3]));
}
typedef struct { const char *root,*base; int web; } Folder;
typedef struct { WCHAR *path; size_t top; const char *wrong; int deep; } Place; /* top: length of the root */
static int step(void *p,const char *name) {
    Place *at=p;
    WCHAR w[1024];
    Info i;
    if (at->wrong) return 1;
    if (!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,name,-1,w,1024) || !windows_name(w)) { at->wrong=BAD; return 1; }
    if (!_wcsnicmp(w,PART,PART_SIZE)) { at->wrong=NONE; return 1; }
    /* What has been named so far has to be a folder. */
    if (at->deep && (!info(at->path,&i) || !i.folder)) { at->wrong=CONFLICT; return 1; }
    if (!push(at->path,w)) { at->wrong="414 URI Too Long"; return 1; }
    at->deep++;
    if (info(at->path,&i) && i.link) at->wrong=FORBIDDEN;
    return 1;
}
/* The place that a path means. Its folder exists. NULL, or what is wrong. */
static const char *locate(const Folder *f,const char *path,Place *at) {
    size_t n=strlen(f->base);
    Info i;
    memset(at,0,sizeof(*at));
    if (strncmp(path,f->base,n) || (path[n] && path[n]!='/')) return NONE;
    if (!(at->path=malloc((LONGEST+8)*sizeof(WCHAR)))) abort();
    /* This form takes long paths, and every name as it is. */
    int unc=f->root[0]=='\\';
    wcscpy(at->path,unc?L"\\\\?\\UNC\\":L"\\\\?\\");
    WCHAR *to=at->path+wcslen(at->path);
    if (!MultiByteToWideChar(CP_UTF8,0,f->root+(unc?2:0),-1,to,LONGEST/2)) return FAILED;
    for (WCHAR *p=to;*p;p++) if (*p=='/') *p='\\';
    at->top=wcslen(at->path);
    if (!info(at->path,&i)) return trouble();
    if (!path_names(path+n,step,at)) return BAD;
    return at->wrong==CONFLICT && f->web?NONE:at->wrong;
}
/* To compare places: in capitals, and with the long form of names such as LONGNA~1. The last name may be new. */
static WCHAR *upper(const WCHAR *s) {
    WCHAR *w=malloc((2*LONGEST+8)*sizeof(WCHAR)),*head=_wcsdup(s),*cut;
    if (!w || !head) abort();
    DWORD n=GetLongPathNameW(s,w,LONGEST);
    if ((!n || n>=LONGEST) && (cut=wcsrchr(head,'\\'))) {
        *cut=0;
        n=GetLongPathNameW(head,w,LONGEST);
        if (n && n<LONGEST) wcscat(w,s+(cut-head));
    }
    if (!n || n>=LONGEST) wcscpy(w,s);
    free(head);
    CharUpperW(w);
    return w;
}
/* 1: b is a or inside it. 2: the same. */
static int within(const WCHAR *a,const WCHAR *b) {
    WCHAR *x=upper(a),*y=upper(b);
    size_t n=wcslen(x);
    int r=wcsncmp(x,y,n)?0:!y[n]?2:y[n]=='\\' || x[n-1]=='\\';
    free(x); free(y);
    return r;
}

/* ---- requests ---- */

/* First byte and the one after the last. 0: a form that is ignored, -1: outside. */
static int range(const char *s,uint64_t size,uint64_t *from,uint64_t *to) {
    uint64_t a=0,b=0;
    int x=0,y=0;
    if (strncmp(s,"bytes=",6)) return 0;
    for (s+=6;*s>='0' && *s<='9' && x<18;s++,x++) a=a*10+(unsigned)(*s-'0');
    if (*s++!='-') return 0;
    for (;*s>='0' && *s<='9' && y<18;s++,y++) b=b*10+(unsigned)(*s-'0');
    if (*s || (!x && !y)) return 0;
    *from=x?a:size>b?size-b:0;
    *to=x && y?min(b+1,size):size;
    return *from<*to?1:-1;
}
static const char *get(const Folder *f,const Head *h,SOCKET s,Place *at) {
    Info i;
    char tag[50],lines[400],day[40],part[100]="";
    const char *v;
    if (!info(at->path,&i)) return trouble();
    char *name=narrow(wcsrchr(at->path,'\\')+1);
    if (i.folder) {
        Text t={0};
        size_t n=strlen(h->path);
        const char *wrong=NULL;
        Rows r;
        if (!n || h->path[n-1]!='/') {
            text_add(&t,"Location: "); text_add(&t,h->path); text_add(&t,"/\r\n");
            wrong=sent(web_answer(s,"301 Moved Permanently",t.s,""));
            free(t.s); free(name);
            return wrong;
        }
        if (f->web && push(at->path,L"index.html")) {
            Info index;
            if (info(at->path,&index) && !index.folder && !index.link) { free(name); return get(f,h,s,at); }
            *wcsrchr(at->path,'\\')=0;
        }
        if (!rows_read(at->path,&r)) { free(name); return trouble(); }
        text_add(&t,"");
        for (int k=0;k<r.count;k++) if (!r.row[k].info.link && _wcsnicmp(r.row[k].name,PART,PART_SIZE)) {
            char *one=narrow(r.row[k].name);
            link_row(&t,"./",one,r.row[k].info.folder);
            free(one);
        }
        rows_free(&r);
        wrong=sent(page(s,h,name,t.s));
        free(t.s); free(name);
        return wrong;
    }
    const char *type=kind(name);
    free(name);
    HANDLE file=CreateFileW(at->path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    if (file==INVALID_HANDLE_VALUE) return trouble();
    mark(&i,tag);
    const char *wrong=NULL;
    uint64_t from=0,to=i.size;
    int asked=0;
    if ((v=head_get(h,"if-none-match")) && !strcmp(v,tag)) {
        snprintf(lines,sizeof(lines),"ETag: %s\r\n",tag);
        wrong=sent(web_begin(s,"304 Not Modified",lines,0));
        CloseHandle(file);
        return wrong;
    }
    if ((v=head_get(h,"range")) && (!head_get(h,"if-range") || !strcmp(head_get(h,"if-range"),tag))) asked=range(v,i.size,&from,&to);
    if (asked<0) {
        snprintf(lines,sizeof(lines),"Content-Range: bytes */%I64u\r\n",i.size);
        wrong=sent(web_answer(s,"416 Range Not Satisfiable",lines,""));
        CloseHandle(file);
        return wrong;
    }
    if (asked) snprintf(part,sizeof(part),"Content-Range: bytes %I64u-%I64u/%I64u\r\n",from,to-1,i.size); else { from=0; to=i.size; }
    snprintf(lines,sizeof(lines),"Content-Type: %s\r\nETag: %s\r\nLast-Modified: %s\r\nAccept-Ranges: bytes\r\n%s",type,tag,date(i.time,0,day),part);
    LONG high=(LONG)(from>>32);
    SetFilePointer(file,(LONG)from,&high,FILE_BEGIN);
    int ok=web_begin(s,asked?"206 Partial Content":"200 OK",lines,to-from);
    char *data=malloc(65536);
    if (!data) abort();
    while (ok && from<to && strcmp(h->method,"HEAD")) {
        DWORD n=0;
        if (!ReadFile(file,data,(DWORD)min(to-from,65536),&n,NULL) || !n) { ok=0; break; } /* it became shorter */
        ok=web_send(s,data,n);
        from+=n;
    }
    free(data);
    CloseHandle(file);
    return sent(ok);
}
static const char *list(const Head *h,SOCKET s,Place *at) {
    Info i;
    Text t={0},href={0};
    Rows r={0};
    size_t n=strlen(h->path);
    if (!info(at->path,&i)) return trouble();
    if (i.folder && !shallow(h) && !rows_read(at->path,&r)) return trouble();
    while (n && h->path[n-1]=='/') n--;
    char *here=_strdup(h->path),*name=narrow(wcsrchr(at->path,'\\')+1);
    if (!here) abort();
    here[n]=0;
    text_escape(&href,here);
    text_add(&href,i.folder?"/":"");
    multi_begin(&t);
    entry(&t,href.s,name,&i);
    free(here); free(name);
    for (int k=0;k<r.count;k++) if (!r.row[k].info.link && _wcsnicmp(r.row[k].name,PART,PART_SIZE)) {
        Text one={0};
        char *own=narrow(r.row[k].name);
        text_add(&one,href.s); text_encode(&one,own); text_add(&one,r.row[k].info.folder?"/":"");
        entry(&t,one.s,own,&r.row[k].info);
        free(one.s); free(own);
    }
    rows_free(&r);
    free(href.s);
    return sent(multi_end(s,&t));
}
/* The old file stays until the new one is complete. */
static const char *put(const Head *h,SOCKET s,Place *at) {
    Info old;
    Body body;
    char code[33];
    WCHAR wide[33];
    int had=info(at->path,&old),n;
    const char *wrong=NULL;
    if ((had && old.folder) || head_get(h,"content-range")) return CONFLICT;
    if (!body_begin(&body,h,s)) return BAD;
    if (!web_random(code)) return FAILED;
    if (head_get(h,"expect") && !web_send(s,"HTTP/1.1 100 Continue\r\n\r\n",25)) return GONE;
    WCHAR *temp=_wcsdup(at->path);
    if (!temp || !(temp=realloc(temp,(wcslen(temp)+60)*sizeof(WCHAR)))) abort();
    MultiByteToWideChar(CP_ACP,0,code,-1,wide,33);
    wcscpy(wcsrchr(temp,'\\')+1,PART); wcscat(temp,wide);
    HANDLE file=CreateFileW(temp,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
    if (file==INVALID_HANDLE_VALUE) { wrong=trouble(); free(temp); return wrong; }
    char *data=malloc(65536);
    if (!data) abort();
    while ((n=body_read(&body,data,65536))>0) {
        DWORD done=0;
        if (!WriteFile(file,data,(DWORD)n,&done,NULL) || done!=(DWORD)n) { wrong=trouble(); break; }
    }
    free(data);
    if (!wrong && n<0) wrong=FAILED;
    if (!wrong && !FlushFileBuffers(file)) wrong=trouble();
    CloseHandle(file); /* an open file cannot be renamed */
    if (!wrong && !MoveFileExW(temp,at->path,MOVEFILE_REPLACE_EXISTING)) wrong=trouble();
    if (wrong) DeleteFileW(temp);
    free(temp);
    return wrong?wrong:sent(had?web_begin(s,"204 No Content","",0):web_answer(s,"201 Created","",""));
}
static const char *removal(Place *at) {
    Info i;
    if (!at->deep) return FORBIDDEN;
    return info(at->path,&i) && remove_all(at->path,&i)?NULL:trouble();
}
static const char *carry(const Folder *f,const Head *h,SOCKET s,Place *from,int away) {
    const char *target=head_get(h,"destination"),*wrong,*v;
    Place to;
    Info i,old;
    if (!target) return BAD;
    if ((v=strstr(target,"://"))) { /* an address or only a path */
        v=strchr(v+3,'/');
        target=v?v:"/";
    }
    if (!(wrong=locate(f,target,&to))) {
        int same=within(from->path,to.path)==2,taken=info(to.path,&old);
        if (!info(from->path,&i)) wrong=trouble();
        else if (!from->deep || !to.deep || (!(same && away) && (within(from->path,to.path) || within(to.path,from->path)))) wrong=FORBIDDEN;
        else if (same) { /* only other letters of the same name, so there is nothing to replace */
            taken=0;
            if (!MoveFileExW(from->path,to.path,0)) wrong=trouble();
        } else if (taken && (v=head_get(h,"overwrite")) && !strcmp(v,"F")) wrong="412 Precondition Failed";
        else if (taken && (wrong=removal(&to))) {}
        else if (!away || !MoveFileExW(from->path,to.path,0)) {
            if (!copy_all(from->path,to.path,&i,away || !shallow(h)) || (away && !remove_all(from->path,&i))) wrong=trouble();
        }
        if (!wrong) wrong=sent(taken?web_begin(s,"204 No Content","",0):web_answer(s,"201 Created","",""));
    }
    free(to.path);
    return wrong;
}
static const char *lock(SOCKET s,Place *at) {
    char code[33],lines[140];
    Text t={0};
    Info i;
    int fresh=!info(at->path,&i);
    if (!web_random(code)) return FAILED;
    if (fresh) {
        HANDLE file=CreateFileW(at->path,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
        if (file==INVALID_HANDLE_VALUE) return trouble();
        CloseHandle(file);
    }
    text_form(&t,"<?xml version=\"1.0\" encoding=\"utf-8\"?><D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope>"
        "<D:depth>infinity</D:depth><D:timeout>Second-3600</D:timeout><D:locktoken><D:href>opaquelocktoken:%s</D:href></D:locktoken></D:activelock></D:lockdiscovery></D:prop>",code);
    snprintf(lines,sizeof(lines),XML "Lock-Token: <opaquelocktoken:%s>\r\n",code);
    int ok=web_answer(s,fresh?"201 Created":"200 OK",lines,t.s);
    free(t.s);
    return sent(ok);
}
static const char *serve(const Folder *f,const Head *h,SOCKET s,Place *at) {
    const char *m=h->method,*wrong;
    int read=!strcmp(m,"GET") || !strcmp(m,"HEAD");
    Info i;
    if (!read && f->web) return METHOD;
    if (!strcmp(m,"OPTIONS")) return sent(options(s));
    if (!strcmp(m,"UNLOCK")) return sent(web_begin(s,"204 No Content","",0));
    if ((wrong=locate(f,h->path,at))) return wrong;
    if (read) return get(f,h,s,at);
    if (!strcmp(m,"PROPFIND")) return list(h,s,at);
    if (!strcmp(m,"PUT")) return put(h,s,at);
    if (!strcmp(m,"LOCK")) return lock(s,at);
    if (!strcmp(m,"COPY") || !strcmp(m,"MOVE")) return carry(f,h,s,at,*m=='M');
    if (!strcmp(m,"MKCOL")) {
        if (info(at->path,&i)) return METHOD;
        return CreateDirectoryW(at->path,NULL)?sent(web_answer(s,"201 Created","","")):trouble();
    }
    if (!strcmp(m,"DELETE")) return (wrong=removal(at))?wrong:sent(web_begin(s,"204 No Content","",0));
    if (!strcmp(m,"PROPPATCH")) { /* Windows sets times this way and gives up on a refusal */
        Text t={0};
        multi_begin(&t);
        text_add(&t,"<D:response><D:href>"); text_escape(&t,h->path);
        text_add(&t,"</D:href><D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
        return sent(multi_end(s,&t));
    }
    return METHOD;
}
void folder_answer(SOCKET s,const Head *h,const char *root,const char *base,int web) {
    Folder f={root,base,web};
    Place at={0};
    const char *wrong=serve(&f,h,s,&at);
    if (wrong && *wrong) web_plain(s,wrong);
    free(at.path);
    web_linger(s);
}

int folder_selftest(void) {
    static const WCHAR *const bad[]={L"con",L"NUL.txt",L"com1",L"lpt9.x",L"a:b",L"a.",L"a ",L"a*",L"",L"com1 .txt"},*const good[]={L"a.txt",L"com10",L"console",L".a",L"\x4e00"};
    uint64_t a,b;
    char day[40];
    int ok=1;
    for (int i=0;i<10;i++) ok=ok && !windows_name(bad[i]);
    for (int i=0;i<5;i++) ok=ok && windows_name(good[i]);
    ok=ok && range("bytes=0-",10,&a,&b)==1 && a==0 && b==10 && range("bytes=2-3",10,&a,&b)==1 && a==2 && b==4 && range("bytes=-4",10,&a,&b)==1 && a==6 && b==10 &&
        range("bytes=10-",10,&a,&b)==-1 && !range("bytes=0-1,3-4",10,&a,&b) && range("bytes=0-99",10,&a,&b)==1 && b==10;
    ok=ok && !strcmp(date(124285853770000000ULL,0,day),"Sun, 06 Nov 1994 08:49:37 GMT") && !strcmp(date(124285853770000000ULL,1,day),"1994-11-06T08:49:37Z");
    ok=ok && within(L"C:\\a",L"c:\\A")==2 && within(L"C:\\a",L"c:\\A\\b")==1 && !within(L"C:\\a",L"c:\\ab") && within(L"C:\\",L"c:\\A")==1;
    return ok;
}
