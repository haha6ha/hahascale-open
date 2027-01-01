/* See web.h. */
#include "web.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern int classic_random(unsigned char *buf,int n);

static void room(Text *t,size_t more) {
    if (t->n+more+1<=t->size) return;
    t->size=(t->n+more+1)*2;
    t->s=realloc(t->s,t->size);
    if (!t->s) abort();
}
static void add(Text *t,const char *s,size_t n) { room(t,n); memcpy(t->s+t->n,s,n); t->n+=n; t->s[t->n]=0; }
void text_add(Text *t,const char *s) { add(t,s,strlen(s)); }
void text_form(Text *t,const char *f,...) {
    char line[2048];
    va_list v;
    va_start(v,f);
    int n=vsnprintf(line,sizeof(line)-1,f,v);
    va_end(v);
    line[sizeof(line)-1]=0;
    add(t,line,n<0?strlen(line):(size_t)min(n,(int)sizeof(line)-1));
}
static int letter(int c) { return (c>='0' && c<='9') || ((c|32)>='a' && (c|32)<='z'); }
void text_encode(Text *t,const char *name) {
    char one[4];
    for (;*name;name++) {
        int c=(unsigned char)*name;
        snprintf(one,sizeof(one),letter(c) || strchr("-_.~",c)?"%c":"%%%02X",c);
        text_add(t,one);
    }
}
void text_escape(Text *t,const char *s) {
    for (;*s;s++) {
        int c=(unsigned char)*s;
        if (c=='&') text_add(t,"&amp;");
        else if (c=='<') text_add(t,"&lt;");
        else if (c=='>') text_add(t,"&gt;");
        else if (c=='"') text_add(t,"&quot;");
        else if (c=='\'') text_add(t,"&#39;");
        else if (c<32 && c!='\t' && c!='\n') text_add(t,"\xef\xbf\xbd");
        else add(t,s,1);
    }
}

const char *head_get(const Head *h,const char *name) {
    for (int i=0;i<h->count;i++) if (!_stricmp(h->name[i],name)) return h->value[i];
    return NULL;
}
static int times(const Head *h,const char *name) {
    int n=0;
    for (int i=0;i<h->count;i++) n+=!_stricmp(h->name[i],name);
    return n;
}
int head_parse(Head *h,char *raw) {
    char *next,*version,*p;
    memset(h,0,sizeof(*h));
    if (!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,raw,-1,NULL,0) || !(next=strstr(raw,"\r\n"))) return 0;
    *next=0; next+=2;
    h->method=raw;
    if (!(h->target=strchr(raw,' '))) return 0;
    *h->target++=0;
    if (!(version=strchr(h->target,' '))) return 0;
    *version++=0;
    if ((strcmp(version,"HTTP/1.1") && strcmp(version,"HTTP/1.0")) || !*h->method || (*h->target!='/' && strcmp(h->target,"*"))) return 0;
    for (p=h->method;*p;p++) if (*p<'A' || *p>'Z') return 0;
    for (p=h->target;*p;p++) if ((unsigned char)*p<32) return 0;
    while (*next) {
        char *row=next,*value;
        if (!(next=strstr(row,"\r\n"))) return 0;
        *next=0; next+=2;
        if (!*row) continue;
        if (h->count==HEAD_LINES || !(value=strchr(row,':')) || value==row) return 0;
        *value++=0;
        for (p=row;*p;p++) if (!letter((unsigned char)*p) && !strchr("!#$%&'*+-.^_`|~",*p)) return 0;
        for (p=value;*p;p++) if ((unsigned char)*p<32 && *p!='\t') return 0;
        while (p>value && (p[-1]==' ' || p[-1]=='\t')) *--p=0;
        h->name[h->count]=row;
        h->value[h->count++]=value+strspn(value," \t");
    }
    h->path=_strdup(h->target);
    if (!h->path) abort();
    h->path[strcspn(h->path,"?#")]=0;
    /* Two answers about the length are how requests get smuggled. */
    int sizes=times(h,"content-length");
    if (sizes<=1 && times(h,"transfer-encoding")+sizes<=1 && times(h,"host")<=1) return 1;
    free(h->path); h->path=NULL;
    return 0;
}
void web_pause(SOCKET s,int ms) {
    setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,(char*)&ms,sizeof(ms));
    setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,(char*)&ms,sizeof(ms));
}
int head_read(SOCKET s,Head *h) {
    enum { LIMIT=32768 };
    char *raw=malloc(LIMIT+1);
    int n=0;
    if (!raw) return 0;
    web_pause(s,30000);
    while (n<4 || memcmp(raw+n-4,"\r\n\r\n",4))
        if (n>=LIMIT || recv(s,raw+n,1,0)!=1 || !raw[n++]) { free(raw); return 0; }
    raw[n]=0;
    web_pause(s,WEB_PAUSE);
    if (!head_parse(h,raw)) { free(raw); return 0; }
    h->raw=raw;
    return 1;
}
void head_free(Head *h) { free(h->raw); free(h->path); h->raw=h->path=NULL; }

static int size_of(const char *s,uint64_t *out) {
    if (!*s || strlen(s)>18 || s[strspn(s,"0123456789")]) return 0;
    for (*out=0;*s;s++) *out=*out*10+(unsigned)(*s-'0');
    return 1;
}
int body_begin(Body *b,const Head *h,SOCKET s) {
    const char *coding=head_get(h,"transfer-encoding"),*size=head_get(h,"content-length");
    memset(b,0,sizeof(*b));
    b->s=s; b->first=1;
    if (coding) { b->chunked=1; return !_stricmp(coding,"chunked"); }
    return !size || size_of(size,&b->left);
}
static int body_row(Body *b,char row[4097]) {
    int n=0;
    for (;;) {
        if (n==4096 || recv(b->s,row+n,1,0)!=1) return 0;
        if (row[n++]=='\n' && n>1 && row[n-2]=='\r') { row[n-2]=0; return strlen(row)==(size_t)n-2; }
    }
}
int body_read(Body *b,char *out,int n) {
    char row[4097];
    if (b->chunked && !b->left && !b->end) {
        if (!b->first && (!body_row(b,row) || *row)) return -1;
        b->first=0;
        if (!body_row(b,row)) return -1;
        row[strcspn(row,";")]=0;
        char *p=row+strspn(row," \t");
        p[strcspn(p," \t")]=0;
        if (!*p || strlen(p)>15 || p[strspn(p,"0123456789abcdefABCDEF")]) return -1;
        for (;*p;p++) b->left=b->left*16+(unsigned)(*p<='9'?*p-'0':(*p|32)-'a'+10);
        if (!b->left) {
            do if (!body_row(b,row)) return -1; while (*row);
            b->end=1;
        }
    }
    if (!b->left) return 0;
    int got=recv(b->s,out,b->left<(uint64_t)n?(int)b->left:n,0);
    if (got<=0) return -1; /* no half file is taken for a whole one */
    b->left-=(unsigned)got;
    return got;
}

int web_send(SOCKET s,const char *p,size_t n) {
    while (n) {
        int k=send(s,p,(int)min(n,65536),0);
        if (k<=0) return 0;
        p+=k; n-=(size_t)k;
    }
    return 1;
}
int web_begin(SOCKET s,const char *status,const char *lines,uint64_t size) {
    Text t={0};
    text_form(&t,"HTTP/1.1 %s\r\nContent-Length: %I64u\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n",status,size);
    text_add(&t,lines); text_add(&t,"\r\n");
    int ok=web_send(s,t.s,t.n);
    free(t.s);
    return ok;
}
int web_answer(SOCKET s,const char *status,const char *lines,const char *body) {
    return web_begin(s,status,lines,strlen(body)) && web_send(s,body,strlen(body));
}
int web_plain(SOCKET s,const char *status) {
    char body[80];
    snprintf(body,sizeof(body),"%s\n",status);
    return web_answer(s,status,"Content-Type: text/plain; charset=utf-8\r\n",body);
}
int web_known_host(const Head *h) {
    const char *host=head_get(h,"host");
    char name[300];
    if (!host || strlen(host)>=sizeof(name)) return 0;
    strcpy(name,host);
    _strlwr(name);
    char *port=strrchr(name,':');
    if (port && !port[1+strspn(port+1,"0123456789")]) *port=0;
    size_t n=strlen(name);
    unsigned a,b,c,d;
    char more;
    if (!n) return 0;
    if (name[strspn(name,"0123456789.")]==0 && sscanf(name,"%3u.%3u.%3u.%3u%c",&a,&b,&c,&d,&more)==4 && a<256 && b<256 && c<256 && d<256) return 1;
    if (name[0]=='[' && name[n-1]==']') return 1;
    return !strchr(name,'.') || (n>14 && !strcmp(name+n-14,".haha.internal"));
}
void web_linger(SOCKET s) {
    char data[4096];
    int left=1<<20,n;
    shutdown(s,SD_SEND);
    web_pause(s,2000);
    while (left>0 && (n=recv(s,data,sizeof(data),0))>0) left-=n;
}
int web_random(char out[33]) {
    unsigned char b[16];
    if (!classic_random(b,16)) return 0;
    for (int i=0;i<16;i++) snprintf(out+2*i,3,"%02x",b[i]);
    return 1;
}

int web_selftest(void) {
    static const char *const bad[]={"GET a HTTP/1.1\r\n\r\n","GET / HTTP/2\r\n\r\n","GET / HTTP/1.1\r\nA : b\r\n\r\n","GET / HTTP/1.1\r\nA: b\nC: d\r\n\r\n","get / HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n","GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n","GET /\xff HTTP/1.1\r\n\r\n"};
    static const struct { const char *host; int known; } hosts[]={{"10.203.0.5:39995",1},{"nas",1},{"nas.haha.internal:80",1},{"[fd00::1]:80",1},{"example.com",0},{"10.203.0.5.example.com",0},{"",0}};
    char raw[200];
    Head h;
    Text t={0};
    strcpy(raw,"GET /a?b HTTP/1.1\r\nHost: x\r\nA-b:  c \r\n\r\n");
    int ok=head_parse(&h,raw) && !strcmp(h.path,"/a") && !strcmp(head_get(&h,"a-B"),"c") && !head_get(&h,"c");
    free(h.path);
    for (int i=0;i<8;i++) { strcpy(raw,bad[i]); ok=ok && !head_parse(&h,raw); free(h.path); h.path=NULL; }
    for (int i=0;i<7;i++) {
        snprintf(raw,sizeof(raw),"GET / HTTP/1.1\r\nHost: %s\r\n\r\n",hosts[i].host);
        ok=ok && head_parse(&h,raw) && web_known_host(&h)==hosts[i].known;
        free(h.path); h.path=NULL;
    }
    text_encode(&t,"\xe4\xb8\x80 b&"); text_escape(&t,"<a'\x01>");
    ok=ok && !strcmp(t.s,"%E4%B8%80%20b%26&lt;a&#39;\xef\xbf\xbd&gt;");
    free(t.s);
    return ok;
}
