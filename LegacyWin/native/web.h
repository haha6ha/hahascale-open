#ifndef HAHASCALE_WEB_H
#define HAHASCALE_WEB_H
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
/* The part of HTTP/1.1 that `serve` and `drive` share, one request per
 * connection, as Native/Serve/src/http.rs. All of it blocks. */
typedef struct { char *s; size_t n,size; } Text;
void text_add(Text *t,const char *s);
__attribute__((format(printf,2,3))) void text_form(Text *t,const char *f,...); /* up to 2000 bytes */
void text_encode(Text *t,const char *name); /* %XX */
void text_escape(Text *t,const char *s);    /* for HTML and XML */

enum { HEAD_LINES=200, WEB_PAUSE=300000 };
typedef struct {
    char *raw,*method,*target,*path; /* path: without the query */
    int count;
    char *name[HEAD_LINES],*value[HEAD_LINES];
} Head;
int head_parse(Head *h,char *raw); /* raw stays in use */
int head_read(SOCKET s,Head *h);   /* and nothing after it. 1: head_free later */
void head_free(Head *h);
const char *head_get(const Head *h,const char *name); /* or NULL */

typedef struct { SOCKET s; int chunked,first,end; uint64_t left; } Body;
int body_begin(Body *b,const Head *h,SOCKET s); /* 0: of an unknown form */
int body_read(Body *b,char *out,int n); /* 0 at its end, -1 when it breaks off */

int web_send(SOCKET s,const char *p,size_t n);
/* lines: "Name: value\r\n" each. The caller sends the body. */
int web_begin(SOCKET s,const char *status,const char *lines,uint64_t size);
int web_answer(SOCKET s,const char *status,const char *lines,const char *body);
int web_plain(SOCKET s,const char *status);
int web_known_host(const Head *h); /* not a name that somebody else controls */
void web_linger(SOCKET s); /* an unread body would cut off the answer */
void web_pause(SOCKET s,int ms);
int web_random(char out[33]);
int web_selftest(void);

/* folder.c, as Native/Serve/src/drive.rs. base is the path that leads to root. */
void folder_answer(SOCKET s,const Head *h,const char *root,const char *base,int web);
int folder_list(SOCKET s,const Head *h,const char *const *names,int count);
int folder_selftest(void);
#endif
