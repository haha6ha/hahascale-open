#ifndef HAHASCALE_CORE_H
#define HAHASCALE_CORE_H
#include "app.h"
/* Requests to the server and to the tunnel. All are called on the window's
 * thread and answer there, see session.c. */
typedef struct {
    int ok,expired;
    cJSON *data;
    const char *error; /* readable, never empty after a failure */
} Reply;
/* Runs f(p) on the window's thread, from any other one. */
void win_post(void (*f)(void*),void *p);
void core_start(void); /* restores the last sign-in, once the window exists */
void core_stop(void);  /* before the process ends */
/* Body is taken over, NULL sends GET. A late reply that belongs to another
 * sign-in is dropped; `here` tells whether the page is still the same. */
typedef void (*Done)(Reply *r,int here,const char *s,int n);
void api_call(const char *path,cJSON *body,Done done,const char *s,int n);
/* Reads for this page, with the usual notices when it fails. */
void api_read(const char *path,void (*display)(cJSON *data),void (*failed)(void));
/* Saves a change, then acts when it was confirmed. */
void api_save(const char *path,cJSON *body,Act saved);
void core_trust(const char *ip);
void core_ping(const char *ip,const Device *share,int count,unsigned id); /* share: of another account, or NULL */
void core_stop_ping(void);
void core_login(const char *user,const char *password,const char *invite); /* invite NULL: sign in */
void core_browser_login(void);
void core_cancel_login(void);
void core_direct(DirectShare mode);
void core_exit(int peer,int keep); /* -1 none, 0 share, otherwise a device */
void core_search_exits(void);
#endif
