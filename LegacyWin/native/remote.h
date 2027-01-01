#ifndef HAHASCALE_REMOTE_H
#define HAHASCALE_REMOTE_H
#include "core.h"
#include "classic.h"
#include "wire.h"
/* Settings that the user center or the command line asks for, as
 * Windows/client/src/remote.rs. This device decides, and the server only learns
 * what is in use. All of this runs on the window's thread. */
void remote_attach(const char *account); /* before its tunnel opens */
void remote_fresh(void); /* a new connection may reach another server */
void remote_sync(void);  /* after each list of the devices */
void remote_tick(void);  /* while connected */
void remote_use(void);   /* the tunnel follows the saved settings */
/* Changes one setting and answers when it has taken effect, error NULL then.
 * One at a time: 0 when another change is under way. */
typedef void (*Applied)(const char *error);
int remote_apply(const char *name,const cJSON *value,Applied done);
cJSON *remote_used(void); /* every setting this device supports */
cJSON *remote_open(void); /* requests that wait for an answer here */
int remote_answer(const char *name,int yes);
int remote_idle(void);
/* `serve` and `drive`, see offer.h. With "hold", not saved. An error, or NULL. */
cJSON *remote_offers(int drive);
const char *remote_offer(const cJSON *request);
int remote_adds(const char *name,const cJSON *list,char *out,int size); /* lines: what a request would open */
int remote_attached(void);
void remote_put_back(int when,const char *port,const cJSON *before);
/* A command of lock_act. Answers on a later tick and owns nothing. 0: busy. */
int remote_lock(cJSON *request,void (*done)(const cJSON *reply));
const char *remote_offline(void);

/* session.c */
const ClassicSnapshot *core_net(void);
const char *core_binding(void); /* account/device, empty until known */
const char *core_phase(void);   /* "on" only while the tunnel works */
int core_slot(const char *ip);
int core_settled(void);
int core_sharing(void);
int core_chosen(char ip[16]);   /* the exit chosen here */
int core_keep(const char *ip);  /* an exit that may be away: 0 when unknown */
int core_adapter(int on,int keep); /* 0: not now */
int core_connect(int on);
DO(core_sign_out);
/* Keeps the current sign-in for later and leaves it. 0: it could not be kept. */
int core_put_aside(char account[25]);
int core_resume(const char *account); /* a kept one, once nothing is signed in */
cJSON *core_accounts(void); /* [{id,name,current}] */
int core_drop_account(const char *account,WireLogin *login); /* its sign-in, still to be ended on the server */
#endif
