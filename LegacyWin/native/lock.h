#ifndef HAHASCALE_LOCK_H
#define HAHASCALE_LOCK_H
#include "cJSON.h"
/* The lock of the account, as Native/Serve/src/lock.rs: devices accept only
 * devices that a signing device signed. Network worker only. */
enum { LOCK_DEVICES=2048, LOCK_WAITING=16 };
typedef struct { char id[25],key[65],name[101],ip[46]; } LockDevice;
/* 0 when the saved lock is damaged: nothing can be trusted then. */
int lock_begin(const char *account);
void lock_end(void);
/* Asks the server. 0 when it did not answer or its records do not fit. */
int lock_refresh(const char *self);
int lock_on(void);
/* Each signed device as id(12) key(32), or -1 without a lock. Free *out. */
int lock_signed(unsigned char **out);
/* What a signing device should ask about. */
int lock_waiting(LockDevice *out,int limit);
/* A command of "hahascale lock": its status, or "error" as {"zh","en"}. */
cJSON *lock_act(const cJSON *request,const char *self,const char *key);
int lock_selftest(void);
#endif
