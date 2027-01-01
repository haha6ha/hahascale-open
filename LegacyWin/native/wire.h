#ifndef HAHASCALE_WIRE_H
#define HAHASCALE_WIRE_H
#include "cJSON.h"
/* One relay socket for the network worker and separate HTTPS requests, which
 * any thread may start. wire_init and wire_free need all of them idle. */
int wire_init(void);
void wire_free(void);

/* ---- for the network worker, stopped by classic_cancelled ---- */
int wire_error(void);
cJSON *wire_api(const char *relative, const char *json);
void wire_bind(const char *id);
int wire_open(const char *token, unsigned long *server, unsigned long *lan);
void wire_close(void);
int wire_write(const unsigned char *packet, int n);
int wire_read(unsigned char packet[2049], int wait_ms);

/* ---- for every thread ---- */
/* A public file: of the web site, or of github.com, whose redirects are followed.
 * NULL when it cannot be had within ms. The caller frees it. progress hears the bytes so far. */
char *wire_get(const char *path,int github,int limit,unsigned ms,int *size,void (*progress)(int));
typedef struct {
    char account[25],username[100],token[44];
    long long until; /* Unix milliseconds, 0 for this run only */
    int admin;
} WireLogin;
enum { WIRE_OFFLINE=0, WIRE_TIMEOUT=-1, WIRE_INVALID=-2 };
typedef struct {
    int status;     /* of the answer, or one of the above */
    int ok;         /* 2xx with an object and no error */
    int renewed;    /* the server extended the sign-in */
    char error[400];/* of the server, not yet checked */
    cJSON *data;
} WireReply;
/* Body NULL is GET. `account` selects the sign-in that must still be current;
 * 0 only for the requests that begin one. */
void wire_call(WireReply *r,const char *path,const char *json,unsigned account);
cJSON *wire_public(const char *path); /* of the web site, without any account data */
/* The current sign-in. A new number for each one, 0 when there is none. */
unsigned wire_account(WireLogin *out);
unsigned wire_restore(const WireLogin *login);
/* Takes the user of a sign-in answer. 0 when it is not usable. */
unsigned wire_adopt(const cJSON *reply);
void wire_forget(void);
void wire_end(const WireLogin *login); /* signs out one that is not in use */
int wire_reach(int v6); /* ms to an encrypted connection with the server, -1 without */
int wire_expired(void);
void wire_language(int english);

int wire_selftest(void);
int classic_cancelled(void);
#ifdef CLASSIC_LOOPBACK_TEST
extern int classic_test_port;
#endif
#endif
