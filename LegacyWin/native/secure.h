#ifndef HAHASCALE_SECURE_H
#define HAHASCALE_SECURE_H
#include <stdint.h>
#include "wg.h"
/* End-to-end protection between two devices, as Native/src/secure.rs. The
 * controller distributes public keys and rules, never a private or session key.
 * The caller holds one lock around every call. */
enum { SECURE_HEAD=4, SECURE_FRAME_MAX=SECURE_HEAD+WG_MESSAGE_MAX, SECURE_CODE_MAX=48 };
typedef struct Secure Secure;
/* A relay frame. Only data (secure_data) may take a direct path instead,
 * without its first SECURE_HEAD bytes. */
typedef void (*SecureSend)(void *context,int slot,const unsigned char *frame,int n);

Secure *secure_new(int local,const unsigned char secret[32]);
void secure_free(Secure *s);
int secure_know(Secure *s,const unsigned char id[12],const unsigned char key[32]);
/* A first key to save. Repeat until 0. */
int secure_learned(Secure *s,unsigned char id[12],unsigned char key[32]);
void secure_control(Secure *s,const unsigned char *p,int n,uint64_t now);
int secure_ready(const Secure *s,int slot);
int secure_refused(const Secure *s,int slot);
/* Only devices that the lock of the account signed, each id(12) then key(32).
 * count -1: there is no lock. 0 when it could not be kept: then nobody passes. */
int secure_lock(Secure *s,const unsigned char *devices,int count,uint64_t now);
int secure_unsigned(const Secure *s,int slot);
void secure_trust(Secure *s,int slot,uint64_t now);
int secure_code(const Secure *s,int slot,char out[SECURE_CODE_MAX]);
int secure_data(const unsigned char *frame);
/* mesh: a packet for the device itself, which may open a way for its answers. */
int secure_seal(Secure *s,int slot,const unsigned char *packet,int n,int mesh,
                unsigned char frame[SECURE_FRAME_MAX],uint64_t now);
/* The permitted packet of this peer, or 0. message starts after SECURE_HEAD. */
int secure_open(Secure *s,int slot,const unsigned char *message,int n,unsigned char packet[SECURE_FRAME_MAX],
                SecureSend send,void *context,uint64_t now);
void secure_tick(Secure *s,SecureSend send,void *context,uint64_t now);
/* The sender of a relay frame, or 0. */
int secure_relayed(const unsigned char *frame,int n);
int secure_selftest(void);
#endif
