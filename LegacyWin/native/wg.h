#ifndef HAHASCALE_WG_H
#define HAHASCALE_WG_H
#include <stddef.h>
#include <stdint.h>
/* One WireGuard tunnel, compatible with the Rust core (boringtun). No preshared
 * key, no persistent keepalive, no cookies: the relay already authenticates both
 * devices. Not thread safe. Times are milliseconds of a clock that never steps back. */
enum { WG_OVERHEAD=32, WG_PACKET_MAX=1328, WG_MESSAGE_MAX=WG_PACKET_MAX+WG_OVERHEAD, WG_DATA=4 };
typedef struct Wg Wg;

int wg_random(unsigned char *out,size_t n);
int wg_public(unsigned char out[32],const unsigned char secret[32]);
void wg_hash(unsigned char out[32],const void *a,size_t an,const void *b,size_t bn,const void *c,size_t cn);

Wg *wg_new(const unsigned char secret[32],const unsigned char own[32],const unsigned char peer[32],
           uint32_t index,uint64_t now);
void wg_free(Wg *w);
/* Each of these writes at most one message (WG_MESSAGE_MAX) and returns its
 * length. A packet without a session waits, and its handshake is returned. */
int wg_seal(Wg *w,const unsigned char *packet,int n,unsigned char *out,uint64_t now);
int wg_waiting(Wg *w,unsigned char *out,uint64_t now); /* repeat until 0 after wg_open */
int wg_tick(Wg *w,unsigned char *out,uint64_t now);
/* -1 rejects the message. Otherwise the length of the IP packet, or 0. */
int wg_open(Wg *w,const unsigned char *message,int n,unsigned char *packet,
            unsigned char *reply,int *reply_len,uint64_t now);
int wg_selftest(void);
#endif
