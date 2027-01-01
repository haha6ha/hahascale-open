#ifndef HAHASCALE_LAN_H
#define HAHASCALE_LAN_H
#include <stdint.h>
/* Subnets of the own devices, and what "shields up" refuses. As
 * Native/Runtime/src/subnet.rs and shields.rs. Runs on the network worker;
 * only the functions about a Net may be called from anywhere. */
enum { LAN_PORT=39993, LAN_LARGEST=1252, LAN_SHARED=16, LAN_USED=64 };
typedef struct { uint32_t net; int bits; } Net; /* host order */
typedef struct { Net net; int slot; } LanVia;
int net_parse(const char *text,Net *net); /* a private network, 1 valid */
void net_text(char out[20],Net net);
int net_has(Net net,uint32_t ip);

void lan_begin(int self);
void lan_end(void);
/* While up, nothing is shared and nobody may start a connection to here. */
void lan_rules(int shields,const Net *shared,int shared_count,const LanVia *via,int via_count);
int lan_sharing(void);
void lan_note(const unsigned char *p,int n); /* every packet that leaves to another device */
int lan_open(const unsigned char *p,int n);  /* whether one that came may pass */
/* A packet of this computer for a private address: 1 when it is settled here. */
int lan_leave(unsigned char *p,int n,int (*own)(int slot));
/* What came on LAN_PORT from an own device. */
void lan_arrive(int slot,const unsigned char *p,int n);
void lan_reply(int slot,const unsigned char *p,int n); /* of the provider */
int lan_selftest(void);
/* Of classic.c and network.c. */
void classic_send(const unsigned char *p,int n);
void network_deliver(const unsigned char *p,int n);
#endif
