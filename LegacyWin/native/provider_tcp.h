#ifndef HAHASCALE_PROVIDER_TCP_H
#define HAHASCALE_PROVIDER_TCP_H

/* Single network worker. Call only after validating the authenticated
 * ExitWire peer, lease and policy. Drop the slot before replacing a grant.
 * Input is a complete inner IPv4 datagram. 1 handled, 0 invalid/dropped. */
int provider_tcp_send(int slot,const unsigned char *ipv4,int len);
void provider_tcp_tick(void);
void provider_tcp_drop(int slot);
void provider_tcp_sweep(int lan); /* ends those to private or to public addresses */
int provider_tcp_selftest(void);

/* Ports of this device that `serve` and `drive` offer to the own devices. A
 * connection to one goes to a listener on 127.0.0.1, which asks provider_who
 * and so refuses every other program of this computer. Also without the exit.
 * A change ends the connections to ports that are gone. */
enum { DOORS=33 };
void provider_doors(int self,const unsigned short *ports,int count,unsigned short listener);
int provider_serving(void);
int provider_door(const unsigned char *ipv4); /* whether a TCP packet is for one */
int provider_door_send(int slot,const unsigned char *ipv4,int len);
int provider_who(unsigned short source,int *slot,int *port); /* any thread */
void classic_send(const unsigned char *p,int n);

/* Implemented by the authorization layer. Recheck permission before replies. */
void provider_reply(int slot,const unsigned char *ip,int len);
int provider_private(const unsigned char *addr);
int provider_open(const unsigned char *addr);
#endif
