#ifndef HAHASCALE_PROVIDER_TCP_H
#define HAHASCALE_PROVIDER_TCP_H

/* Single network worker. Call only after validating the authenticated
 * ExitWire peer, lease and policy. Drop the slot before replacing a grant.
 * Input is a complete inner IPv4 datagram. 1 handled, 0 invalid/dropped. */
int provider_tcp_send(int slot,const unsigned char *ipv4,int len);
void provider_tcp_tick(void);
void provider_tcp_drop(int slot);
void provider_tcp_close(void);
int provider_tcp_selftest(void);

/* Implemented by the authorization layer. Recheck permission before replies. */
void provider_reply(int slot,const unsigned char *ip,int len);
int provider_public(const unsigned char *addr);
#endif
