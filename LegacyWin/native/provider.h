#ifndef HS_PROVIDER_H
#define HS_PROVIDER_H
#include "lan.h"
/* Foreground exit, activated only by user's explicit confirmation. */
int provider_begin(void);
int provider_public(const unsigned char *address);
int provider_send(int slot,const unsigned char *p,int n);
/* The private networks that own devices may reach through this computer, also
 * without the exit. A change closes their connections. 0 when it failed. */
int provider_lan(const Net *nets,int count);
int provider_lan_send(int slot,const unsigned char *p,int n);
int provider_open(const unsigned char *address); /* public or shared */
void provider_reply(int slot,const unsigned char *p,int n);
void provider_drop(int slot);
void provider_close(void);
int provider_tick(void);
int provider_selftest(void);
#endif
