#ifndef HS_PROVIDER_H
#define HS_PROVIDER_H
/* Foreground exit, activated only by user's explicit confirmation. */
int provider_begin(void);
int provider_public(const unsigned char *address);
int provider_send(int slot,const unsigned char *p,int n);
void provider_reply(int slot,const unsigned char *p,int n);
void provider_drop(int slot);
void provider_close(void);
int provider_tick(void);
int provider_selftest(void);
#endif
