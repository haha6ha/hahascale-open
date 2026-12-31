#ifndef HAHASCALE_EXIT_HOST_H
#define HAHASCALE_EXIT_HOST_H
#include "classic.h"

/* One network worker, authenticated relay only. The caller explicitly enables
 * this mode, refreshes the directory at start and every 10 seconds, and
 * stops it on sign-out, loss of the tunnel or a failed refresh. */
int exit_host_open(int self,const char *selfId);
int exit_host_refresh(const ClassicDevice *rows,int count);
void exit_host_close(void);
void exit_host_tick(void);
int exit_host_count(void);
void exit_host_receive(const unsigned char *frame,int len);
void exit_host_reply(int slot,const unsigned char *packet,int len);
int exit_host_selftest(void);
#endif
