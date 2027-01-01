#ifndef HS_NETWORK_H
#define HS_NETWORK_H
#include "classic.h"
#include "exit_client.h"
/* Owned by one authenticated login and its pinned local device. */
typedef struct {
    int providing;
    ExitSelection selected;
} NetworkResume;
void network_begin(ClassicSnapshot *s,const char *id,unsigned long server,const NetworkResume *resume);
void network_refresh(void);
void network_command(int action,int slot,const char *id);
void network_restore(const ExitSelection *exit);
void network_probe(int slot); /* see exit_client_answered */
void network_end(NetworkResume *resume);
void network_deliver(const unsigned char *p,int n);
void network_tick(void);
void network_inbound(const unsigned char *p,int n);
int network_envelope(const unsigned char *p,int n);
int network_selftest(void);
#endif
