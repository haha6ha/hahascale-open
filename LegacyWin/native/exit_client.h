#ifndef HAHASCALE_EXIT_CLIENT_H
#define HAHASCALE_EXIT_CLIENT_H
#include "classic.h"
#include <stdint.h>

/* One authenticated tunnel and one network worker. The caller owns the TAP,
 * route policy, and the decision to discover or select a device. */
enum { LEASE_NONE, LEASE_WAIT, LEASE_READY, LEASE_PAUSED, LEASE_FAILED, LEASE_RECHECK };
void exit_client_remember(ExitSelection *selection);
void exit_client_restore(const ExitSelection *selection);
#define EXIT_CLIENT_MTU 1280
int exit_client_open(int self, const char *selfId);
void exit_client_close(void);
int exit_client_refresh(const ClassicDevice *rows, int count);
void exit_client_discover(void);
/* Asks one device. Answered: its offer is newer than the question. */
void exit_client_probe(int peer);
int exit_client_answered(int peer);
void exit_client_selected(ExitSelection *selection);
int exit_client_grant(int peer, ExitSelection *grant);
int exit_client_searching(void);
int exit_client_offered(int peer, const char *id);
int exit_client_select(int peer, const char *id); /* 0 explicitly deselects */
int exit_client_target(void);
int exit_client_state(void);
void exit_client_tick(void);

/* Pass only traffic received through the authenticated WSS. Return -1 for a
 * non-exit packet, 0 to consume/drop, or the number of bytes written to out.
 * out must hold EXIT_CLIENT_MTU bytes. Never forward a rejected packet. */
int exit_client_receive(const unsigned char *frame, int len, unsigned char *out);
/* Send an inner packet from TAP only on an authorized, acknowledged lease.
 * A return of 0 means drop. Never fall back to another peer or a local route. */
int exit_client_send(const unsigned char *inner, int len);
int exit_client_selftest(void);
#endif
