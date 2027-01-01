#ifndef HAHASCALE_NETS_H
#define HAHASCALE_NETS_H
#include "classic.h"
/* Shared networks and device names of one account, as Windows/client/src/
 * network.rs. Network worker only, after each refresh of the devices. */
void nets_begin(int self);
void nets_end(void);
void nets_sync(ClassicSnapshot *s,const ClassicNet *set,const char *self);
/* "label.haha.internal" in the form that every program understands, or 0. */
int nets_name(char out[80],const WCHAR *name);
int nets_selftest(void);
#endif
