#ifndef HAHASCALE_SERVE_H
#define HAHASCALE_SERVE_H
#include "cJSON.h"
/* Answers the connections that the tunnel passes on for `serve` and `drive`
 * (provider_doors), as Native/Serve/src/serve.rs. See offer.h for the values. */
typedef struct { int slot; char ip[16],name[129]; } Person;
/* Takes copies. Returns the port of the listener, 0 when nothing can be served. */
unsigned short serve_use(const cJSON *serve,const cJSON *drive);
void serve_people(const Person *people,int count,const char *user);
int serve_selftest(void);
#endif
