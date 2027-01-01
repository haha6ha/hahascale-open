#ifndef HAHASCALE_CONSOLE_H
#define HAHASCALE_CONSOLE_H
#include "app.h"
/* Answers the hahascale command, see cli.c and Windows/client/src/console.rs. */
void console_listen(void);
enum { CONSOLE_PING=1<<30 }; /* in the number of its tests */
int console_pinged(unsigned id,const Ping *p); /* 1: this test belongs to a command */
#endif
