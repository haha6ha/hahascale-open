#ifndef HAHASCALE_PIPE_H
#define HAHASCALE_PIPE_H
#include <windows.h>
/* The pipe between the program and its command, for one Windows user. Every
 * operation ends within ms. */
enum { PIPE_LATE=-2, PIPE_BROKEN=-1 };
HANDLE pipe_serve(int first); /* NULL: this name is taken, or no more instances */
int pipe_accept(HANDLE pipe);
HANDLE pipe_connect(void);    /* only to a program of the same user. NULL: none */
int pipe_read(HANDLE pipe,char *to,int size,DWORD ms); /* bytes, or one of the above */
int pipe_write(HANDLE pipe,const char *data,int n,DWORD ms);
#endif
