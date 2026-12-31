/* The C side of secure_interop. Hex lines on stdin and stdout, no network. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../secure.h"
static uint64_t clock_ms(void) {
    static DWORD last; static uint64_t high;
    DWORD now=GetTickCount();
    if (now<last) high+=1ULL<<32;
    last=now;
    return high+now+1;
}
static void show(char kind,const unsigned char *p,int n) {
    printf("%c ",kind);
    for (int i=0;i<n;i++) printf("%02x",p[i]);
    putchar('\n');
}
static void sent(void *unused,int slot,const unsigned char *frame,int n) { (void)unused;(void)slot; show('F',frame,n); }
int main(void) {
    static char line[8192];
    unsigned char data[2048],out[SECURE_FRAME_MAX],secret[32];
    if (!secure_selftest()) { puts("self-test failed"); return 1; }
    memset(secret,1,32);
    Secure *s=secure_new(1,secret);
    while (s && fgets(line,sizeof(line),stdin)) {
        char *hex=strchr(line,' ');
        int n=0,slot=atoi(line+1);
        unsigned value;
        if (hex) for (hex++;n<2048 && sscanf(hex+2*n,"%2x",&value)==1;n++) data[n]=(unsigned char)value;
        uint64_t now=clock_ms();
        if (*line=='G') secure_control(s,data,n,now);
        if (*line=='T') secure_tick(s,sent,NULL,now);
        if (*line=='O' && (n=secure_seal(s,slot,data,n,1,out,now))) show('F',out,n);
        if (*line=='X' && (n=secure_seal(s,slot,data,n,0,out,now))) show('F',out,n);
        if (*line=='C') { char code[SECURE_CODE_MAX]; if (secure_code(s,slot,code)) printf("C %s\n",code); }
        if (*line=='R' && (slot=secure_relayed(data,n)) &&
            (n=secure_open(s,slot,data+SECURE_HEAD,n-SECURE_HEAD,out,sent,NULL,now))) show('P',out,n);
        puts("."); fflush(stdout);
    }
    secure_free(s);
    return 0;
}
