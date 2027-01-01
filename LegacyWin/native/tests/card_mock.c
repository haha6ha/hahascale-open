/* In-process packet queue only. This translation unit is never linked into a release. */
#ifndef CLASSIC_LOOPBACK_TEST
#error Requires isolated HTTPS fixture
#endif
#include <windows.h>
#include <string.h>
#include "tap.h"
static volatile LONG lockWord;
static void lock(void){while(InterlockedCompareExchange(&lockWord,1,0))Sleep(1);}
static void unlock(void){InterlockedExchange(&lockWord,0);}
static int open, route, sender, head, tail;
static unsigned char card[TAP_PACKET_MAX],in[32][1280];
static int sizes[32];
int mock_post(const unsigned char *p,int n){
    lock();
    int ok=open && !sender && n>0 && n<=TAP_PACKET_MAX;
    if(ok){memcpy(card,p,n);sender=n;}
    unlock();
    return ok;
}
int mock_take(unsigned char *p){
    lock();
    int n=head==tail?0:sizes[head];
    if(n){memcpy(p,in[head],n);head=(head+1)%32;}
    unlock();
    return n;
}
int tap_open(int self){
    lock();
    open=self>0 && self<65534;
    sender=route=head=tail=0;
    unlock();
    return open;
}
void tap_close(void){lock();open=route=head=tail=sender=0;unlock();}
int tap_read(unsigned char p[TAP_PACKET_MAX]){
    lock();int n=sender;
    if(n){memcpy(p,card,n);sender=0;}
    unlock();
    return n;
}
int tap_write(const unsigned char *p,int n){
    lock();
    int ok=open && n>0 && n<=1280 && (tail+1)%32!=head;
    if(ok){memcpy(in[tail],p,n);sizes[tail]=n;tail=(tail+1)%32;}
    unlock();
    return ok;
}
int tap_exit(int enabled,unsigned long address){
    if(!open || (enabled && address!=0x0100007fUL))return 0;
    route=enabled;
    return 1;
}
int tap_nets(const unsigned long *nets,const unsigned long *masks,int count){(void)nets;(void)masks;return open || !count;}
int tap_check(void){return open;}
int tap_error(void){return TAP_OK;}
int tap_selftest(void){return 1;}
const wchar_t *tap_help(int error,int chinese){(void)error;(void)chinese;return L"mock card";}
