/* This upstream never sends to the internet. Reflect the synthetic UDP
 * payload into the same authenticated WSS lease for the integration run. */
#ifndef CLASSIC_LOOPBACK_TEST
#error Test only
#endif
#include "provider.h"
#include "provider_tcp.h"
#include "exit_host.h"
#include "packets.h"
#include <string.h>
static int active;
int provider_begin(void){active=1;return 1;}
void provider_close(void){active=0;}
void provider_drop(int peer){(void)peer;}
int provider_tick(void){provider_tcp_tick();return active;}
/* Only `serve` uses the real TCP here. */
int provider_open(const unsigned char *p){(void)p;return 0;}
int provider_private(const unsigned char *p){(void)p;return 1;}
void provider_reply(int peer,const unsigned char *p,int n){(void)peer;(void)p;(void)n;}
int provider_selftest(void){return !active;}
static int sharing;
int provider_lan(const Net *nets,int count){(void)nets;sharing=count>0;return 1;}
static int reflect(const unsigned char *p,int n,unsigned char *reply){
    memcpy(reply,p,n);
    memcpy(reply+12,p+16,4);memcpy(reply+16,p+12,4);
    memcpy(reply+20,p+22,2);memcpy(reply+22,p+20,2);
    /* Swapping the endpoint words leaves both ones-complement sums intact. */
    return packet_lan(reply,n);
}
int provider_send(int peer,const unsigned char *p,int n){
    unsigned char reply[HS_IP_MTU];
    if(!active || n>HS_IP_MTU || !packet_valid(p,n,peer,1) || p[9]!=17 || !reflect(p,n,reply))return 0;
    exit_host_reply(peer,reply,n);
    return 1;
}
int provider_lan_send(int peer,const unsigned char *p,int n){
    unsigned char reply[HS_IP_MTU];
    if(!sharing || p[9]!=17 || !reflect(p,n,reply))return 0;
    lan_reply(peer,reply,n);
    return 1;
}
