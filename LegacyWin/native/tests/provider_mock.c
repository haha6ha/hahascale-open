/* This upstream never sends to the internet. Reflect the synthetic UDP
 * payload into the same authenticated WSS lease for the integration run. */
#ifndef CLASSIC_LOOPBACK_TEST
#error Test only
#endif
#include "provider.h"
#include "exit_host.h"
#include "packets.h"
#include <string.h>
static int active;
int provider_begin(void){active=1;return 1;}
void provider_close(void){active=0;}
void provider_drop(int peer){(void)peer;}
int provider_tick(void){return active;}
int provider_selftest(void){return !active;}
int provider_send(int peer,const unsigned char *p,int n){
    if(!active || n>HS_IP_MTU || !packet_valid(p,n,peer,1) || p[9]!=17)return 0;
    unsigned char reply[HS_IP_MTU];
    memcpy(reply,p,n);
    memcpy(reply+12,p+16,4);memcpy(reply+16,p+12,4);
    memcpy(reply+20,p+22,2);memcpy(reply+22,p+20,2);
    /* Swapping the endpoint words leaves both ones-complement sums intact. */
    if(!packet_valid(reply,n,peer,0))return 0;
    exit_host_reply(peer,reply,n);
    return 1;
}
