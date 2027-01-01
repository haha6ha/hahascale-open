/* Dedicated TAP mode. Single network worker, one authenticated identity.
 * The UI can request an adapter, but the controller never acquires one
 * without explicit approval. TAP can resume from per-account consent or an
 * exit selected during this authenticated login. Never persist an exit. */
#include <windows.h>
#include <string.h>
#include "network.h"
#include "tap.h"
#include "packets.h"
#include "exit_client.h"
#include "exit_host.h"
#include "provider.h"
#include "direct.h"
#include "wire.h"
typedef unsigned char Byte;
static ClassicSnapshot *current;
static unsigned long control;
static int looking;
static DWORD lastCheck,lastOffers;
static Byte outbound[TAP_PACKET_MAX];

static int word(const Byte *p){return 256*p[0]+p[1];}
static const ClassicDevice *device(int slot){
    for(int i=0;i<current->count;i++)
        if(current->devices[i].slot==slot && current->devices[i].online)return &current->devices[i];
    return NULL;
}
static void update_lease(void){
    exit_client_selected(&current->selection);
    current->exitPeer=exit_client_target();
    current->exitState=exit_client_state();
}
static void report(void){
    update_lease();
    lastOffers=GetTickCount();
    current->searching=looking && exit_client_searching();
    for(int i=0;i<current->count;i++){
        ClassicDevice *d=&current->devices[i];
        d->exitOffered=looking && d->online && exit_client_offered(d->slot,d->id);
    }
}
static void close_card(int fault){
    if(current->adapter)tap_close();
    if(tap_error()==TAP_CLEANUP)fault=TAP_CLEANUP;
    current->adapter=current->routed=looking=0;
    current->adapterError=fault;
    if(fault)current->error=HS_ERROR_NETCARD;
    direct_suspend(fault==TAP_CLEANUP);
    exit_client_close();
    report();
}
static char selfId[25];
static void stop_host(int fault){
    exit_host_close();
    current->providing=current->providerWaiting=current->exitUsers=0;
    if(fault)current->error=HS_ERROR_PROVIDER;
}
static void pause_host(void){
    exit_host_close();
    current->providerWaiting=1;
    current->exitUsers=0;
}
static void start_host(void){
    if(!exit_host_open(current->self,selfId) || !exit_host_refresh(current->devices,current->count) ||
       classic_cancelled() || !provider_begin()){pause_host();return;}
    current->providerWaiting=0;
}
void network_begin(ClassicSnapshot *s,const char *id,unsigned long server,const NetworkResume *resume){
    current=s;
    control=server;
    looking=0;
    memcpy(selfId,id,sizeof(selfId));
    if(resume->providing)network_command(HOST_START,0,NULL);
    if(((!resume->providing && resume->selected.slot) ||
        (s->adapterAlways && !s->adapterSaveError)) && !classic_cancelled()){
        network_command(CARD_START,0,NULL);
        if(!current->adapter || resume->providing || !resume->selected.slot)return;
        if(!exit_client_open(current->self,selfId)){close_card(TAP_IO);return;}
        looking=1;
        exit_client_restore(&resume->selected);
        network_refresh();
    }
}
void network_end(NetworkResume *resume){
    if(current){
        resume->providing=current->providing;
        exit_client_remember(&resume->selected);
        stop_host(0);close_card(0);
    }
    current=NULL;control=0;
    SecureZeroMemory(selfId,sizeof(selfId));
    SecureZeroMemory(outbound,sizeof(outbound));
}
void network_refresh(void){
    if(current && current->providing){
        if(current->providerWaiting)start_host();
        else if(!exit_host_refresh(current->devices,current->count))pause_host();
    }
    if(looking){
        exit_client_refresh(current->devices,current->count);
        report();
    }
}
static int stop_exit(void){
    exit_client_select(0,NULL);
    if(current->routed && !tap_exit(0,0)){
        close_card(TAP_CLEANUP);
        return 0;
    }
    current->routed=0;
    direct_suspend(0);
    report();
    return 1;
}
void network_command(int action,int slot,const char *id){
    if(!current || classic_cancelled())return;
    current->error=HS_OK;
    current->adapterError=TAP_OK;
    if(action==HOST_STOP){stop_host(0);return;}
    if(action==HOST_START && !current->providing && !current->routed && !current->exitPeer){
        looking=0;
        exit_client_close();report();
        current->providing=1;
        start_host();
        return;
    }
    if(action==CARD_STOP){close_card(0);return;}
    if(action==CARD_START && !current->adapter && !current->udpPort){
        if(!tap_open(current->self)){
            current->adapterError=tap_error();
            current->error=HS_ERROR_NETCARD;
            return;
        }
        current->adapter=1;
        lastCheck=GetTickCount();
        return;
    }
    /* Looking for exits changes nothing here and needs no adapter. */
    if(action==EXIT_SEARCH){
        if(!looking && !exit_client_open(current->self,selfId)){current->error=HS_ERROR_EXIT;return;}
        looking=1;
        network_refresh();
        exit_client_discover();
        report();
        return;
    }
    if(!current->adapter){current->error=HS_ERROR_NETCARD;return;}
    if(current->providing){current->error=HS_ERROR_EXIT;return;}
    if(action==EXIT_STOP){stop_exit();return;}
    if((current->exitPeer || current->routed) && action!=EXIT_SWITCH){current->error=HS_ERROR_EXIT;return;}
    if((action==EXIT_CONNECT || action==EXIT_SWITCH) && looking){
        const ClassicDevice *d=device(slot);
        if(!d || slot==current->self || strcmp(id,d->id) || (d->shared && !d->exitNode) ||
           !exit_client_offered(slot,id) || !exit_client_select(slot,id))current->error=HS_NO_ACCESS;
    }else current->error=HS_ERROR_EXIT;
    report();
}
/* Routes that are in use stay, without any traffic until the exit answers. */
void network_restore(const ExitSelection *exit){
    if(!current || !current->adapter || current->providing)return;
    if(!looking && !exit_client_open(current->self,selfId))return;
    looking=1;
    exit_client_select(0,NULL);
    exit_client_restore(exit);
    network_refresh();
}
void network_probe(int slot){
    if(!current)return;
    if(!looking){
        if(!exit_client_open(current->self,selfId))return;
        looking=1;
        network_refresh();
    }
    exit_client_probe(slot);
}
void network_deliver(const Byte *p,int n){
    if(current->adapter && tap_write(p,n)<0)close_card(TAP_IO);
}
void network_inbound(const Byte *p,int n){
    if(!current || !current->adapter || n>1280 || !packet_valid(p,n,current->self,0))return;
    Byte copy[1280];
    memcpy(copy,p,n);
    if(packet_mss(copy,n))network_deliver(copy,n);
}
int network_envelope(const Byte *p,int n){
    if(n<28 || p[9]!=17 || (word(p+20)!=48373 && word(p+22)!=48373))return 0;
    if(current && current->providing && !current->providerWaiting)exit_host_receive(p,n);
    if(looking && current){
        Byte result[EXIT_CLIENT_MTU];
        int len=exit_client_receive(p,n,result);
        if(len>0 && len<=EXIT_CLIENT_MTU && current->adapter && current->routed && exit_client_state()==LEASE_READY)
            network_inbound(result,len);
    }
    return 1;
}
static int own(int slot){
    const ClassicDevice *d=device(slot);
    return d && !d->shared;
}
static void local_packet(Byte *p,int n){
    if(lan_leave(p,n,own))return;
    if(!packet_valid(p,n,current->self,1))return;
    int internal=word(p+16)==0x0acb;
    if(internal){
        const ClassicDevice *peer=device(word(p+18));
        /* Shared service replies can target an unlisted recipient. They
         * remain subject to the relay's directional ACL or a scoped grant. */
        if(p[9]==1 && (!peer || peer->shared))return;
    }else if(!current->routed || exit_client_state()!=LEASE_READY || !memcmp(p+16,&control,4))return;
    if(n>HS_IP_MTU){
        Byte feedback[56];
        if(packet_too_big(feedback,p,n,current->self))network_deliver(feedback,56);
        return;
    }
    if(!packet_mss(p,n))return;
    if(internal)classic_send(p,n);
    else exit_client_send(p,n);
}
void network_tick(void){
    if(!current || classic_cancelled())return;
    if(current->providing && !current->providerWaiting){
        exit_host_tick();
        if(!provider_tick())pause_host();
        else current->exitUsers=exit_host_count();
    }else if(lan_sharing())provider_tick();
    else if(provider_serving())provider_tcp_tick();
    DWORD now=GetTickCount();
    if(looking && !current->adapter){
        exit_client_tick();
        if(now-lastOffers>=300)report();
    }
    if(!current->adapter)return;
    if(now-lastCheck>=1000){
        lastCheck=now;
        if(!tap_check()){close_card(tap_error()?tap_error():TAP_IO);return;}
    }
    if(looking){
        exit_client_tick();
        /* Recheck the selected lease on every turn, but only rebuild the
         * device list at the UI refresh rate. Selection revalidates the offer. */
        if(now-lastOffers>=300)report();
        else update_lease();
        /* A failed or expired lease never removes active routes. Only an
         * explicit Stop, adapter failure or tunnel teardown may restore them. */
        if(!current->routed && current->exitPeer && current->exitState==LEASE_READY){
            direct_suspend(1);
            if(!tap_exit(1,control)){
                int fault=tap_error();
                exit_client_select(0,NULL);
                if(fault==TAP_CLEANUP){close_card(fault);return;}
                current->error=HS_ERROR_NETCARD;
                current->adapterError=fault?fault:TAP_ROUTE;
                direct_suspend(0);
            }else current->routed=1;
            report();
        }
    }
    for(int i=0;i<64 && current->adapter && !classic_cancelled();i++){
        int n=tap_read(outbound);
        if(n<0){close_card(TAP_IO);break;}
        if(!n)break;
        local_packet(outbound,n);
    }
}
int network_selftest(void){
    return HS_IP_MTU==EXIT_CLIENT_MTU && HS_IP_MTU==TAP_EFFECTIVE_MTU &&
        tap_selftest() && packets_selftest() && exit_client_selftest() &&
        exit_host_selftest() && provider_selftest();
}
