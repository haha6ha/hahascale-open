#ifndef HAHASCALE_CLASSIC_H
#define HAHASCALE_CLASSIC_H
#include <windows.h>
#include <stdint.h>
#include "release.h"
#include "lan.h"
#include "lock.h"
#include "provider_tcp.h"
#define CLASSIC_MAX 256
typedef struct ClassicDevice {
    int slot; /* 10.203.(slot >> 8).(slot & 255) */
    int online, shared, direct, fallback;
    int probing, sent; /* the way of the last data: -1 unknown, 0 relay, 1 direct */
    int changed; /* its key is not the known one */
    char code[48]; /* safety code, empty without a key */
    int exitNode, exitOffered, favorite;
    WCHAR name[129];
    WCHAR owner[25],hostname[257],ipv6[46];
    char id[25]; /* stable tunnel identity, independent of display name and address */
    char share[25]; /* the grant of a shared exit that is online */
    uint64_t version, until;
} ClassicDevice;
/* Identity only. Never retain a token, a grant cache or a flow across tunnels. */
typedef struct {
    int slot, shared;
    char id[25], share[25];
    uint64_t version, until;
} ExitSelection;
enum { HS_OFF, HS_LOGIN, HS_ON, HS_STOPPING, HS_RETRY };
enum { HS_DIRECT_SAVED=-1, HS_DIRECT_OFF, HS_DIRECT_ONCE, HS_DIRECT_ALWAYS };
enum { HS_OK, HS_ERROR_TLS, HS_ERROR_LOGIN, HS_ERROR_NETWORK, HS_ERROR_DEVICE,
       HS_ERROR_PORT, HS_ERROR_TIMEOUT, HS_NO_ACCESS, HS_ERROR_SETUP, HS_ERROR_PREFS,
       HS_ERROR_NETCARD, HS_ERROR_EXIT, HS_ERROR_PROVIDER, HS_ERROR_DURATION, HS_ERROR_FAVORITE, HS_ERROR_LOCK };
enum { CARD_START=1, CARD_STOP, EXIT_SEARCH, EXIT_CONNECT, EXIT_STOP, HOST_START, HOST_STOP,
       CARD_ALWAYS, CARD_FORGET, EXIT_SWITCH, EXIT_RESTORE, TRUST_DEVICE };
/* What this device offers to others and takes from them. */
typedef struct {
    int shields,names,routes,posture,count;
    Net nets[LAN_SHARED];
    int doorCount;
    unsigned short doors[DOORS],listener; /* of `serve` and `drive` */
} ClassicNet;
typedef struct {
    int state, error, self, count;
    WCHAR browserCode[10]; /* public portion only */
    int retrySeconds, directMode, updateSerial;
    int loginDays, durationBusy, refreshing;
    int adapter, adapterAlways, adapterSaveError, adapterError, networkBusy, exitPeer, exitState, routed, searching;
    int providing, providerWaiting, exitUsers;
    ExitSelection selection; /* of the exit in use or awaited */
    WCHAR account[129];
    ClassicRelease update;
    int pingPeer, pingMs; /* -1 none, -2 pending, -3 timed out, >=0 RTT */
    int pingActive, pingSent, pingReceived, pingLimit; /* zero limit = continuous */
    int pingMin, pingMax;
    ULONGLONG pingTotalMs;
    Net netShared[LAN_SHARED],netWays[LAN_USED]; /* approved, and used through others */
    int netSharedCount,netWayCount,netRefused,netFailed;
    int lockOn,lockDamaged,waitingCount;
    LockDevice waiting[LOCK_WAITING]; /* this device may sign these */
    int udpPeer, udpPort, localPort; /* udpPort==0 disabled, peer==0 host */
#ifdef CLASSIC_LOOPBACK_TEST
    int fixturePaths[16]; /* includes unlisted recipients in the local controller fixture */
#endif
    ClassicDevice devices[CLASSIC_MAX];
} ClassicSnapshot;
/* Call on GUI thread. All network operations run in a dedicated worker. */
void classic_snapshot(ClassicSnapshot *out); /* poll at 250-500ms */
int classic_browser_login(int sharedDirect);
/* The tunnel of the sign-in that wire_account() names. It is neither begun nor
 * ended here, and nothing is retried or remembered. */
int classic_connect(int direct);
int classic_restore(const ExitSelection *exit); /* wait for exactly this exit */
enum { PING_OWN, PING_EXIT, PING_DIRECT };
int classic_probe(int peer,int count,int how);
int classic_login(const WCHAR *user, const WCHAR *password, int sharedDirect);
int classic_retry_seconds(void); /* 0 disables retry */
int classic_set_retry(int seconds); /* only while signed out */
int classic_set_direct(int mode); /* while online only */
extern const int classic_durations[9];
int classic_set_duration(int days); /* current sign-in only */
int classic_reload(const ClassicDevice *toggleFavorite); /* NULL refreshes only */
int classic_network(int action,const ClassicDevice *peer); /* UI requests only, never implicitly changes routes */
void classic_set_net(const ClassicNet *set); /* at any time */
/* One command of lock_act. The answer is JSON text for the caller to free. */
int classic_lock(const char *request);
char *classic_lock_answer(void); /* NULL while it is not there */
void classic_logout(void); /* asynchronous, cancel and release login/connection */
int classic_ping(int peer); /* same account only */
int classic_ping_series(int peer,int count);
void classic_stop_ping(void);
int classic_udp(int peer, int port, int localPort); /* peer 0 = host; port 0 = stop */
void classic_shutdown(void); /* on window exit */
int classic_selftest(void); /* 1 means pass */
#endif
