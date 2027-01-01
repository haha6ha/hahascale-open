/* HDP1 for the single-threaded classic client. Only the authenticated WSS
 * may add peers or renew a lease. The keys of this path only prove that a
 * peer is reachable. Its data is protected end to end, see secure.h. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0501
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <string.h>
#include <mbedtls/gcm.h>
#include "direct.h"
#include "wg.h"

#define PEERS 64
#define PORTS 24
#define NAMES 1024
#define SEALED 19
#define SEALED_HEAD 7 /* magic, kind, sender */
#define FRAME_MAX (SEALED_HEAD+WG_MESSAGE_MAX)
#define EXIT_PORT 48373
#define LEASE_MS 12000
#define PROBE_MS 5000
#define ALIVE_MS 3600
#define OVERHEAD 33  /* 17-byte authenticated header + 16-byte GCM tag */

typedef unsigned char Byte;
typedef struct sockaddr_in Address;
typedef struct {
    int own, provider, all, count, tcpCount;
    uint16_t ports[PORTS], tcpPorts[PORTS];
} Scope;
typedef struct {
    Address addr;
    uint64_t next, until;
    Byte nonce[16];
    int pending;
    DWORD sent;
} Route;
typedef struct {
    int slot, verified, retrying;
    int own, name; /* both devices as the peer numbers them */
    Scope scope;
    uint64_t until, top, bits, probeUntil;
    uint32_t sent;
    DWORD asked, rtt; /* of the last answered probe */
    Byte keys[32];
    Route route[2];
} Peer;
static struct {
    int self, consent, port, loopback, paused;
    SOCKET sock;
    uint32_t server, lan;
    Address challenge;
    DWORD ticks;
    uint64_t now, seq, next, challengeUntil;
    Peer peers[PEERS];
    struct { uint16_t slot, own, name; } names[NAMES];
    int name_count;
} net;

/* XP has no GetTickCount64. Accumulate unsigned deltas, including rollover. */
static uint64_t clock_ms(void) {
    DWORD ticks = GetTickCount();
    net.now += (DWORD)(ticks - net.ticks);
    net.ticks = ticks;
    return net.now;
}
static int word(const Byte *p) { return (p[0] << 8) | p[1]; }
static void put(Byte *p, unsigned n) { p[0] = (Byte)(n >> 8); p[1] = (Byte)n; }
static int device(int n) { return n > 0 && n < 65534; }
static int local_ip(const Byte *a) {
    return (a[0] == 10 && a[1] != 203) || (a[0] == 172 && a[1] >= 16 && a[1] < 32)
        || (a[0] == 192 && a[1] == 168);
}
static int public_ip(const Byte *ip) {
    int a = ip[0], b = ip[1], c = ip[2];
    return a && a < 224 && a != 10 && a != 127 && !local_ip(ip) &&
        !(a == 169 && b == 254) && !(a == 100 && b >= 64 && b < 128) &&
        !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) &&
        !(a == 192 && ((b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99))) &&
        !(a == 203 && b == 0 && c == 113) &&
        !(a == 168 && b == 63 && c == 129 && ip[3] == 16);
}
static Address address(const Byte *ip, int port) {
    Address a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    memcpy(&a.sin_addr.s_addr, ip, 4);
    return a;
}
static int matches(const Address *a, const Address *b) {
    return a->sin_family == AF_INET && b->sin_family == AF_INET &&
        a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
}
static int send_frame(const Address *a, const Byte *p, int n) {
    return sendto(net.sock, (const char *)p, n, 0, (const struct sockaddr *)a, sizeof(*a)) == n;
}

/* Parse the complete grant, including TCP rules, so a malformed suffix can
 * never turn a restriction into "all". The peer enforces its own rules. */
static int parse(Scope *s, int consent, int flags, const Byte *acl, int n) {
    uint16_t ports[PORTS];
    int seen = 0;
    memset(s, 0, sizeof(*s));
    s->own = flags == 5;
    if (!s->own && (!consent || (flags & ~6))) return 0;
    s->provider = !!(flags & 2);
    s->all = n == 3 && !memcmp(acl, "all", 3);
    if (s->all) return 1;
    if (s->own) return 0;
    if ((flags == 4 || flags == 6) && n == 4 && !memcmp(acl, "none", 4)) return 1; /* exit only */
    for (int i = 0; ; ++i) {
        int count = 0, proto;
        if (n - i < 5) return 0;
        proto = !memcmp(acl+i, "udp:", 4) ? 1 : !memcmp(acl+i, "tcp:", 4) ? 2 : 0;
        if (!proto || (seen & proto)) return 0;
        seen |= proto;
        i += 4;
        for (;;) {
            int port = 0;
            if (count == PORTS || i >= n || acl[i] < '1' || acl[i] > '9') return 0;
            while (i < n && acl[i] >= '0' && acl[i] <= '9') {
                port = port * 10 + acl[i++] - '0';
                if (port > 65535) return 0;
            }
            for (int j = 0; j < count; ++j) if (ports[j] == port) return 0;
            ports[count++] = (uint16_t)port;
            if (proto == 1) {
                if (port == EXIT_PORT) return 0;
                s->ports[s->count++] = (uint16_t)port;
            } else s->tcpPorts[s->tcpCount++]=(uint16_t)port;
            if (i == n || acl[i] == ';') break;
            if (acl[i++] != ',') return 0;
        }
        if (i == n) return s->count+s->tcpCount != 0;
    }
}

static Peer *find_peer(int slot) {
    if (device(slot)) for (int i = 0; i < PEERS; ++i)
        if (net.peers[i].slot == slot) return &net.peers[i];
    return NULL;
}
int direct_fallback(int slot) {
    Peer *peer = find_peer(slot);
    return peer && peer->retrying;
}
static void use_relay(Peer *peer) {
    /* An old reply cannot revive a failed route. Keep the grant, replay
     * window and probe cadence for a fresh attempt. */
    peer->retrying = 1;
    peer->verified = 0;
    peer->probeUntil = 0;
    for (int i = 0; i < 2; ++i) {
        peer->route[i].until = 0;
        peer->route[i].pending = 0;
    }
}
static int fallback(Peer *peer, uint64_t now) {
    if (peer->retrying) return 1;
    uint64_t deadline = peer->probeUntil;
    if (peer->verified) {
        uint64_t lan = peer->route[0].until, wan = peer->route[1].until;
        deadline = lan > wan ? lan : wan;
    } else if (!deadline) return 0;
    /* A grant that expired before the route timed out can be renewed. */
    if (now < deadline || deadline >= peer->until) return 0;
    use_relay(peer);
    return 1;
}
static Route *active_route(Peer *peer, uint64_t now) {
    if (peer && !fallback(peer, now) && now < peer->until)
        for (int i = 0; i < 2; ++i)
            if (now < peer->route[i].until) return &peer->route[i];
    return NULL;
}
static void grant(const Byte *p, int n, uint64_t now) {
    int slot = word(p+5), lease = LEASE_MS;
    if (!device(slot) || slot == net.self) return;
    Peer *peer = find_peer(slot);
    if (peer) fallback(peer, now);
    Scope scope = {0};
    if (p[4] == 6 && n == 67) scope.own = scope.all = 1;
    else if (p[4] == 12 && n >= 73 && n <= 370 &&
             parse(&scope, net.consent, p[67], p+70, n-70)) lease = word(p+68);
    else lease = 0;
    if (!lease || lease > LEASE_MS || !memcmp(p+35, p+51, 16)) {
        if (peer) SecureZeroMemory(peer, sizeof(*peer));
        return;
    }
    if (peer) {
        int sameTx = !memcmp(peer->keys, p+35, 16);
        int sameRx = !memcmp(peer->keys+16, p+51, 16);
        if (sameTx != sameRx || (sameTx && memcmp(&peer->scope, &scope, sizeof(scope)))) {
            SecureZeroMemory(peer, sizeof(*peer));
            return;
        }
        if (!sameTx) {
            uint64_t deadline = peer->verified || now >= peer->until ? 0 : peer->probeUntil;
            SecureZeroMemory(peer, sizeof(*peer));
            peer->probeUntil = deadline;
        }
    } else {
        for (int i = 0; i < PEERS; ++i) {
            if (net.peers[i].until <= now) {
                peer = &net.peers[i];
                SecureZeroMemory(peer, sizeof(*peer));
                break;
            }
        }
        if (!peer) return;
    }
    Address candidates[2] = {0};
    if (!net.loopback && local_ip(p+13) && !memcmp(p+13, &net.lan, 2) &&
        memcmp(p+13, &net.lan, 4) && p[16] && p[16] != 255 && word(p+17) >= 1024)
        candidates[0] = address(p+13, word(p+17));
    if (word(p+11) >= 1024 && (net.loopback ? !memcmp(p+7, &net.server, 4) : public_ip(p+7)))
        candidates[1] = address(p+7, word(p+11));
    if (peer->until && peer->until <= now) {
        peer->verified = peer->retrying = 0;
        peer->probeUntil = 0;
    }
    if (!candidates[0].sin_port && !candidates[1].sin_port) peer->probeUntil = 0;
    for (int i = 0; i < 2; ++i) {
        Route *r = &peer->route[i];
        if (peer->until <= now || !matches(&r->addr, &candidates[i])) {
            memset(r, 0, sizeof(*r));
            r->addr = candidates[i];
        }
    }
    peer->slot = peer->name = slot;
    peer->own = net.self;
    for (int i = 0; i < net.name_count; ++i) if (net.names[i].slot == slot) {
        peer->own = net.names[i].own;
        peer->name = net.names[i].name;
    }
    peer->scope = scope;
    memcpy(peer->keys, p+35, 32);
    peer->until = now + lease;
}

/* HDP1 uses the source, destination and positive 64-bit sequence as IV.
 * A single counter covers every route, peer and probe on this connection. */
static int seal(Byte *frame, int src, int dst, uint64_t *seq, const Byte *key,
                int kind, const Byte *p, int n) {
    if (*seq >= INT64_MAX) return 0;
    memcpy(frame, "HDP1", 4);
    frame[4] = (Byte)kind;
    put(frame+5, src); put(frame+7, dst);
    uint64_t v = ++*seq;
    for (int i = 16; i >= 9; --i, v >>= 8) frame[i] = (Byte)v;
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int ok = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 128) == 0 &&
        mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, n, frame+5, 12, frame, 17,
                                 p, frame+17, 16, frame+17+n) == 0;
    mbedtls_gcm_free(&ctx);
    return ok;
}
static int probe(Peer *peer, Route *r, int kind, const Byte p[16]) {
    Byte frame[OVERHEAD + 16];
    return seal(frame, peer->own, peer->name, &net.seq, peer->keys, kind, p, 16) &&
        send_frame(&r->addr, frame, sizeof(frame));
}
static int unseal(Peer *peer, const Byte *frame, int n, Byte *payload) {
    uint64_t seq = 0;
    for (int i = 9; i < 17; ++i) seq = (seq << 8) | frame[i];
    if (!seq || seq > INT64_MAX) return 0;
    uint64_t delta = seq > peer->top ? seq - peer->top : peer->top - seq;
    if (seq <= peer->top && (delta >= 64 || (peer->bits & (UINT64_C(1) << delta)))) return 0;
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int ok = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, peer->keys+16, 128) == 0 &&
        mbedtls_gcm_auth_decrypt(&ctx, n - OVERHEAD, frame+5, 12, frame, 17, frame+n-16, 16,
                                 frame+17, payload) == 0;
    mbedtls_gcm_free(&ctx);
    if (!ok) return 0;
    if (seq > peer->top) {
        peer->bits = delta >= 64 ? 1 : (peer->bits << delta) | 1;
        peer->top = seq;
    } else peer->bits |= UINT64_C(1) << delta;
    return 1;
}

static void receive(Byte *p, int n, const Address *from, uint64_t now) {
    if (n < 5 || memcmp(p, "HDP1", 4)) return;
    if (p[4] == 4 && n == 21 && now < net.challengeUntil && matches(from, &net.challenge)) {
        net.challengeUntil = 0;
        p[4] = 5;
        classic_wss(p, n);
        return;
    }
    int sealed = p[4] == SEALED && n > SEALED_HEAD;
    if (!sealed && (n != OVERHEAD + 16 || (p[4] != 8 && p[4] != 9) || word(p+7) != net.self)) return;
    Peer *peer = find_peer(word(p+5));
    if (!peer || now >= peer->until) return;
    fallback(peer, now);
    Route *r = &peer->route[0];
    if (!matches(&r->addr, from)) r = &peer->route[1];
    if (!matches(&r->addr, from)) return;
    if (sealed) {
        if (now < r->until) classic_sealed(peer->slot, p+SEALED_HEAD, n-SEALED_HEAD);
        return;
    }
    Byte payload[16];
    if (!unseal(peer, p, n, payload)) return;
    if (p[4] == 8) probe(peer, r, 9, payload);
    else if (p[4] == 9 && r->pending && now < r->next && !memcmp(r->nonce, payload, 16)) {
        r->pending = 0;
        peer->verified = 1;
        peer->retrying = 0;
        r->until = now + ALIVE_MS;
        peer->asked = r->sent;
        peer->rtt = GetTickCount() - r->sent;
    }
}

void direct_close(void) {
    if (net.self) closesocket(net.sock);
    SecureZeroMemory(&net, sizeof(net));
}
void direct_suspend(int paused) {
    if (!net.self || net.paused==!!paused) return;
    net.paused=!!paused;
    /* Stop public probes through an exit. Keep the connection-wide counter. */
    SecureZeroMemory(net.peers,sizeof(net.peers));
    net.next=net.challengeUntil=0;
}
void direct_forget(int slot) {
    Peer *p=find_peer(slot);
    if (p) SecureZeroMemory(p,sizeof(*p));
}
void direct_rename(int slot, int own, int name) {
    if (!net.self || !device(slot) || !device(own) || !device(name)) return;
    int i = 0;
    while (i < net.name_count && net.names[i].slot != slot) ++i;
    if (i == NAMES) return;
    if (i == net.name_count) ++net.name_count;
    net.names[i].slot = (uint16_t)slot;
    net.names[i].own = (uint16_t)own;
    net.names[i].name = (uint16_t)name;
    Peer *peer = find_peer(slot);
    if (peer) { peer->own = own; peer->name = name; }
}
void direct_consent(int enabled) {
    if (!net.self || !!enabled == net.consent) return;
    net.consent=!!enabled;
    /* Drop all shared routes before processing another datagram. Keep
     * same-account state and the current socket's sequence counter. */
    for (int i=0;i<PEERS;i++) {
        Peer *p=&net.peers[i];
        if (p->slot && !p->scope.own) SecureZeroMemory(p,sizeof(*p));
    }
    net.next=0;
}
void direct_open(int self, int consent, unsigned long server, unsigned long lan) {
    direct_close();
    if (!device(self) || !server || server == INADDR_NONE) return;
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) return;
    int loopback = server == htonl(INADDR_LOOPBACK);
    Address local = {0};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = loopback ? server : INADDR_ANY;
    int size = sizeof(local);
    u_long on = 1;
    BOOL exclusive = TRUE;
    if (setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&exclusive, sizeof(exclusive)) ||
        ioctlsocket(sock, FIONBIO, &on) || bind(sock, (struct sockaddr *)&local, size) ||
        getsockname(sock, (struct sockaddr *)&local, &size) || ntohs(local.sin_port) < 1024) {
        closesocket(sock);
        return;
    }
    net.sock = sock;
    net.self = self;
    net.port = ntohs(local.sin_port);
    net.server = server;
    net.loopback = loopback;
    if (!loopback && local_ip((const Byte *)&lan)) net.lan = lan;
    net.consent = !!consent;
    net.ticks = GetTickCount();
}
int direct_port(void) { return net.port; }
void direct_control(const Byte *p, int n) {
    if (!net.self || net.paused || !p || n < 7 || memcmp(p, "HDP1", 4)) return;
    uint64_t now = clock_ms();
    if (p[4] == 2 && n == 23) {
        net.challengeUntil = 0;
        if (word(p+5) < 1024) return;
        net.challenge = address((const Byte *)&net.server, word(p+5));
        Byte frame[21] = "HDP1";
        frame[4] = 3;
        memcpy(frame+5, p+7, 16);
        if (send_frame(&net.challenge, frame, sizeof(frame))) net.challengeUntil = now + 4000;
    } else if (p[4] == 7 && n == 7) {
        Peer *peer = find_peer(word(p+5));
        if (peer) SecureZeroMemory(peer, sizeof(*peer));
    } else if (p[4] == 6 || p[4] == 12) grant(p, n, now);
}
void direct_tick(void) {
    if (!net.self || net.paused) return;
    for (int i = 0; i < 64 && net.self; ++i) {
        Byte frame[FRAME_MAX + 1];
        Address from = {0};
        int size = sizeof(from);
        int n = recvfrom(net.sock, (char *)frame, sizeof(frame), 0, (struct sockaddr *)&from, &size);
        if (n < 0) break;
        if (n <= FRAME_MAX) receive(frame, n, &from, clock_ms());
    }
    if (!net.self) return;
    uint64_t now = clock_ms();
    int report = now >= net.next;
    if (report) {
        Byte hello[27] = "HDP1";
        net.next = now + 5000;
        hello[4] = net.consent ? 11 : 10;
        classic_wss(hello, 5);
        if (!net.self) return;
        hello[4] = 1;
        put(hello+5, net.port);
        memcpy(hello+7, &net.lan, 4);
        classic_wss(hello, sizeof(hello));
    }
    for (int i = 0; i < PEERS && net.self; ++i) {
        Peer *peer = &net.peers[i];
        if (!peer->slot) continue;
        now = clock_ms();
        int relayed = fallback(peer, now);
        if (now >= peer->until) {
            SecureZeroMemory(peer, sizeof(*peer));
            continue;
        }
        if ((report || relayed) && peer->sent) {
            Byte stats[11] = "HDP1";
            stats[4] = 13;
            put(stats+5, peer->slot);
            put(stats+7, peer->sent >> 16);
            put(stats+9, peer->sent);
            peer->sent = 0;
            classic_wss(stats, sizeof(stats));
        }
        for (int j = 0; j < 2; ++j) {
            Route *r = &peer->route[j];
            if (!r->addr.sin_port || now < r->next) continue;
            if (!peer->probeUntil) peer->probeUntil = now + PROBE_MS;
            r->next = now + 1100;
            r->sent = GetTickCount();
            r->pending = classic_random(r->nonce, 16) && probe(peer, r, 8, r->nonce);
        }
    }
}
int direct_probe(int slot, unsigned long since) {
    Peer *peer = net.self ? find_peer(slot) : NULL;
    if (!active_route(peer, clock_ms()) || (LONG)(peer->asked - since) < 0) return -1;
    return (int)peer->rtt;
}
int direct_granted(int slot) {
    Peer *peer = net.self ? find_peer(slot) : NULL;
    return peer && (peer->route[0].addr.sin_port || peer->route[1].addr.sin_port);
}
int direct_active(int slot) {
    Peer *peer = net.self ? find_peer(slot) : NULL;
    Route *route = active_route(peer, clock_ms());
    if (!route) return PATH_RELAY;
    return route == &peer->route[0] ? PATH_LAN : PATH_P2P;
}
int direct_send(int slot, const Byte *message, int n) {
    if (!net.self || net.paused || n < 1 || n > WG_MESSAGE_MAX) return 0;
    Peer *peer = find_peer(slot);
    Route *r = active_route(peer, clock_ms());
    if (!r) return 0;
    Byte frame[FRAME_MAX] = "HDP1";
    frame[4] = SEALED;
    put(frame+5, peer->own);
    memcpy(frame+SEALED_HEAD, message, n);
    if (!send_frame(&r->addr, frame, SEALED_HEAD+n)) { use_relay(peer); return 0; }
    peer->sent += n;
    if (peer->sent > INT32_MAX) peer->sent = INT32_MAX;
    return 1;
}

/* Offline fixtures. No Winsock startup, driver, live state or account. */
int direct_selftest(void) {
    /* Independent AES-128-GCM vector for HDP1 probe 1 -> 2, sequence 1. */
    static const Byte expected[32] = {
        0x73,0x4b,0x63,0xd1,0x16,0x46,0x75,0x24,0xd4,0x1b,0xc9,0xef,0x41,0x0c,0x3c,0xcf,
        0x8d,0x55,0x32,0x8e,0x76,0xeb,0xb5,0xe6,0xc2,0x34,0xed,0x77,0x88,0xf8,0x73,0x88
    };
    Peer peer = {0};
    uint64_t seq = 0;
    Byte nonce[16], frame[49], payload[16];
    memset(peer.keys+16, 7, 16);
    memset(nonce, 3, 16);
    if (!seal(frame, 1, 2, &seq, peer.keys+16, 8, nonce, sizeof(nonce)) ||
        memcmp(frame+17, expected, 32)) return 0;
    frame[4] = 9;
    if (unseal(&peer, frame, 49, payload) || peer.top) return 0;
    frame[4] = 8;
    if (!unseal(&peer, frame, 49, payload) || memcmp(payload, nonce, 16) ||
        unseal(&peer, frame, 49, payload)) return 0;
    seq = INT64_MAX;
    if (seal(frame, 1, 2, &seq, peer.keys+16, 8, nonce, 16)) return 0;

    Scope *s = &peer.scope;
    static const Byte acl[] = "tcp:443;udp:9999";
    if (parse(s, 0, 2, acl, sizeof(acl)-1) ||
        parse(s, 1, 0, (const Byte *)"udp:48373", 9) ||
        parse(s, 1, 0, (const Byte *)"udp:1,1", 7) ||
        !parse(s, 1, 2, acl, sizeof(acl)-1)) return 0;
    if (parse(s, 1, 0, (const Byte *)"none", 4) || !parse(s, 1, 6, (const Byte *)"none", 4) ||
        !parse(s, 0, 5, (const Byte *)"all", 3)) return 0;
    return !public_ip((const Byte *)"\12\313\0\1") && !local_ip((const Byte *)"\12\313\0\1");
}
