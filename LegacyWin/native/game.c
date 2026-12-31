/* One foreground game port. No adapter, route changes, service discovery,
 * external listeners or arbitrary addresses supplied by the remote peer. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0501
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <string.h>
#include "game.h"

/* Copies or transmits synchronously, and applies the live sharing policy. */
extern void classic_send(const unsigned char *p, int n);

#define MAX_FLOWS 32
#define MTU 1280
#define HEADER 28
#define EXIT_PORT 48373
#define WINDOW_MS 30000u
#define LOOPBACK 0x7f000001u
#define POOL 0x0acbu

typedef unsigned char Octet;
typedef struct {
    SOCKET socket;
    int peer;
    int remotePort;
    int loopPort;      /* 0 when a listener has no current local client */
    DWORD requested;
} Flow;

static struct {
    int self, peer, service, localPort, cursor;
    Flow flow[MAX_FLOWS];
} game;

static int word(const Octet *p) {
    return (p[0] << 8) | p[1];
}

static void put(Octet *p, unsigned value) {
    p[0] = (Octet)(value >> 8);
    p[1] = (Octet)value;
}

static int device(int id) { return id > 0 && id < 65534; }
static int allowed(int port) { return port >= 1024 && port <= 65535 && port != EXIT_PORT; }
static int live(const Flow *f, DWORD now) {
    return f->loopPort && (DWORD)(now - f->requested) < WINDOW_MS;
}

/* The largest checksummed object is 1268 bytes. 32 bits suffice. */
static unsigned checksum(const Octet *p, int length, unsigned seed) {
    while (length >= 2) {
        seed += (unsigned)word(p);
        p += 2;
        length -= 2;
    }
    if (length) seed += (unsigned)*p << 8;
    while (seed >> 16) seed = (seed & 65535u) + (seed >> 16);
    return (~seed) & 65535u;
}

/* The caller owns bytes [28,n). All lengths include the IPv4 header. */
static void encode(Octet *p, int n, int self, int peer, int src, int dst) {
    unsigned check;
    memset(p, 0, HEADER);
    p[0] = 0x45;
    put(p + 2, (unsigned)n);
    p[6] = 0x40;
    p[8] = 64;
    p[9] = IPPROTO_UDP;
    put(p + 12, POOL); put(p + 14, (unsigned)self);
    put(p + 16, POOL); put(p + 18, (unsigned)peer);
    put(p + 10, checksum(p, 20, 0));
    put(p + 20, (unsigned)src); put(p + 22, (unsigned)dst);
    put(p + 24, (unsigned)(n - 20));
    check = checksum(p + 12, n - 12, IPPROTO_UDP + (unsigned)(n - 20));
    put(p + 26, check ? check : 65535u);
}

static int valid(const Octet *p, int n, int self, int port) {
    if (!p || n < HEADER || n > MTU || p[0] != 0x45 || word(p + 2) != n ||
        (word(p + 6) & 0xbfff) || !p[8] || p[9] != IPPROTO_UDP ||
        word(p + 12) != POOL || word(p + 16) != POOL ||
        !device(word(p + 14)) || word(p + 14) == self || word(p + 18) != self ||
        !word(p + 20) || word(p + 20) == EXIT_PORT ||
        !allowed(port) || word(p + 22) != port || word(p + 24) != n - 20 ||
        checksum(p, 20, 0) != 0) return 0;
    /* IPv4 UDP explicitly permits an omitted checksum. Any provided
     * checksum covers the pseudo-header and the entire datagram. */
    return word(p + 26) == 0 ||
        checksum(p + 12, n - 12, IPPROTO_UDP + (unsigned)(n - 20)) == 0;
}

static void address(struct sockaddr_in *to, int port) {
    memset(to, 0, sizeof(*to));
    to->sin_family = AF_INET;
    to->sin_port = htons((u_short)port);
    to->sin_addr.s_addr = htonl(LOOPBACK);
}

static void release(Flow *f) {
    if (f->peer) closesocket(f->socket);
    memset(f, 0, sizeof(*f));
}

/* Bind only localhost. Host-side sockets also compare the endpoint on
 * every reply, including source port. Never accept a wildcard address. */
static int create(Flow *f, int peer, int remotePort, int boundPort, int service) {
    struct sockaddr_in addr;
    int size = (int)sizeof(addr);
    u_long nonblocking = 1;
    BOOL exclusive = TRUE;
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) return 0;
    address(&addr, boundPort);
    if (setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&exclusive,
                   (int)sizeof(exclusive)) == SOCKET_ERROR ||
        ioctlsocket(sock, FIONBIO, &nonblocking) == SOCKET_ERROR ||
        bind(sock, (struct sockaddr *)&addr, size) == SOCKET_ERROR ||
        getsockname(sock, (struct sockaddr *)&addr, &size) == SOCKET_ERROR ||
        (service && (int)ntohs(addr.sin_port) == service)) {
        closesocket(sock);
        return 0;
    }
    f->socket = sock;
    f->peer = peer;
    f->remotePort = remotePort;
    f->loopPort = service;
    return 1;
}

void game_close(void) {
    int i;
    for (i = 0; i < MAX_FLOWS; i++) release(&game.flow[i]);
    memset(&game, 0, sizeof(game));
}

int game_open(int self, int peer, int port, int localPort) {
    if (!port) { game_close(); return 1; }
    if (game.service || !device(self) || !allowed(port)) return 0;
    if (peer && (!device(peer) || peer == self || !allowed(localPort) ||
                 !create(&game.flow[0], peer, port, localPort, 0))) return 0;
    game.self = self;
    game.peer = peer;
    game.service = port;
    game.localPort = peer ? localPort : port;
    return 1;
}

static Flow *host_flow(int peer, int src, DWORD now) {
    int i;
    Flow *empty = NULL;
    for (i = 0; i < MAX_FLOWS; i++) {
        Flow *f = &game.flow[i];
        if (f->peer && !live(f, now)) release(f);
        if (!f->peer && !empty) empty = f;
        if (f->peer == peer && f->remotePort == src) return f;
    }
    if (!empty || !create(empty, peer, src, 0, game.service)) return NULL;
    return empty;
}

void game_receive(const Octet *packet, int len) {
    struct sockaddr_in to;
    int peer, src;
    DWORD now;
    Flow *f;
    if (!game.service || !valid(packet, len, game.self, game.localPort)) return;
    peer = word(packet + 14);
    src = word(packet + 20);
    now = GetTickCount();
    if (game.peer) {
        f = &game.flow[0];
        if (f->peer != peer || f->remotePort != src || !live(f, now)) return;
    } else {
        f = host_flow(peer, src, now);
        if (!f) return;
        f->requested = now;
    }
    address(&to, f->loopPort);
    (void)sendto(f->socket, (const char *)packet + HEADER, len - HEADER, 0,
                 (struct sockaddr *)&to, (int)sizeof(to));
}

static void poll_flow(Flow *f, int *budget) {
    Octet packet[MTU + 1];
    int i;
    if (!f->peer) return;
    if (!live(f, GetTickCount())) {
        if (!game.peer) { release(f); return; }
        f->loopPort = 0;
    }
    for (i = 0; i < (game.peer ? 32 : 4) && *budget > 0; i++) {
        struct sockaddr_in from;
        int size = (int)sizeof(from);
        int n = recvfrom(f->socket, (char *)packet + HEADER, MTU - HEADER + 1, 0,
                         (struct sockaddr *)&from, &size);
        DWORD now;
        int src;
        if (n == SOCKET_ERROR) {
            int error = WSAGetLastError();
            if (error == WSAEMSGSIZE || error == WSAECONNRESET) { --*budget; continue; }
            break;
        }
        --*budget;
        if (n > MTU - HEADER || size < (int)sizeof(from) || from.sin_family != AF_INET ||
            from.sin_addr.s_addr != htonl(LOOPBACK)) continue;
        src = (int)ntohs(from.sin_port);
        if (!src) continue;
        now = GetTickCount();
        if (game.peer) {
            if (src == game.localPort || (live(f, now) && src != f->loopPort)) continue;
            f->loopPort = src;
            f->requested = now;
        } else if (src != game.service || !live(f, now)) continue;
        encode(packet, HEADER + n, game.self, f->peer, game.localPort, f->remotePort);
        classic_send(packet, HEADER + n);
        if (!game.service || !f->peer) break;
    }
}

void game_tick(void) {
    int i, budget = 64;
    if (!game.service) return;
    for (i = 0; i < MAX_FLOWS && budget && game.service; i++) {
        int index = game.cursor;
        game.cursor = (index + 1) % MAX_FLOWS;
        poll_flow(&game.flow[index], &budget);
        if (game.peer) break;
    }
    if (game.peer) game.cursor = 0;
}

int game_selftest(void) {
    Octet buf[33] = {0};
    Flow sample;
    int i;
    memset(&sample, 0, sizeof(sample));
    sample.requested = 0xfffffff0u;
    sample.loopPort = 10000;
    if (!live(&sample, 0u) || live(&sample, WINDOW_MS - 16u)) return 0;
    if (allowed(1023) || !allowed(1024) || allowed(EXIT_PORT) || !allowed(65535) ||
        allowed(65536) || device(0) || device(65534) || !device(65533)) return 0;
    buf[28] = 17; buf[29] = 22; buf[30] = 33; buf[31] = 44; buf[32] = 55;
    encode(buf, 33, 0x102, 0x304, 0x4abc, 0xfedc);
    if (word(buf + 10) != 8497 || word(buf + 26) != 13149 ||
        !valid(buf, 33, 0x304, 0xfedc) || valid(buf, 32, 0x304, 0xfedc) ||
        valid(buf, 33, 0x305, 0xfedc) || valid(buf, 33, 0x304, 0xfedd)) return 0;
    for (i = 0; i < 33; i++) {
        buf[i] ^= 1;
        if (valid(buf, 33, 0x304, 0xfedc)) return 0;
        buf[i] ^= 1;
    }
    encode(buf, HEADER, 1, 2, 55000, 19132);
    if (!valid(buf, HEADER, 2, 19132)) return 0;
    encode(buf, HEADER, 1, 2, EXIT_PORT, 19132);
    return !valid(buf, HEADER, 2, 19132);
}
