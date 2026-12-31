/* Standalone HDP1 fixture. Only the real UDP transport runs on Winsock.
 * Control frames, credentials and the second peer are synthetic. Include
 * the implementation here to inspect deadlines without changing its ABI.
 * Compile this file alone via tests/run_direct.py, never into the app. */
#include <stdio.h>
#include "../direct.c"

static Byte controls[16][64], messages[8][64];
static int count[16], dispatches;
static SOCKET remote;
static Address local;
static Byte datagram[FRAME_MAX];

int classic_random(Byte *buf, int len) {
    static int sequence;
    memset(buf, ++sequence, len);
    return 1;
}
void classic_wss(const Byte *frame, int len) {
    int k = frame[4];
    if (k < 16 && len <= 64) {
        ++count[k];
        memcpy(controls[k], frame, len);
    }
}
static int senders[8];
void classic_sealed(int slot, const Byte *message, int len) {
    if (len <= 64 && dispatches < 8) { senders[dispatches] = slot; memcpy(messages[dispatches++], message, len); }
}

/* Wait for readiness instead of assuming a fixed scheduling delay. */
static int emit(int n) {
    fd_set reads;
    struct timeval limit = {0, 500000};
    if (sendto(remote, (const char *)datagram, n, 0, (SOCKADDR *)&local, sizeof(local)) != n) return 0;
    FD_ZERO(&reads);
    FD_SET(net.sock, &reads);
    if (select(0, &reads, NULL, NULL, &limit) != 1) return 0;
    direct_tick();
    return 1;
}
static int take(int n) {
    Address sender = {0};
    int size = sizeof(sender);
    return recvfrom(remote, (char *)datagram, sizeof(datagram), 0, (SOCKADDR *)&sender, &size) == n &&
        matches(&local, &sender);
}

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL line %d: %s (Winsock %d)\n", __LINE__, #condition, WSAGetLastError()); \
        return 1; \
    } \
} while (0)

int main(void) {
    WSADATA startup;
    CHECK(direct_selftest());
    CHECK(!WSAStartup(MAKEWORD(2,2), &startup));
    uint32_t loop = htonl(INADDR_LOOPBACK);
    remote = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(remote != INVALID_SOCKET);
    Address endpoint = address((Byte *)&loop, 0);
    int addrlen = sizeof(endpoint);
    DWORD timeout = 500;
    CHECK(!setsockopt(remote, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout)));
    CHECK(!bind(remote, (SOCKADDR *)&endpoint, addrlen));
    CHECK(!getsockname(remote, (SOCKADDR *)&endpoint, &addrlen));

    /* Registration is echoed over WSS exactly once. */
    direct_open(1, 1, loop, 0);
    direct_tick();
    CHECK(count[11] == 1 && count[1] == 1 && word(controls[1]+5) >= 1024);
    local = address((Byte *)&loop, word(controls[1]+5));
    Byte frame[128] = "HDP1", plain[16];
    frame[4] = 2;
    put(frame+5, ntohs(endpoint.sin_port));
    memset(frame+7, 4, 16);
    direct_control(frame, 23);
    CHECK(take(21) && datagram[4] == 3 && !memcmp(datagram+5, frame+7, 16));
    datagram[4] = 4;
    CHECK(emit(21) && count[5] == 1 && !memcmp(controls[5]+5, frame+7, 16));
    CHECK(emit(21) && count[5] == 1);

    /* Own peer. An encrypted probe and matching ack must precede data. */
    frame[4] = 12;
    put(frame+5, 2);
    memcpy(frame+7, &loop, 4);
    put(frame+11, ntohs(endpoint.sin_port));
    memset(frame+13, 0, 22);
    memset(frame+35, 42, 16);
    memset(frame+51, 43, 16);
    frame[67] = 5;
    put(frame+68, 12000);
    memcpy(frame+70, "all", 3);
    direct_control(frame, 73);
    direct_tick();
    CHECK(!direct_active(2));
    Peer fake = {0};
    memset(fake.keys+16, 42, 16);
    memset(fake.keys, 43, 16);
    uint64_t seq = 0;
    CHECK(take(49) && datagram[4] == 8 && unseal(&fake, datagram, 49, plain));
    plain[0] ^= 1;
    CHECK(seal(datagram, 2, 1, &seq, fake.keys, 9, plain, 16) && emit(49));
    CHECK(!direct_active(2));
    plain[0] ^= 1;
    CHECK(seal(datagram, 2, 1, &seq, fake.keys, 9, plain, 16) && emit(49));
    CHECK(direct_active(2)==PATH_P2P);
    /* Supply a confirmed LAN route alongside the existing public route.
     * No packets go outside the loopback test fixture. */
    find_peer(2)->route[0].until=find_peer(2)->route[1].until;
    CHECK(direct_active(2)==PATH_LAN);
    find_peer(2)->route[0].until=0;
    CHECK(direct_active(2)==PATH_P2P);

    /* Sealed data, accounting and revocation. Content is opaque here. */
    Byte request[32], reply[32];
    memset(request, 4, 32); memset(reply, 5, 32);
    CHECK(direct_send(2, request, 32) == 1);
    CHECK(take(39) && !memcmp(datagram, "HDP1\x13\0\1", 7) && !memcmp(datagram+7, request, 32));
    memcpy(datagram, "HDP1\x13\0\2", 7); memcpy(datagram+7, reply, 32);
    CHECK(emit(39) && dispatches == 1 && senders[0] == 2 && !memcmp(reply, messages[0], 32));
    datagram[6] = 3; /* no such peer */
    CHECK(emit(39) && dispatches == 1);
    datagram[6] = 2; datagram[4] = 10; /* unprotected data of 1.x */
    CHECK(emit(39) && dispatches == 1);
    direct_control(frame, 73);
    net.next = 0;
    direct_tick();
    CHECK(count[13] == 1 && word(controls[13]+5) == 2 && word(controls[13]+9) == 32);
    frame[4] = 7;
    direct_control(frame, 7);
    CHECK(!direct_active(2) && !direct_send(2, request, 32));

    /* Changed account, keys and scope. The other account numbers us 7 and
     * itself 9. Probes carry its numbers, data only our own. */
    direct_rename(2, 7, 9);
    frame[4] = 12; frame[67] = 0;
    memcpy(frame+70, "tcp:443;udp:9999", 16);
    memset(frame+35, 64, 16); memset(frame+51, 65, 16);
    memset(fake.keys+16, 64, 16); memset(fake.keys, 65, 16);
    direct_control(frame, 86);
    direct_tick();
    CHECK(take(49) && word(datagram+5) == 7 && word(datagram+7) == 9 && unseal(&fake, datagram, 49, plain));
    CHECK(seal(datagram, 2, 1, &seq, fake.keys, 9, plain, 16) && emit(49));
    CHECK(direct_active(2) && direct_send(2, request, 32) && take(39) && word(datagram+5) == 7);
    direct_rename(2, 1, 2);
    CHECK(direct_send(2, request, 32) && take(39) && word(datagram+5) == 1);
    /* A route that is not confirmed any more delivers nothing. */
    memcpy(datagram, "HDP1\x13\0\2", 7);
    uint64_t until = find_peer(2)->route[1].until;
    find_peer(2)->route[1].until = 0;
    CHECK(emit(39) && dispatches == 1);
    find_peer(2)->route[1].until = until;
    put(frame+68, 1);
    direct_control(frame, 86);
    Sleep(35);
    net.now += PROBE_MS; /* A delayed tick must not treat a short lease as a network failure. */
    direct_tick();
    CHECK(!direct_active(2) && !direct_fallback(2));

    /* A new connection without sharing consent must reject this grant. */
    direct_close();
    direct_open(1, 0, loop, 0);
    direct_tick();
    CHECK(count[10] == 1);
    put(frame+68, 12000);
    direct_control(frame, 86);
    CHECK(!find_peer(2));
    direct_consent(1);
    direct_control(frame, 86);
    CHECK(find_peer(2));
    direct_forget(2);
    CHECK(!find_peer(2));
    direct_control(frame, 86);
    CHECK(find_peer(2));
    direct_suspend(1);
    CHECK(!find_peer(2));
    direct_control(frame, 86);
    CHECK(!find_peer(2) && !direct_send(2, request, 32));
    direct_suspend(0);
    direct_control(frame, 86);
    CHECK(find_peer(2));
    direct_consent(0);
    CHECK(!find_peer(2));
    direct_close();

    /* Start with a shared peer. A grant refresh must not postpone the first
     * probe deadline. The last nonce is still valid when the late ACK arrives. */
    direct_open(1, 1, loop, 0);
    local = address((Byte *)&loop, net.port);
    put(frame+11, 0);
    direct_control(frame, 86);
    direct_tick();
    net.now += PROBE_MS;
    direct_tick();
    CHECK(!direct_fallback(2) && !find_peer(2)->probeUntil && !net.seq);
    put(frame+11, ntohs(endpoint.sin_port));
    direct_control(frame, 86);
    direct_tick();
    CHECK(take(49) && datagram[4] == 8);
    uint64_t deadline = find_peer(2)->probeUntil;
    net.now = deadline - 500;
    memset(frame+35, 66, 16); memset(frame+51, 67, 16);
    memset(fake.keys+16, 66, 16); memset(fake.keys, 67, 16);
    direct_control(frame, 86);
    direct_tick();
    CHECK(!direct_fallback(2) && find_peer(2)->probeUntil == deadline && take(49));
    CHECK(find_peer(2)->route[1].next > deadline);
    CHECK(seal(datagram, 2, 1, &seq, fake.keys, 9, find_peer(2)->route[1].nonce, 16));
    net.now = deadline;
    CHECK(emit(49) && !direct_active(2) && direct_fallback(2));
    CHECK(!direct_send(2, request, 32) && !direct_send(2, request, 32));
    /* Retry without changing the WSS connection. A stale answer is
     * rejected, a matching answer immediately promotes the established flow. */
    Byte stale[16];
    memcpy(stale, find_peer(2)->route[1].nonce, 16);
    net.now = find_peer(2)->route[1].next;
    direct_tick();
    CHECK(take(49) && datagram[4] == 8 && !direct_active(2));
    CHECK(seal(datagram, 2, 1, &seq, fake.keys, 9, stale, 16) && emit(49));
    CHECK(!direct_active(2) && direct_fallback(2));
    CHECK(seal(datagram, 2, 1, &seq, fake.keys, 9, find_peer(2)->route[1].nonce, 16) && emit(49));
    CHECK(direct_active(2) == PATH_P2P && !direct_fallback(2));
    CHECK(direct_send(2, request, 32) && take(39));
    uint64_t sent = net.seq;
    direct_forget(2);
    direct_consent(0); direct_consent(1);
    direct_suspend(1); direct_suspend(0);
    direct_control(frame, 86);
    direct_tick();
    CHECK(find_peer(2) && !direct_active(2) && net.seq == sent + 1 && take(49));
    direct_forget(2);

    /* The last confirmed route times out. The next fresh ACK must restore
     * direct data without user intervention. */
    put(frame+5, 3);
    frame[67] = 5;
    memcpy(frame+70, "all", 3);
    direct_control(frame, 73);
    direct_tick();
    CHECK(take(49) && word(datagram+7) == 3);
    CHECK(seal(datagram, 3, 1, &seq, fake.keys, 9, find_peer(3)->route[1].nonce, 16) && emit(49));
    CHECK(direct_active(3) == PATH_P2P && !direct_fallback(3));
    CHECK(direct_send(3, request, 32) && take(39));
    net.now = find_peer(3)->route[1].until;
    CHECK(!direct_send(3, request, 32) && direct_fallback(3));
    sent = net.seq;
    direct_control(frame, 73);
    direct_tick();
    CHECK(net.seq == sent + 1 && !direct_active(3) && word(controls[13]+5) == 3 && take(49));
    CHECK(seal(datagram, 3, 1, &seq, fake.keys, 9, find_peer(3)->route[1].nonce, 16) && emit(49));
    CHECK(direct_active(3) == PATH_P2P && !direct_fallback(3));
    CHECK(direct_send(3, request, 32) && take(39));

    /* A fresh WSS connection retries even the original slot. Simulate a
     * failed data transmission and ensure this packet returns to WSS. */
    direct_close();
    direct_open(1, 1, loop, 0);
    local = address((Byte *)&loop, net.port);
    CHECK(!direct_fallback(2) && !direct_fallback(3));
    put(frame+5, 2);
    direct_control(frame, 73);
    direct_tick();
    CHECK(take(49) && word(datagram+7) == 2);
    CHECK(seal(datagram, 2, 1, &seq, fake.keys, 9, find_peer(2)->route[1].nonce, 16) && emit(49));
    CHECK(direct_active(2) == PATH_P2P && direct_send(2, request, 32) && take(39));
    /* Nothing listens behind a closed local socket. */
    closesocket(net.sock);
    CHECK(!direct_send(2, request, 32) && direct_fallback(2) && !direct_active(2));
    direct_close();
    closesocket(remote);
    WSACleanup();
    printf("PASS %d-bit HDP1 selftest and Winsock loopback, registration, sealed data, "
           "peer numbers, lease, accounting, revocation, consent, relay and direct recovery\n", (int)sizeof(void *)*8);
    return 0;
}
