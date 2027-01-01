/* Only linked into the loopback test build. The controller sends disposable
 * test credentials through stdin, never argv or the environment. */
#ifndef CLASSIC_LOOPBACK_TEST
#error Tests must use the loopback-only TLS transport
#endif
#include "classic.h"
#include "preferences.h"
#include "exit_client.h"
#include "transfer.h"
#include <stdio.h>
#include <string.h>
#include <wchar.h>

int classic_test_port;
static ClassicSnapshot current;
/* These symbols exist only in tests/card_mock.c. No real adapter can be
 * opened by a successful link of this harness. */
extern int mock_post(const unsigned char *p, int n);
extern int mock_take(unsigned char *p);

static int login(int *expect_rejection) {
    char input[256] = {0}, username[25] = {0}, password[81] = {0};
    WCHAR user[25] = {0}, secret[81] = {0};
    int ok = fgets(input, sizeof input, stdin) &&
        sscanf(input, "%d %24s %80s %d", &classic_test_port, username, password, expect_rejection) == 4 &&
        classic_test_port > 0 && classic_test_port <= 65535 &&
        (*expect_rejection>=2?classic_browser_login(HS_DIRECT_ONCE):
        MultiByteToWideChar(CP_UTF8, 0, username, -1, user, 25) &&
        MultiByteToWideChar(CP_UTF8, 0, password, -1, secret, 81) &&
        classic_login(user, secret, HS_DIRECT_ONCE));
    SecureZeroMemory(input, sizeof input);
    SecureZeroMemory(username, sizeof username);
    SecureZeroMemory(password, sizeof password);
    SecureZeroMemory(user, sizeof user);
    SecureZeroMemory(secret, sizeof secret);
    return ok;
}

enum Step { SIGN_IN, DISCOVER, DIRECT, RELAY, FALLBACK, PING, UDP, DENIED, SIGN_OUT,
            SERIES, STOPPED, MODE, RETRYING, PROVIDER_DIRECT };
static int ready(enum Step step, int peer, int port, int local) {
    DWORD start = GetTickCount();
    do {
        classic_snapshot(&current);
        if (step == RETRYING && current.state == HS_RETRY && current.retrySeconds > 0)
            return current.retrySeconds == 1;
        if (step == SIGN_OUT) {
            if (current.state == HS_OFF) return 1;
        } else if (current.state == HS_ON) {
            int i;
            if (step == SIGN_IN && current.self > 0) return 1;
            if (step == PROVIDER_DIRECT && peer>0 && peer<16 && current.fixturePaths[peer])return 1;
            if (step == DISCOVER || step == DIRECT || step == RELAY || step == FALLBACK) {
                for (i = 0; i < current.count; i++) {
                    const ClassicDevice *d = &current.devices[i];
                    if (d->slot != peer || !d->online) continue;
                    if (step == DIRECT && d->direct) return 1;
                    if (step == FALLBACK && d->fallback && !d->direct) return 1;
                    if (step == RELAY && d->shared && !d->direct) return 1;
                    if (step == DISCOVER && d->shared == !!port) return 1;
                }
            }
            if (step == PING && current.pingPeer == peer) {
                if (current.pingMs >= 0) return 1;
                if (current.pingMs == -3) return 0;
            }
            if (step == UDP && current.udpPort == port &&
                    (!port || (current.udpPeer == peer && current.localPort == local))) return 1;
            if (step == DENIED && !current.udpPort && current.error == HS_NO_ACCESS) return 1;
            if (step == MODE && current.directMode == peer && current.error != HS_ERROR_PREFS) return 1;
            if (step == SERIES && current.pingPeer == peer && current.pingLimit == port) {
                if (port && !current.pingActive) return current.pingReceived == port && current.pingSent == port;
                if (!port && current.pingActive && current.pingReceived >= 3) return 1;
            }
            if (step == STOPPED && !current.pingActive && current.pingPeer == peer) return 1;
        } else if (current.state == HS_OFF && (step != SIGN_IN || current.error)) {
            return 0;
        }
        Sleep(25);
    } while (GetTickCount() - start < 25000);
    return 0;
}

static int settings(void) {
    const char *first="0123456789abcdef01234567", *other="222222222222222222222222";
    if(prefs_adapter(first) || prefs_adapter_save("invalid",1) ||
       !prefs_adapter_save(first,1) || !prefs_adapter(first) || prefs_adapter(other) ||
       prefs_consent(first,HS_DIRECT_SAVED)!=HS_DIRECT_OFF ||
       prefs_consent(first,HS_DIRECT_ALWAYS)!=HS_DIRECT_ALWAYS ||
       !prefs_adapter_save(first,0) || prefs_adapter(first) ||
       prefs_consent(first,HS_DIRECT_SAVED)!=HS_DIRECT_ALWAYS ||
       prefs_consent(first,HS_DIRECT_OFF)!=HS_DIRECT_OFF)return 0;
    const int values[] = {0, 3, 5, 10, 15, 30, 60, 1};
    if (classic_retry_seconds() != 5) return 0;
    for (size_t i = 0; i < sizeof values / sizeof values[0]; i++)
        if (!classic_set_retry(values[i]) || classic_retry_seconds() != values[i]) return 0;
    return !classic_set_retry(2) && classic_retry_seconds() == 1;
}

static int check_release(int compat) {
    classic_snapshot(&current);
    int serial = current.updateSerial;
    if (current.state != HS_ON || !classic_check_update()) return 0;
    DWORD start = GetTickCount();
    do {
        classic_snapshot(&current);
        if (current.state != HS_ON) return 0;
        if (current.updateSerial != serial) {
            const ClassicRelease *release = &current.update;
            if (current.updateSerial != serial + 1) return 0;
            if (!compat) return release->state == REVIEW_ABSENT && !release->filename[0] && !release->digest[0];
            return release->state == REVIEW_NEW &&
                !strcmp(release->filename, "hahascale-Windows-UltraCompat-99.0.0-r2-Setup.exe") &&
                !strcmp(release->digest, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        }
        Sleep(25);
    } while (GetTickCount() - start < 15000);
    return 0;
}

static int series(int peer, int count) {
    if (!ready(DISCOVER, peer, 0, 0) || !classic_ping_series(peer, count) ||
            !ready(SERIES, peer, count, 0)) return 0;
    if (!count) {
        classic_stop_ping();
        if (!ready(STOPPED, peer, 0, 0)) return 0;
        int sent = current.pingSent;
        Sleep(650); /* more than the interval between requests */
        classic_snapshot(&current);
        if (current.pingActive || current.pingSent != sent || current.pingReceived < 3) return 0;
    }
    return current.pingMs >= 0 && !current.pingActive;
}

static TransferView room;
static const WCHAR greeting[] = L"Classic 互传 123";
enum TransferCheck { IDLE, JOINED, MESSAGE, OFFER, EMPTY };
static int wait_room(enum TransferCheck condition, int size) {
    DWORD start = GetTickCount();
    do {
        transfer_view(&room);
        if (!room.online) return 0;
        if (!room.busy) {
            if (condition == IDLE) return 1;
            if (condition == JOINED && room.joined && wcslen(room.code) == 12) return 1;
            if (condition == MESSAGE && room.joined && room.count == 1 && !room.outgoing[0] &&
                    !wcscmp(room.messages[0], greeting)) return 1;
            if (condition == OFFER && room.joined && room.fileSize == size && strlen(room.fileId) == 24 &&
                    !wcscmp(room.fileName, size == 1048576 ? L"boundary.bin" : L"测试 file.bin")) return 1;
            if (condition == EMPTY && !room.joined && !room.count && !room.code[0] &&
                    !room.fileId[0] && !room.fileName[0] && !room.fileSize) return 1;
            if (room.status == TR_ENDED || room.status == TR_NETWORK) return 0;
        }
        Sleep(50);
    } while (GetTickCount() - start < 15000);
    return 0;
}

static int perform(int action, const WCHAR *argument, int status) {
    return wait_room(IDLE, 0) && transfer_request(&room, action, argument) &&
        wait_room(IDLE, 0) && room.status == status;
}

/* Read the disposable pairing code on a separate line. Never echo it, even
 * when a check fails. Both clients must see exactly the server's code. */
static int pair_code(int join) {
    char input[16] = {0};
    WCHAR expected[13] = {0};
    int ok = fgets(input, sizeof input, stdin) && strlen(input) == 13 && input[12] == '\n' &&
        MultiByteToWideChar(CP_UTF8, 0, input, 12, expected, 12) == 12 &&
        (!join || perform(TR_JOIN, expected, TR_OK)) &&
        wait_room(IDLE, 0) && !wcscmp(expected, room.code);
    SecureZeroMemory(input, sizeof input);
    SecureZeroMemory(expected, sizeof expected);
    return ok;
}

/* Paths are fixed fixture names under the two fresh process working
 * directories. No input from a peer or from stdin can select a path. */
static int file_action(int action, const WCHAR *name, int status) {
    WCHAR path[MAX_PATH];
    DWORD n = GetFullPathNameW(name, MAX_PATH, path, NULL);
    return n && n < MAX_PATH && perform(action, path, status);
}

static int transfer_step(const char *line) {
    int size;
    if (!strcmp(line, "CREATE\n")) return perform(TR_CREATE, NULL, TR_OK) && *room.code && !room.joined;
    if (!strcmp(line, "CHECK\n")) return pair_code(0);
    if (!strcmp(line, "JOIN\n")) return pair_code(1);
    if (!strcmp(line, "JOINED\n")) return wait_room(JOINED, 0);
    if (!strcmp(line, "SEND\n")) return perform(TR_SEND, greeting, TR_SENT) &&
        room.count == 1 && room.outgoing[0] && !wcscmp(room.messages[0], greeting);
    if (!strcmp(line, "MESSAGE\n")) return wait_room(MESSAGE, 0);
    if (!strcmp(line, "UPLOAD\n")) return file_action(TR_UPLOAD, L"测试 file.bin", TR_SENT);
    if (!strcmp(line, "BOUNDARY\n")) return file_action(TR_UPLOAD, L"boundary.bin", TR_SENT);
    if (!strcmp(line, "OVERSIZE\n")) return file_action(TR_UPLOAD, L"too-big.bin", TR_FILE);
    if (sscanf(line, "OFFER %d", &size) == 1) return wait_room(OFFER, size);
    if (!strcmp(line, "EXISTS\n")) {
        char id[25];
        memcpy(id, room.fileId, sizeof id);
        return id[0] && file_action(TR_SAVE, L"existing.bin", TR_FILE) && !memcmp(id, room.fileId, sizeof id);
    }
    if (!strcmp(line, "SAVE\n")) return file_action(TR_SAVE, L"另存为 file.bin", TR_SAVED) && !room.fileId[0];
    if (!strcmp(line, "SAVE_LIMIT\n")) return file_action(TR_SAVE, L"received.bin", TR_SAVED) && !room.fileId[0];
    if (!strcmp(line, "DISCARD\n")) return perform(TR_DISCARD, NULL, TR_DISCARDED) &&
        !room.fileId[0] && !room.fileName[0] && !room.fileSize;
    if (!strcmp(line, "CLOSE\n") || !strcmp(line, "EMPTY\n")) {
        TransferView old = room;
        int success = (line[0] != 'C' || perform(TR_CLOSE, NULL, TR_OK)) &&
            wait_room(EMPTY, 0) && room.generation != old.generation &&
            !transfer_request(&old, TR_CREATE, NULL);
        SecureZeroMemory(&old, sizeof old);
        return success;
    }
    return 0;
}

static const char *self_id(void) {
    for (int i = 0; i < current.count; i++)
        if (current.devices[i].slot == current.self && !current.devices[i].shared)
            return current.devices[i].id;
    return NULL;
}

/* The JS controller constructs the frames and checksums independently.
 * Compare the complete delivered IPv4 frame, including TCP options. */
static int frame_step(int post, const char *hex) {
    static const char digits[] = "0123456789abcdef";
    unsigned char expected[1280], actual[1280];
    size_t n = strcspn(hex, "\n");
    if (n < 56 || n > 2 * sizeof expected || (n & 1) || hex[n] != '\n') return 0;
    n /= 2;
    for (size_t i = 0; i < n; i++) {
        const char *hi = strchr(digits, hex[2*i]), *lo = strchr(digits, hex[2*i+1]);
        if (!hi || !lo) return 0;
        expected[i] = (unsigned char)(16 * (hi - digits) + (lo - digits));
    }
    DWORD start = GetTickCount();
    do {
        if (post) {
            if (mock_post(expected, (int)n)) return 1;
        } else {
            int got = mock_take(actual);
            if (got) return got == (int)n && !memcmp(expected, actual, n);
        }
        Sleep(10);
    } while (GetTickCount() - start < 5000);
    return 0;
}

static const ClassicDevice *peer_row(int slot) {
    for (int i = 0; i < current.count; i++)
        if (current.devices[i].slot == slot) return current.devices + i;
    return NULL;
}

static int card_step(const char *line) {
    int action = 0, peer = 0, users = -1;
    classic_snapshot(&current);
    if (current.state != HS_ON) return 0;
    if (!strcmp(line, "OPEN\n")) action = CARD_START;
    else if (!strcmp(line, "ALWAYS\n")) action = CARD_ALWAYS;
    else if (!strcmp(line, "FORGET\n")) action = CARD_FORGET;
    else if (!strcmp(line, "CLOSE\n")) action = CARD_STOP;
    else if (!strcmp(line, "PROVIDE\n")) action = HOST_START;
    else if (!strcmp(line, "WITHDRAW\n")) action = HOST_STOP;
    else if (sscanf(line, "USERS %d", &users) == 1) {
        if (users < 0 || users > 4) return 0;
    }
    else if (!current.adapter) return 0;
    else if (!strncmp(line, "POST ", 5)) return frame_step(1, line + 5);
    else if (!strncmp(line, "TAKE ", 5)) return frame_step(0, line + 5);
    else if (!strcmp(line, "QUIET\n")) {
        unsigned char packet[1280];
        Sleep(500);
        classic_snapshot(&current);
        return current.state == HS_ON && current.adapter && !mock_take(packet);
    } else if (sscanf(line, "FIND %d", &peer) == 1) {
        const ClassicDevice *d = peer_row(peer);
        if (!d || !d->online || (d->shared && !d->exitNode) || classic_network(EXIT_CONNECT, d)) return 0;
        action = EXIT_SEARCH;
    } else if (sscanf(line, "SELECT %d", &peer) == 1) {
        const ClassicDevice *d = peer_row(peer);
        if (!d || !d->exitOffered) return 0;
        ClassicDevice stale = *d;
        stale.id[0] = d->id[0] == 'a' ? 'b' : 'a';
        if (classic_network(EXIT_CONNECT, &stale)) return 0;
        action = EXIT_CONNECT;
    } else if (!strcmp(line, "LEAVE\n")) action = EXIT_STOP;
    else if (sscanf(line, "BLOCKED %d", &peer) != 1) return 0;
    if (action && !classic_network(action, action == EXIT_CONNECT ? peer_row(peer) : NULL)) return 0;
    DWORD start = GetTickCount();
    do {
        classic_snapshot(&current);
        if (current.state != HS_ON || current.adapterError) return 0;
        if (!current.networkBusy) {
            const ClassicDevice *d = peer_row(peer);
            if (action == HOST_START) return current.providing && !current.exitUsers &&
                !current.routed && !current.exitPeer && !classic_network(EXIT_SEARCH, NULL);
            if (action == HOST_STOP) return !current.providing && !current.exitUsers;
            if (users >= 0) {
                if (!current.providing || current.adapter) return 0;
                if (current.exitUsers == users) return 1;
                Sleep(25);
                continue;
            }
            if (action == CARD_ALWAYS) return current.adapter && current.adapterAlways &&
                !current.adapterSaveError && !classic_network(CARD_ALWAYS,NULL);
            if (action == CARD_FORGET) return current.adapter && !current.adapterAlways &&
                !current.adapterSaveError && !classic_network(CARD_FORGET,NULL);
            if (action == CARD_STOP) return !current.adapter && !current.adapterAlways &&
                !current.adapterSaveError && !current.routed &&
                !current.exitPeer && current.exitState == LEASE_NONE;
            if (!current.adapter) return 0;
            if (action == CARD_START) return !current.routed && !current.exitPeer &&
                !current.searching && !classic_udp(0, 19132, 19132);
            if (action == EXIT_SEARCH && d && d->exitOffered) return !current.routed && !current.exitPeer;
            if (action == EXIT_CONNECT && current.routed)
                return current.exitPeer == peer && current.exitState == LEASE_READY &&
                    !classic_network(HOST_START, NULL);
            if (!action && current.exitState == LEASE_FAILED)
                return current.routed && current.exitPeer == peer && (!d || !d->exitOffered);
            if (action == EXIT_STOP) return !current.routed && !current.exitPeer && current.exitState == LEASE_NONE;
        }
        Sleep(25);
    } while (GetTickCount() - start < 18000);
    return 0;
}

/* The controller destroys the real WSS stream after ARMED. Wait for a visible
 * countdown before either cancelling, observing an expired session or allowing
 * the worker to obtain a new ticket for the original installation. */
static int interruption(int expected, int cancel, int failure) {
    classic_snapshot(&current);
    if (current.state != HS_ON || !self_id() || !*self_id()) return 0;
    int original = current.self, loginDays = current.loginDays;
    int providing = current.providing, selected = current.exitPeer, always=current.adapterAlways;
    char identity[25];
    memcpy(identity, self_id(), sizeof identity);
    puts("ARMED");
    if (!ready(RETRYING, 0, 0, 0)) return 0;
    puts("RETRYING");
    if (cancel || failure) {
        if (cancel) classic_logout();
        return ready(SIGN_OUT, 0, 0, 0) && current.error == failure;
    }
    if (!ready(SIGN_IN, 0, 0, 0)) return 0;
    if (selected) {
        DWORD started=GetTickCount();
        while(!current.routed && GetTickCount()-started<8000) {
            Sleep(25);
            classic_snapshot(&current);
        }
    }
    return current.state == HS_ON && current.self == original && current.loginDays == loginDays &&
           self_id() && !memcmp(identity, self_id(), sizeof identity) &&
           current.directMode == expected && current.error == HS_OK && !current.retrySeconds &&
           !current.pingActive && !current.udpPort && current.adapterAlways==always && !current.adapterSaveError &&
           current.adapter == (always || selected) && current.routed == !!selected &&
           current.exitPeer == selected && current.exitState == (selected ? LEASE_READY : LEASE_NONE) &&
           current.providing == providing && !current.providerWaiting && !current.exitUsers;
}

static int serve(void) {
    char line[2 * 1280 + 32];
    int expect_rejection = 0;
    if (!settings()) return 16;
    if (!login(&expect_rejection)) return 1;
    if (expect_rejection>=2) {
        DWORD began=GetTickCount();
        do {
            Sleep(25);
            classic_snapshot(&current);
        } while (!current.browserCode[0] && current.state==HS_LOGIN && GetTickCount()-began<8000);
        if (current.state!=HS_LOGIN || wcslen(current.browserCode)!=9 || current.browserCode[4]!='-') return 32;
        if (expect_rejection==3) {
            classic_logout();
            if (!ready(SIGN_OUT,0,0,0) || current.error!=HS_OK || current.browserCode[0]) return 33;
            puts("CANCELED");
            return 0;
        }
    } else if (expect_rejection) {
        if (!ready(SIGN_OUT, 0, 0, 0) || current.error != HS_ERROR_TLS) return 15;
        puts("TLS_REJECTED");
        return 0;
    }
    if (!ready(SIGN_IN, 0, 0, 0) || current.directMode != HS_DIRECT_ONCE || classic_set_retry(0) ||
        current.loginDays != 14 || classic_set_duration(24)) return 1;
    printf("READY %d\n", current.self);
    while (fgets(line, sizeof line, stdin)) {
        int peer, port, local;
        int days;
        if (!strcmp(line,"PIN\n")) {
            classic_snapshot(&current);
            const ClassicDevice *row=peer_row(current.self);
            if(!row)return 34;
            int desired=!row->favorite;
            if(!classic_reload(row))return 35;
            DWORD start=GetTickCount();
            do{
                Sleep(30);
                classic_snapshot(&current);
            }while(current.refreshing && GetTickCount()-start<6000);
            row=peer_row(current.self);
            if(current.error || !row || row->favorite!=desired)return 36;
            printf("PIN %d\n",row->favorite);
        } else if (sscanf(line, "DAYS %d", &days) == 1) {
            if (!classic_set_duration(days)) return 26;
            DWORD started=GetTickCount();
            do {
                Sleep(25);
                classic_snapshot(&current);
            } while (current.durationBusy && GetTickCount()-started < 5000);
            if (current.state!=HS_ON || current.durationBusy || current.error || current.loginDays!=days) return 27;
            printf("DAYS %d\n",current.loginDays);
        } else if (!strcmp(line, "UPDATE_COMPAT\n") || !strcmp(line, "UPDATE_STANDARD\n")) {
            if (!check_release(!strcmp(line, "UPDATE_COMPAT\n"))) return 24;
            printf("CHECKED %d\n", current.updateSerial);
        } else if (!strncmp(line, "PAIR ", 5)) {
            if (!transfer_step(line + 5)) {
                fprintf(stderr, "Pairing failed: status=%d online=%d busy=%d joined=%d\n",
                    room.status, room.online, room.busy, room.joined);
                return 23;
            }
            puts("PAIR_OK");
        } else if (!strncmp(line, "CARD ", 5)) {
            if (!card_step(line + 5)) {
                classic_snapshot(&current);
                fprintf(stderr, "Mock adapter failed: adapter=%d error=%d peer=%d state=%d routed=%d host=%d users=%d\n",
                    current.adapter, current.adapterError, current.exitPeer, current.exitState, current.routed,
                    current.providing, current.exitUsers);
                return 25;
            }
            puts("CARD_OK");
        } else if (sscanf(line, "PING %d", &peer) == 1) {
            if (!ready(DISCOVER, peer, 0, 0)) return 2;
            if (!classic_ping(peer) || !ready(PING, peer, 0, 0)) return 3;
            printf("PING %d %d\n", current.pingPeer, current.pingMs);
        } else if (sscanf(line, "SERIES %d %d", &peer, &port) == 2) {
            if (!series(peer, port)) return 17;
            printf("SERIES %d %d\n", current.pingSent, current.pingReceived);
        } else if (sscanf(line, "MODE %d", &peer) == 1) {
            if (!classic_set_direct(peer) || !ready(MODE, peer, 0, 0)) return 18;
            printf("MODE %d\n", current.directMode);
        } else if (sscanf(line, "INTERRUPT %d", &peer) == 1) {
            if (!interruption(peer, 0, 0)) return 19;
            printf("RESTORED %d %d\n", current.self, current.directMode);
        } else if (!strcmp(line, "CANCEL\n")) {
            if (!interruption(0, 1, 0)) return 20;
            puts("CANCELLED");
        } else if (!strcmp(line, "EXPIRE\n")) {
            if (!interruption(0, 0, HS_ERROR_LOGIN)) return 21;
            puts("EXPIRED");
        } else if (!strcmp(line, "MALFORMED\n")) {
            if (!interruption(0, 0, HS_ERROR_DEVICE)) return 29;
            puts("REJECTED");
        } else if (sscanf(line, "RELAY %d", &peer) == 1) {
            if (!ready(RELAY, peer, 0, 0)) return 22;
            puts("RELAY");
        } else if (sscanf(line, "FALLBACK %d", &peer) == 1) {
            if (!ready(FALLBACK, peer, 0, 0)) return 30;
            puts("FALLBACK");
        } else if (sscanf(line, "PROVIDER_DIRECT %d", &peer) == 1) {
            if(!ready(PROVIDER_DIRECT,peer,0,0))return 37;
            puts("PROVIDER_DIRECT");
        } else if (sscanf(line, "DIRECT %d", &peer) == 1) {
            if (!ready(DIRECT, peer, 0, 0)) return 11;
            puts("DIRECT");
        } else if (sscanf(line, "DENY %d %d %d", &peer, &port, &local) == 3) {
            if (!ready(DISCOVER, peer, 1, 0)) return 12;
            if (!classic_udp(peer, port, local) || !ready(DENIED, 0, 0, 0)) return 13;
            puts("DENIED");
        } else if (!strcmp(line, "REVOKED\n")) {
            if (!ready(DENIED, 0, 0, 0)) return 14;
            puts("REVOKED");
        } else if (sscanf(line, "HOST %d", &port) == 1) {
            if (!classic_udp(0, port, port) || !ready(UDP, 0, port, port)) return 4;
            puts("HOST");
        } else if (sscanf(line, "JOIN %d %d %d", &peer, &port, &local) == 3) {
            if (!ready(DISCOVER, peer, 1, 0)) return 5;
            if (!classic_udp(peer, port, local) || !ready(UDP, peer, port, local)) return 6;
            puts("JOIN");
        } else if (!strcmp(line, "STOP\n")) {
            if (!classic_udp(0, 0, 0) || !ready(UDP, 0, 0, 0)) return 7;
            puts("STOP");
        } else if (!strcmp(line, "CLOSE\n")) {
            return 0;
        } else {
            return 8;
        }
    }
    return 9;
}

int main(void) {
    int code;
    setvbuf(stdout, NULL, _IONBF, 0);
    code = serve();
    if (code) {
        classic_snapshot(&current);
        fprintf(stderr, "Step %d failed (state=%d error=%d devices=%d mode=%d ping=%d received=%d/%d)\n",
            code, current.state, current.error, current.count, current.directMode, current.pingMs,
            current.pingReceived, current.pingSent);
    }
    classic_logout();
    if (!ready(SIGN_OUT, 0, 0, 0) && !code) code = 10;
    classic_shutdown();
    SecureZeroMemory(&room, sizeof room);
    if (!code) puts("CLOSED");
    return code;
}
