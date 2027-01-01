/* HTTPS commands, one ticket-authenticated WSS, and public downloads.
 * All require a verified chain, host name, time and the embedded CA set.
 * No credentials are written to disk or sent to a redirect. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <mbedtls/ssl.h>
#include <mbedtls/threading.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/sha1.h>
#include <mbedtls/base64.h>
#include <mbedtls/platform_util.h>
#include <psa/crypto.h>
#include "classic.h"
#include "wire.h"
#include "direct.h"

#ifdef CLASSIC_LOOPBACK_TEST
#define HOST "classic.example.test"
#define SITE HOST
#define CONNECT_TO(host) "127.0.0.1"
#define PORT classic_test_port
#else
#define HOST "v2.haha2.cc.cd"
#define SITE "haha2.cc.cd" /* public pages, without account data */
#define CONNECT_TO(host) (own_host(host)?HOST:(host))
#define PORT 443
#endif
#define LIMIT (2 * 1024 * 1024)
#define LARGEST (64 * 1024 * 1024) /* of a download */
#define FIRST "HTTP/1.1 "
#define COOKIE "__Host-p2plink="
#define BODY_TIMEOUT 10000
typedef struct {
    SOCKET fd;
    mbedtls_ssl_context ssl;
    DWORD start, limit;
    int worker; /* gives up when the connection is cancelled */
    int err;
} Stream;
static Stream ws;
static volatile unsigned long connected_ipv4;
static DWORD last_rx;
static int err; /* of the network worker */
static char session[65], owner[25]; /* of the network worker, or the account below */
static mbedtls_ssl_config config;
static mbedtls_x509_crt chain;
static mbedtls_ctr_drbg_context drbg;
static mbedtls_entropy_context entropy;

/* ---- the sign-in that all threads share ---- */

static CRITICAL_SECTION guard;
static struct {
    WireLogin login;
    unsigned number, last;
    int expired, english;
    DWORD sampled, sample; /* one recent round trip, for the next request */
} signed_in;

static void mutex_init(mbedtls_threading_mutex_t *m) {
    CRITICAL_SECTION *s = malloc(sizeof(*s));
    if (s) InitializeCriticalSection(s);
    m->section = s;
}
static void mutex_free(mbedtls_threading_mutex_t *m) {
    if (!m->section) return;
    DeleteCriticalSection(m->section);
    free(m->section);
    m->section = NULL;
}
static int mutex_lock(mbedtls_threading_mutex_t *m) {
    if (!m->section) return MBEDTLS_ERR_THREADING_BAD_INPUT_DATA;
    EnterCriticalSection(m->section);
    return 0;
}
static int mutex_unlock(mbedtls_threading_mutex_t *m) {
    if (!m->section) return MBEDTLS_ERR_THREADING_BAD_INPUT_DATA;
    LeaveCriticalSection(m->section);
    return 0;
}
/* Kept until the process ends. The first call comes before any other thread. */
static void prepare_locks(void) {
    static int done;
    if (done) return;
    done = 1;
    InitializeCriticalSection(&guard);
    mbedtls_threading_set_alt(mutex_init, mutex_free, mutex_lock, mutex_unlock);
}

#ifdef MBEDTLS_PLATFORM_GMTIME_R_ALT
/* MSVCRT keeps the result of gmtime for each thread. */
struct tm *mbedtls_platform_gmtime_r(const mbedtls_time_t *value, struct tm *out) {
    struct tm *utc = gmtime(value);
    if (!utc) return NULL;
    *out = *utc;
    return out;
}
#endif

int mbedtls_hardware_poll(void *ctx, unsigned char *buf, size_t n, size_t *used) {
    HCRYPTPROV key = 0;
    (void)ctx;
    *used = 0;
    if (n > 65536 || !CryptAcquireContextW(&key, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
        return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    BOOL ok = CryptGenRandom(key, (DWORD)n, buf);
    CryptReleaseContext(key, 0);
    if (!ok) return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    *used = n;
    return 0;
}

int classic_random(unsigned char *p, int n) {
    return n > 0 && n <= 1024 && mbedtls_ctr_drbg_random(&drbg, p, n) == 0;
}

int wire_error(void) { return err; }
static int cancelled(const Stream *s) { return s->worker && classic_cancelled(); }

int wire_init(void) {
    prepare_locks();
    err = HS_ERROR_TLS;
    ws.fd = INVALID_SOCKET;
    mbedtls_ssl_init(&ws.ssl);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_x509_crt_init(&chain);
    mbedtls_ssl_config_init(&config);
    HRSRC rs = FindResourceW(NULL, MAKEINTRESOURCEW(10), RT_RCDATA);
    if (!rs) return 0;
    const void *bytes = LockResource(LoadResource(NULL, rs));
    DWORD len = SizeofResource(NULL, rs);
    if (!bytes || !len || len > LIMIT) return 0;
    unsigned char *roots = calloc(1, len + 1);
    if (!roots) return 0;
    memcpy(roots, bytes, len);
    int result = mbedtls_x509_crt_parse(&chain, roots, len + 1);
    free(roots);
    if (result != 0 || psa_crypto_init() != PSA_SUCCESS ||
        mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, (const unsigned char *)"hahascale", 9) ||
        mbedtls_ssl_config_defaults(&config, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT))
        return 0;
    mbedtls_ssl_conf_min_tls_version(&config, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_ca_chain(&config, &chain, NULL);
    mbedtls_ssl_conf_authmode(&config, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_rng(&config, mbedtls_ctr_drbg_random, &drbg);
    err = HS_OK;
    return 1;
}

static void destroy(Stream *s) {
    if (s->fd != INVALID_SOCKET) closesocket(s->fd);
    s->fd = INVALID_SOCKET;
    mbedtls_ssl_free(&s->ssl);
}

void wire_close(void) { connected_ipv4=0; destroy(&ws); }
void wire_free(void) {
    wire_close();
    mbedtls_ssl_config_free(&config);
    mbedtls_x509_crt_free(&chain);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_psa_crypto_free();
    SecureZeroMemory(session, sizeof(session));
    SecureZeroMemory(owner, sizeof(owner));
    wire_forget();
}

static int send_cb(void *ctx, const unsigned char *data, size_t n) {
    int count = send(((Stream *)ctx)->fd, (const char *)data, (int)n, 0);
    if (count >= 0) return count;
    return WSAGetLastError() == WSAEWOULDBLOCK ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}
static int read_cb(void *ctx, unsigned char *data, size_t n) {
    int count = recv(((Stream *)ctx)->fd, (char *)data, (int)n, 0);
    if (count >= 0) return count;
    return WSAGetLastError() == WSAEWOULDBLOCK ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}
static int wait_ready(Stream *s, int writing, int ms) {
    fd_set io, errors;
    FD_ZERO(&io); FD_ZERO(&errors);
    FD_SET(s->fd, &io); FD_SET(s->fd, &errors);
    struct timeval timeout = {ms/1000, (ms%1000)*1000};
    int n = select(0, writing ? NULL : &io, writing ? &io : NULL, &errors, &timeout);
    return n < 0 || FD_ISSET(s->fd, &errors) ? -1 : n;
}
static int retry(Stream *s, int code) {
    if (code != MBEDTLS_ERR_SSL_WANT_WRITE && code != MBEDTLS_ERR_SSL_WANT_READ) return 0;
    while (!cancelled(s) && GetTickCount() - s->start < s->limit) {
        int r = wait_ready(s, code == MBEDTLS_ERR_SSL_WANT_WRITE, 100);
        if (r != 0) return r > 0;
    }
    if (!cancelled(s)) s->err = HS_ERROR_TIMEOUT;
    return 0;
}

static int own_host(const char *host) { return !strcmp(host,HOST) || !strcmp(host,SITE); }
static int dial_over(Stream *s,const char *host,int worker,DWORD limit,int family) {
    unsigned long known = own_host(host) && family==AF_INET?connected_ipv4:0;
    s->fd = INVALID_SOCKET;
    mbedtls_ssl_init(&s->ssl);
    s->worker = worker; s->limit = limit;
    s->err = HS_ERROR_NETWORK;
    if (cancelled(s)) return 0;
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    /* Bind every control request to the current authenticated socket's
     * address. Its /32 bypass is the only exception for this host when
     * exit routing is enabled. Keep verifying the original TLS name. */
    struct sockaddr_in fixed={0};
    struct addrinfo entry={0};
    if (known) {
        fixed.sin_family=AF_INET;
        fixed.sin_addr.s_addr=known;
        entry.ai_addr=(struct sockaddr*)&fixed;
        entry.ai_addrlen=sizeof(fixed);
        res=&entry;
    } else if (getaddrinfo(CONNECT_TO(host), NULL, &hints, &res) || !res) return 0;
    s->start = GetTickCount();
    for (struct addrinfo *it = res; it && !cancelled(s); it = it->ai_next) {
        if (it->ai_addrlen != (family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6))) continue;
        struct sockaddr_storage addr = {0};
        memcpy(&addr, it->ai_addr, it->ai_addrlen);
        ((struct sockaddr_in *)&addr)->sin_port = htons(PORT); /* at the same place in both */
        s->fd = socket(family, SOCK_STREAM, IPPROTO_TCP);
        if (s->fd == INVALID_SOCKET) break;
        u_long nonblock = 1;
        if (ioctlsocket(s->fd, FIONBIO, &nonblock) == 0 &&
            (!connect(s->fd, (const struct sockaddr *)&addr, (int)it->ai_addrlen) ||
             (WSAGetLastError() == WSAEWOULDBLOCK && retry(s, MBEDTLS_ERR_SSL_WANT_WRITE)))) break;
        closesocket(s->fd);
        s->fd = INVALID_SOCKET;
    }
    if (res!=&entry) freeaddrinfo(res);
    if (s->fd == INVALID_SOCKET) return 0;
    BOOL flag = TRUE;
    setsockopt(s->fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&flag, sizeof(flag));
    s->err = HS_ERROR_TLS;
    if (mbedtls_ssl_setup(&s->ssl, &config) || mbedtls_ssl_set_hostname(&s->ssl, host)) return 0;
    mbedtls_ssl_set_bio(&s->ssl, s, send_cb, read_cb, NULL);
    int rc;
    while ((rc = mbedtls_ssl_handshake(&s->ssl)) != 0) if (!retry(s, rc)) return 0;
    if (mbedtls_ssl_get_verify_result(&s->ssl) != 0) return 0;
    s->err = HS_ERROR_NETWORK;
    return 1;
}
static int dial(Stream *s,const char *host,int worker,DWORD limit) { return dial_over(s,host,worker,limit,AF_INET); }
int wire_reach(int v6) {
    Stream s;
    DWORD from = GetTickCount();
    int ok = dial_over(&s,HOST,0,5000,v6?AF_INET6:AF_INET);
    destroy(&s);
    return ok ? (int)(GetTickCount()-from) : -1;
}
static int send_all(Stream *s, const unsigned char *p, size_t n) {
    while (n && !cancelled(s)) {
        int count = mbedtls_ssl_write(&s->ssl, p, n);
        if (count > 0) { n -= count; p += count; }
        else if (!retry(s, count)) return 0;
    }
    return n == 0;
}
static int exact(Stream *s, void *buf, size_t n) {
    unsigned char *p = buf;
    while (n && !cancelled(s)) {
        int count = mbedtls_ssl_read(&s->ssl, p, n);
        if (count > 0) { n -= count; p += count; }
        else if (!retry(s, count)) { if (s->err!=HS_ERROR_TIMEOUT) s->err=HS_ERROR_NETWORK; return 0; }
    }
    if (n) s->err=HS_ERROR_NETWORK;
    return n == 0;
}
static int line(Stream *s, char *p, int size) {
    char c;
    while (size-- > 1 && exact(s, &c, 1)) {
        if (c == '\r') { *p = 0; return exact(s, &c, 1) && c == '\n'; }
        if ((unsigned char)c < 32 && c != '\t') break;
        *p++ = c;
    }
    return 0;
}

static int is_token(const char *p, size_t n) {
    if (n != 43) return 0;
    while (n--) if (!isalnum((unsigned char)p[n]) && p[n] != '_' && p[n] != '-') return 0;
    return 1;
}
static long long unix_ms(void) {
    FILETIME t;
    GetSystemTimeAsFileTime(&t);
    return (long long)((((ULONGLONG)t.dwHighDateTime << 32) | t.dwLowDateTime) / 10000 - 11644473600000ULL);
}
/* The sign-in cookie. An empty token clears it. Other cookies are ignored. */
typedef struct { int found; char token[44]; long long until; } Cookie;
static void read_cookie(char *p, Cookie *out) {
    int secure = 0, hidden = 0, root = 0;
    Cookie c = {1, "", 0};
    size_t n = strcspn(p, ";");
    if (strncmp(p, COOKIE, sizeof(COOKIE)-1)) return;
    char *value = p + sizeof(COOKIE)-1;
    n -= sizeof(COOKIE)-1;
    if (n && !is_token(value, n)) return;
    memcpy(c.token, value, n);
    for (p = value + n; *p == ';';) {
        p++;
        p += strspn(p, " ");
        n = strcspn(p, ";");
        char part[64];
        if (n < sizeof(part)) {
            memcpy(part, p, n); part[n] = 0;
            if (!stricmp(part, "secure")) secure = 1;
            else if (!stricmp(part, "httponly")) hidden = 1;
            else if (!strnicmp(part, "path=", 5)) root = !strcmp(part+5, "/");
            else if (!strnicmp(part, "domain", 6)) return;
            else if (!strnicmp(part, "max-age=", 8)) {
                long seconds = atol(part+8);
                c.until = unix_ms() + (long long)min(seconds, 800*86400L) * 1000;
            }
        }
        p += n;
    }
    if (secure && hidden && root) *out = c;
}

typedef struct { int status, length; int sent; Cookie cookie; char location[2048]; } Head; /* sent: a Set-Cookie line */
/* The head of an answer. accept: of a WebSocket upgrade. */
static int read_head(Stream *s, const char *accept, Head *h) {
    char buf[16384]; /* GitHub sends lines above 4096 */
    int upgraded = 0, connected = 0, matched = 0, chunked = 0, bytes = -1;
    memset(h, 0, sizeof(*h));
    /* Invalid framing and invalid JSON are protocol errors. A failed read
     * in exact() overrides this only for interrupted transport. */
    s->err = HS_ERROR_DEVICE;
    if (!line(s, buf, sizeof(buf)) || strncmp(buf, FIRST, 9) || strspn(buf+9, "0123456789") != 3 ||
        (buf[12] && buf[12] != ' ')) return 0;
    h->status = atoi(buf+9);
    for (int k = 0; k < 80; ++k) {
        if (!line(s, buf, sizeof(buf))) return 0;
        if (!*buf) {
            h->length = bytes;
            if (accept) return h->status != 101 ||
                (upgraded == 1 && connected == 1 && matched == 1 && bytes < 1 && !chunked);
            return (bytes >= 0) != chunked;
        }
        char *value = strchr(buf, ':');
        if (!value) return 0;
        *value++ = 0;
        value += strspn(value, " \t");
        if (!stricmp(buf,"Content-Length")) {
            if (bytes >= 0 || !*value || strlen(value) > 8 || value[strspn(value,"0123456789")]) return 0;
            bytes = atoi(value);
            if (bytes > LARGEST) return 0;
        } else if (!stricmp(buf,"Transfer-Encoding")) {
            if (chunked || stricmp(value,"chunked")) return 0;
            chunked = 1;
        } else if (!stricmp(buf,"Set-Cookie")) {
            h->sent = 1;
            read_cookie(value, &h->cookie);
            SecureZeroMemory(buf, sizeof(buf));
        } else if (!stricmp(buf,"Location") && strlen(value)<sizeof(h->location)) strcpy(h->location,value);
        else if (accept && !stricmp(buf, "Upgrade") && !stricmp(value,"websocket")) upgraded++;
        else if (accept && !stricmp(buf, "Connection") && !stricmp(value,"upgrade")) connected++;
        else if (accept && !stricmp(buf, "Sec-WebSocket-Accept") && !strcmp(value,accept)) matched++;
        else if (accept && (!stricmp(buf,"Sec-WebSocket-Extensions") || !stricmp(buf,"Sec-WebSocket-Protocol"))) return 0;
    }
    return 0;
}
/* Session expiry, denied enrollment and quota exhaustion must not become an
 * automatic retry loop. Only transport and 5xx can retry. */
static int refusal(int status, int login) {
    if (status == 401 || (login && status == 403)) return HS_ERROR_LOGIN;
    return status >= 500 && status < 600 ? HS_ERROR_NETWORK : HS_ERROR_DEVICE;
}

/* The body, followed by a zero. The caller frees it. */
static char *read_body(Stream *s, int n, int limit, size_t *length, void (*progress)(int)) {
    if (n>limit) return NULL;
    size_t capacity = (size_t)(n < 0 ? limit : n);
    char *buf = calloc(1, capacity + 1);
    if (!buf) return NULL;
    size_t used = 0;
    if (n >= 0) {
        while (used < capacity) {
            size_t part = min(capacity - used, 65536);
            if (!exact(s, buf + used, part)) goto failed;
            used += part;
            if (progress) progress((int)used);
        }
    } else {
        for (int i = 0;; ++i) {
            char size[32];
            if (i > 8192 || !line(s, size, sizeof(size)) || !*size || strlen(size) > 8 ||
                size[strspn(size,"0123456789ABCDEFabcdef")]) goto failed;
            unsigned long k = strtoul(size, NULL, 16);
            if (k > capacity - used || !exact(s, buf + used, k) || !line(s, size, sizeof(size)) || size[0]) goto failed;
            used += k;
            if (progress) progress((int)used);
            if (!k) break;
        }
    }
    *length = used;
    return buf;
failed:
    SecureZeroMemory(buf, capacity + 1);
    free(buf);
    return NULL;
}
static cJSON *read_json(Stream *s, int n, int limit) {
    size_t used = 0;
    char *buf = read_body(s, n, limit, &used, NULL);
    if (!buf) return NULL;
    cJSON *result = used && !memchr(buf, 0, used)?cJSON_ParseWithLengthOpts(buf, used + 1, NULL, 1):NULL;
    SecureZeroMemory(buf, used + 1);
    free(buf);
    return result;
}

void wire_bind(const char *id) {
    if (id && strlen(id)==24 && strspn(id,"abcdef0123456789")==24) memcpy(owner,id,25);
}

static int send_request(Stream *s, const char *path, const char *json, const char *extra) {
    char buf[1200];
    int n = snprintf(buf,sizeof(buf),
        "%s /api/%s HTTP/1.1\r\nHost: " HOST "\r\nUser-Agent: hahascale/" CLASSIC_VERSION " (Windows)\r\n"
        "X-P2P-Link: 1\r\nX-P2P-Client: windows\r\nX-P2P-Version: " CLASSIC_VERSION "\r\nConnection: close\r\n"
        "%sContent-Type: application/json\r\nContent-Length: %u\r\n\r\n",
        json ? "POST":"GET",path,extra,json?(unsigned)strlen(json):0);
    int ok = n > 0 && n < (int)sizeof(buf) && send_all(s,(unsigned char*)buf,n) &&
        (!json || send_all(s,(const unsigned char*)json,strlen(json)));
    SecureZeroMemory(buf,sizeof(buf));
    return ok;
}

cJSON *wire_api(const char *relative, const char *json) {
    Stream s;
    Head head;
    int poll = !strcmp(relative,"device-login/poll");
    int cancel = !strcmp(relative,"device-login/cancel");
    int login = !strcmp(relative,"login");
    int unbound = login || !strcmp(relative,"salt") || poll || cancel || !strcmp(relative,"device-login/start");
    int leaving = cancel || !strcmp(relative,"logout");
    cJSON *result = NULL;
    char extra[256] = "";
    EnterCriticalSection(&guard);
    int known = owner[0] && session[0];
    if (!unbound) snprintf(extra,sizeof(extra),"Cookie: %s\r\nX-P2P-Account: %s\r\n",session,owner);
    LeaveCriticalSection(&guard);
    if (!unbound && !known) return NULL;
    if (dial(&s,HOST,!leaving,leaving?2000:BODY_TIMEOUT) && send_request(&s,relative,json,extra) &&
        read_head(&s,NULL,&head)) {
        if (head.status != 200) {
            s.err = refusal(head.status,login || poll);
            /* The person is told to sign in again, not to wait. */
            if (head.status == 401 && !unbound) {
                EnterCriticalSection(&guard);
                if (signed_in.number && !strcmp(owner,signed_in.login.account)) signed_in.expired = 1;
                LeaveCriticalSection(&guard);
            }
        } else if ((login || poll) && (head.sent != head.cookie.found || (head.sent && (!head.cookie.token[0] || *session)) ||
                                       (login && !head.sent))) s.err = HS_ERROR_DEVICE;
        else {
            if ((login || poll) && head.sent) snprintf(session,sizeof(session),COOKIE "%s",head.cookie.token);
            result = read_json(&s,head.length,LIMIT);
        }
        SecureZeroMemory(&head,sizeof(head));
    }
    if (poll && result) {
        cJSON *status=cJSON_GetObjectItemCaseSensitive(result,"status");
        int approved=cJSON_IsString(status) && !strcmp(status->valuestring,"approved");
        if (approved != (session[0]!=0)) {
            cJSON_Delete(result);result=NULL;s.err=HS_ERROR_LOGIN;
        }
    }
    err = s.err == HS_ERROR_TIMEOUT ? HS_ERROR_NETWORK : s.err;
    SecureZeroMemory(extra,sizeof(extra));
    destroy(&s);
    return result;
}

unsigned wire_account(WireLogin *out) {
    EnterCriticalSection(&guard);
    unsigned n = signed_in.number;
    if (out) *out = signed_in.login;
    LeaveCriticalSection(&guard);
    return n;
}
/* The worker uses the same one, also after it was extended. */
static void use_login(void) {
    snprintf(session,sizeof(session),COOKIE "%s",signed_in.login.token);
    memcpy(owner,signed_in.login.account,sizeof(owner));
}
unsigned wire_restore(const WireLogin *login) {
    EnterCriticalSection(&guard);
    signed_in.login = *login;
    signed_in.number = ++signed_in.last;
    signed_in.expired = 0; signed_in.sampled = 0;
    use_login();
    unsigned n = signed_in.number;
    LeaveCriticalSection(&guard);
    return n;
}
void wire_forget(void) {
    EnterCriticalSection(&guard);
    SecureZeroMemory(&signed_in.login,sizeof(signed_in.login));
    signed_in.number = 0; signed_in.expired = 0; signed_in.sampled = 0;
    SecureZeroMemory(session,sizeof(session));
    SecureZeroMemory(owner,sizeof(owner));
    LeaveCriticalSection(&guard);
}
int wire_expired(void) {
    EnterCriticalSection(&guard);
    int v = signed_in.expired;
    LeaveCriticalSection(&guard);
    return v;
}
void wire_language(int english) { signed_in.english = english; }

/* The answer of a request that begins a sign-in leaves its cookie here. */
static struct { char token[44]; long long until; } arriving;
unsigned wire_adopt(const cJSON *reply) {
    const cJSON *user = cJSON_GetObjectItemCaseSensitive(reply,"user");
    const char *id = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(user,"id"));
    const char *name = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(user,"username"));
    const char *role = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(user,"role"));
    const char *mode = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(reply,"mode"));
    WireLogin login = {0};
    unsigned n = 0;
    EnterCriticalSection(&guard);
    strcpy(login.token,arriving.token);
    login.until = arriving.until;
    SecureZeroMemory(&arriving,sizeof(arriving));
    LeaveCriticalSection(&guard);
    if (login.token[0] && id && strlen(id)==24 && strspn(id,"abcdef0123456789")==24 &&
        name && name[strspn(name," ")] && strlen(name)<sizeof(login.username) && mode && !strcmp(mode,"local") &&
        !cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(reply,"demo"))) {
        strcpy(login.account,id);
        strcpy(login.username,name);
        login.admin = role && !strcmp(role,"admin");
        n = wire_restore(&login);
    }
    SecureZeroMemory(&login,sizeof(login));
    return n;
}

void wire_call(WireReply *r, const char *path, const char *json, unsigned account) {
    Stream s;
    Head head = {0};
    char extra[400], sample[48] = "";
    int leaving = !strcmp(path,"logout") || !strcmp(path,"device-login/cancel");
    int own = !strcmp(path,"password") || !strcmp(path,"logout");
    int peer = !strcmp(path,"peer");
    memset(r,0,sizeof(*r));
    r->status = WIRE_OFFLINE;
    EnterCriticalSection(&guard);
    if (account && (account != signed_in.number || signed_in.expired)) {
        LeaveCriticalSection(&guard);
        r->status = 401;
        return;
    }
    int n = snprintf(extra,sizeof(extra),"Accept: application/json\r\nAccept-Language: %s\r\n",signed_in.english?"en":"zh");
    if (account) {
        /* Only the next request carries a recent sample from this sign-in. */
        if (signed_in.sampled && GetTickCount()-signed_in.sampled < 60000)
            snprintf(sample,sizeof(sample),"X-P2P-Latency-Ms: %u\r\n",(unsigned)signed_in.sample);
        signed_in.sampled = 0;
        snprintf(extra+n,sizeof(extra)-n,"X-P2P-Account: %s\r\nCookie: " COOKIE "%s\r\n%s",
                 signed_in.login.account,signed_in.login.token,sample);
    }
    LeaveCriticalSection(&guard);
    DWORD from = GetTickCount();
    int got = dial(&s,HOST,0,leaving?2000:peer?60000:15000) && send_request(&s,path,json,extra) && read_head(&s,NULL,&head);
    SecureZeroMemory(extra,sizeof(extra));
    if (got) {
        r->status = head.status;
        if (head.status < 300 || head.status >= 400) r->data = read_json(&s,head.length,LIMIT);
        const char *error = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(r->data,"error"));
        if (error) snprintf(r->error,sizeof(r->error),"%s",error);
        r->ok = head.status >= 200 && head.status < 300 && cJSON_IsObject(r->data) && !(error && *error);
        if (head.status >= 200 && head.status < 300 && !r->data)
            r->status = s.err == HS_ERROR_TIMEOUT ? WIRE_TIMEOUT : s.err == HS_ERROR_NETWORK ? WIRE_OFFLINE : WIRE_INVALID;
    } else if (s.err == HS_ERROR_TIMEOUT) r->status = WIRE_TIMEOUT;
    else if (s.err == HS_ERROR_DEVICE) r->status = WIRE_INVALID;
    destroy(&s);
    DWORD took = GetTickCount()-from;
    EnterCriticalSection(&guard);
    if (account && account == signed_in.number) {
        if (head.status == 401 || (head.status == 409 && !strcmp(path,"me"))) signed_in.expired = 1;
        if (r->ok && head.sent) {
            if (!head.cookie.found) { r->ok = 0; r->status = WIRE_INVALID; }
            else {
                strcpy(signed_in.login.token,head.cookie.token);
                signed_in.login.until = head.cookie.until;
                use_login();
                r->renewed = !own;
            }
        } else if (r->ok && !peer && !own && took <= 60000 && (!json || strlen(json) <= 8192) && head.length <= 16384) {
            signed_in.sampled = GetTickCount() | 1;
            signed_in.sample = took;
        }
    } else if (!account && r->ok && head.cookie.found) {
        strcpy(arriving.token,head.cookie.token);
        arriving.until = head.cookie.until;
    }
    LeaveCriticalSection(&guard);
    SecureZeroMemory(&head,sizeof(head));
}

void wire_end(const WireLogin *login) {
    Stream s;
    Head head;
    char extra[256];
    snprintf(extra,sizeof(extra),"Accept: application/json\r\nX-P2P-Account: %s\r\nCookie: " COOKIE "%s\r\n",login->account,login->token);
    if (dial(&s,HOST,0,2000) && send_request(&s,"logout","{}",extra)) read_head(&s,NULL,&head);
    destroy(&s);
    SecureZeroMemory(extra,sizeof(extra));
}

/* Do not pass cookies, account identifiers or a tunnel ticket to a
 * public endpoint. Accept a bounded JSON response without redirects. */
cJSON *wire_public(const char *path) {
    char request[200];
    Stream s;
    Head head;
    cJSON *result=NULL;
    int n=snprintf(request,sizeof(request),
        "GET %s HTTP/1.1\r\nHost: " SITE "\r\nConnection: close\r\nAccept: application/json\r\n\r\n",path);
    if (dial(&s,SITE,0,BODY_TIMEOUT) && send_all(&s,(unsigned char*)request,n) && read_head(&s,NULL,&head) && head.status==200)
        result=read_json(&s,head.length,32768);
    destroy(&s);
    return result;
}
/* GitHub keeps its files on hosts of its own. */
static int split(const char *url, char host[256], const char **path) {
    static const char ending[]=".githubusercontent.com";
    if (strncmp(url,"https://",8)) return 0;
    size_t n=strcspn(url+=8,"/");
    if (!n || n>255 || !url[n]) return 0;
    memcpy(host,url,n); host[n]=0;
    *path=url+n;
    for (const char *p=*path;*p;p++) if (*p<=32 || *p>126) return 0;
    return host[strspn(host,"abcdefghijklmnopqrstuvwxyz0123456789.-")]==0 &&
        (!strcmp(host,"github.com") || (n>=sizeof(ending) && !strcmp(host+n+1-sizeof(ending),ending)));
}
char *wire_get(const char *path, int github, int limit, unsigned ms, int *size, void (*progress)(int)) {
    char url[2048],request[2400],host[256]=SITE,*result=NULL;
    Head *head=malloc(sizeof(*head));
    if (!head) return NULL;
    snprintf(url,sizeof(url),"https://github.com%s",path);
    for (int i=0;i<5;i++) {
        Stream s;
        size_t used=0;
        if (github && !split(url,host,&path)) break;
        int n=snprintf(request,sizeof(request),
            "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: hahascale\r\n\r\n",path,host);
        int got=dial(&s,host,0,ms) && send_all(&s,(unsigned char*)request,n) && read_head(&s,NULL,head),status=got?head->status:0;
        if (status==200) result=read_body(&s,head->length,limit,&used,progress);
        destroy(&s);
        *size=(int)used;
        if (!github || (status!=301 && status!=302 && status!=303 && status!=307 && status!=308)) break;
        strcpy(url,head->location);
    }
    free(head);
    return result;
}
static int websocket_accept(const char *key, char expected[32]) {
    unsigned char hash[20];
    char material[96];
    size_t n = 0;
    int len = snprintf(material,sizeof(material),"%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11",key);
    // RFC 6455 upgrade marker. TLS verifies the server and protects the ticket.
    return len == 60 && !mbedtls_sha1((unsigned char*)material, 60, hash) &&
        !mbedtls_base64_encode((unsigned char*)expected,32,&n,hash,sizeof(hash)) && n==28;
}

static int upgrade(const char *token, unsigned long *server, unsigned long *lan) {
    unsigned char random[16], key[32];
    char accept[32], req[1024];
    size_t n = 0;
    if (!dial(&ws,HOST,1,BODY_TIMEOUT) || !classic_random(random,sizeof(random)) ||
        mbedtls_base64_encode(key,sizeof(key),&n,random,sizeof(random)) || n != 24 ||
        !websocket_accept((const char *)key,accept)) return 0;
    struct sockaddr_in addr;
    int length = sizeof(addr);
    if (getpeername(ws.fd,(struct sockaddr*)&addr,&length)) return 0;
    *server = addr.sin_addr.s_addr;
    if (getsockname(ws.fd,(struct sockaddr*)&addr,&length)) return 0;
    *lan = addr.sin_addr.s_addr;
    int len = snprintf(req,sizeof(req),
        "GET /api/tunnel/socket HTTP/1.1\r\nHost: " HOST "\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n"
        "Authorization: Bearer %s\r\n\r\n",key,token);
    Head head;
    int ok = len>0 && len<(int)sizeof(req) && send_all(&ws,(unsigned char*)req,len) && read_head(&ws,accept,&head);
    SecureZeroMemory(req,sizeof(req));
    if (ok && head.status != 101) ws.err = refusal(head.status,0);
    if (!ok || head.status != 101) return 0;
    connected_ipv4=*server;
    last_rx = GetTickCount();
    return 1;
}
int wire_open(const char *token, unsigned long *server, unsigned long *lan) {
    int ok = upgrade(token,server,lan);
    err = ws.err == HS_ERROR_TIMEOUT ? HS_ERROR_NETWORK : ws.err;
    return ok;
}

static int frame(int op, const unsigned char *data, int len) {
    unsigned char msg[2048+8], mask[4];
    if (len < 0 || len>2048 || !classic_random(mask,4)) return 0;
    int pos = 2;
    msg[0] = (unsigned char)(0x80|op);
    msg[1] = (unsigned char)(0x80|(len<126?len:126));
    if (len >= 126) { msg[pos++] = (unsigned char)(len>>8); msg[pos++] = (unsigned char)len; }
    memcpy(msg+pos,mask,4); pos += 4;
    for (int i=0; i<len; ++i) msg[pos+i]=data[i]^mask[i&3];
    ws.start = GetTickCount();
    return send_all(&ws,msg,pos+len);
}
int wire_write(const unsigned char *p,int len) { return frame(2,p,len); }

int wire_read(unsigned char packet[2049], int wait_ms) {
    unsigned char h[2];
    size_t used = 0;
    int first = 1;
    ws.start = GetTickCount();
    // The control server sends a ping every 12 seconds, even on idle tunnels.
    if (ws.start - last_rx > 40000u) return -1;
    for (int parts=0;parts<64;parts++) {
        if (!mbedtls_ssl_check_pending(&ws.ssl) && first) {
            int ready=wait_ready(&ws,0,wait_ms);
            if (ready<=0) return ready;
        }
        if (first && wait_ms < 1000) {
            // A socket may be readable for a TLS ticket or a partial record only.
            // Keep servicing UDP until the first frame byte actually arrives.
            int got=mbedtls_ssl_read(&ws.ssl,h,2);
            if (got==MBEDTLS_ERR_SSL_WANT_READ) return 0;
            if (got<=0 || (got==1 && !exact(&ws,h+1,1))) return -1;
        } else if (!exact(&ws,h,2)) return -1;
        if (h[0]&0x70 || h[1]&0x80) return -1;
        last_rx = GetTickCount();
        int op=h[0]&15, fin=h[0]&128, n=h[1];
        if (n==127 || (op>=8 && (n>125 || !fin))) return -1;
        if (n==126) {
            if (!exact(&ws,h,2)) return -1;
            n=h[0]*256+h[1];
            if (n<126) return -1;
        }
        if (op==9 || op==10) {
            unsigned char ctl[125];
            if (!exact(&ws,ctl,n) || (op==9 && !frame(10,ctl,n))) return -1;
            if (first) return 0;
            continue;
        }
        if (op != (first?2:0) || used+n>2048 || !exact(&ws,packet+used,n)) return -1;
        first=0;
        used+=n;
        if (fin) { packet[used]=0; return used?(int)used:-1; }
    }
    return -1;
}

int wire_selftest(void) {
    char expected[32];
    unsigned char bytes[16];
    if (!wire_init()) { wire_free(); return 0; }
    int ok = classic_random(bytes,16) && websocket_accept("dGhlIHNhbXBsZSBub25jZQ==",expected) &&
        !strcmp(expected,"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    Cookie c={0};
    char good[]=COOKIE "0123456789012345678901234567890123456789abc; Max-Age=60; Path=/; HttpOnly; Secure",
        domain[]=COOKIE "0123456789012345678901234567890123456789abc; Domain=x; Path=/; HttpOnly; Secure",
        plain[]=COOKIE "0123456789012345678901234567890123456789abc; Path=/; HttpOnly", other[]="invalid";
    read_cookie(domain,&c); read_cookie(plain,&c); read_cookie(other,&c);
    ok = ok && !c.found;
    read_cookie(good,&c);
    ok = ok && c.found && strlen(c.token)==43 && c.until>unix_ms();
    static const char *const strange[]={"http://github.com/","https://github.com.evil.test/","https://evil.test/github.com","https://github.com:1/",
        "https://a@github.com/","https://evilgithubusercontent.com/","https://.githubusercontent.com","https://github.com/a b","/x",""};
    const char *path;
    char host[256];
    ok = ok && split("https://github.com/a/b",host,&path) && !strcmp(path,"/a/b") &&
        split("https://release-assets.githubusercontent.com/x?y=1",host,&path) && !strcmp(host,"release-assets.githubusercontent.com");
    for (int i=0;i<10;i++) ok = ok && !split(strange[i],host,&path);
    wire_free();
    return ok;
}
