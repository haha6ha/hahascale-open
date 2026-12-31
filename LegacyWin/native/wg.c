/* WireGuard, as in the published protocol description. Mbed TLS supplies X25519
 * and ChaCha20-Poly1305. It has no BLAKE2s, which follows RFC 7693. */
#include <windows.h>
#include <ntsecapi.h>
#include <stdlib.h>
#include <string.h>
#include <mbedtls/chachapoly.h>
#include <mbedtls/constant_time.h>
#include <mbedtls/ecp.h>
#include "wg.h"
typedef unsigned char Byte;

enum { SESSIONS=8, WINDOW=1024, WAITING=64, INIT=148, RESPONSE=92, HANDSHAKES=10 };
enum { REKEY=120000, REJECT=180000, ATTEMPT=90000, RETRY=5000, KEEPALIVE=10000 };

static uint32_t load(const Byte *p) { return p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24; }
static void store(Byte *p,uint32_t n) { for (int i=0;i<4;i++) p[i]=(Byte)(n>>8*i); }

/* ---- BLAKE2s ---- */
typedef struct { uint32_t h[8],count; Byte block[64]; unsigned used,size; } Hash;
static const uint32_t start[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
static const Byte sigma[10][16]={
    {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},{14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
    {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},{7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
    {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},{2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
    {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},{13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
    {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},{10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0}};
static uint32_t ror(uint32_t v,int n) { return v>>n|v<<(32-n); }
static void compress(Hash *s,int last) {
    uint32_t v[16],m[16];
    for (int i=0;i<16;i++) m[i]=load(s->block+4*i);
    memcpy(v,s->h,32); memcpy(v+8,start,32);
    v[12]^=s->count;
    if (last) v[14]=~v[14];
    for (int r=0;r<10;r++) for (int i=0;i<8;i++) {
        int a=i&3,b=4+((i+(i>3))&3),c=8+((i+2*(i>3))&3),d=12+((i+3*(i>3))&3);
        v[a]+=v[b]+m[sigma[r][2*i]]; v[d]=ror(v[d]^v[a],16);
        v[c]+=v[d]; v[b]=ror(v[b]^v[c],12);
        v[a]+=v[b]+m[sigma[r][2*i+1]]; v[d]=ror(v[d]^v[a],8);
        v[c]+=v[d]; v[b]=ror(v[b]^v[c],7);
    }
    for (int i=0;i<8;i++) s->h[i]^=v[i]^v[i+8];
}
static void hash_add(Hash *s,const void *data,size_t n) {
    const Byte *p=data;
    while (n--) {
        if (s->used==64) { s->count+=64; compress(s,0); s->used=0; }
        s->block[s->used++]=*p++;
    }
}
static void hash_start(Hash *s,const Byte *key,size_t key_len,unsigned size) {
    memset(s,0,sizeof(*s));
    memcpy(s->h,start,32);
    s->h[0]^=0x01010000^(uint32_t)key_len<<8^size;
    s->size=size;
    if (key_len) { memcpy(s->block,key,key_len); s->used=64; }
}
static void hash_end(Hash *s,Byte *out) {
    Byte full[32];
    memset(s->block+s->used,0,64-s->used);
    s->count+=s->used;
    compress(s,1);
    for (int i=0;i<8;i++) store(full+4*i,s->h[i]);
    memcpy(out,full,s->size);
    SecureZeroMemory(full,sizeof(full));
    SecureZeroMemory(s,sizeof(*s));
}
void wg_hash(Byte out[32],const void *a,size_t an,const void *b,size_t bn,const void *c,size_t cn) {
    Hash s;
    hash_start(&s,NULL,0,32);
    hash_add(&s,a,an); hash_add(&s,b,bn); hash_add(&s,c,cn);
    hash_end(&s,out);
}
static void hmac(Byte out[32],const Byte key[32],const Byte *a,size_t an,const Byte *b,size_t bn) {
    Byte pad[64],inner[32];
    memset(pad,0x36,64);
    for (int i=0;i<32;i++) pad[i]^=key[i];
    wg_hash(inner,pad,64,a,an,b,bn);
    for (int i=0;i<64;i++) pad[i]^=0x36^0x5c;
    wg_hash(out,pad,64,inner,32,NULL,0);
    SecureZeroMemory(pad,sizeof(pad)); SecureZeroMemory(inner,sizeof(inner));
}
/* HKDF with up to three outputs. The first replaces the chaining key. */
static void derive(Byte chain[32],const Byte *input,size_t n,Byte *second,Byte *third) {
    Byte secret[32],two[32];
    hmac(secret,chain,input,n,NULL,0);
    hmac(chain,secret,(const Byte*)"\1",1,NULL,0);
    if (second) {
        hmac(two,secret,chain,32,(const Byte*)"\2",1);
        memcpy(second,two,32);
        if (third) hmac(third,secret,two,32,(const Byte*)"\3",1);
    }
    SecureZeroMemory(secret,32); SecureZeroMemory(two,32);
}
static void mix(Byte hash[32],const Byte *data,size_t n) { wg_hash(hash,hash,32,data,n,NULL,0); }

/* ---- Primitives of Mbed TLS ---- */
int wg_random(Byte *out,size_t n) { return RtlGenRandom(out,(ULONG)n)!=0; }
static int random_source(void *unused,Byte *out,size_t n) { (void)unused; return wg_random(out,n)?0:-1; }
/* A point of small order fails here, so no peer can force a known secret. */
static int multiply(Byte out[32],const Byte secret[32],const Byte *point) {
    mbedtls_ecp_keypair key;
    mbedtls_ecp_point from,to;
    size_t used;
    mbedtls_ecp_keypair_init(&key); mbedtls_ecp_point_init(&from); mbedtls_ecp_point_init(&to);
    int ok=!mbedtls_ecp_read_key(MBEDTLS_ECP_DP_CURVE25519,&key,secret,32) &&
        (!point || !mbedtls_ecp_point_read_binary(&key.MBEDTLS_PRIVATE(grp),&from,point,32)) &&
        !mbedtls_ecp_mul(&key.MBEDTLS_PRIVATE(grp),&to,&key.MBEDTLS_PRIVATE(d),
                         point?&from:&key.MBEDTLS_PRIVATE(grp).G,random_source,NULL) &&
        !mbedtls_ecp_point_write_binary(&key.MBEDTLS_PRIVATE(grp),&to,MBEDTLS_ECP_PF_UNCOMPRESSED,&used,out,32) && used==32;
    mbedtls_ecp_point_free(&from); mbedtls_ecp_point_free(&to); mbedtls_ecp_keypair_free(&key);
    return ok;
}
int wg_public(Byte out[32],const Byte secret[32]) { return multiply(out,secret,NULL); }
/* The tag follows the text. Works in place. */
static int cipher(int encrypt,const Byte key[32],uint64_t counter,const Byte *aad,size_t aad_len,
                  const Byte *in,size_t n,Byte *out) {
    Byte nonce[12]={0};
    mbedtls_chachapoly_context c;
    store(nonce+4,(uint32_t)counter); store(nonce+8,(uint32_t)(counter>>32));
    mbedtls_chachapoly_init(&c);
    int bad=mbedtls_chachapoly_setkey(&c,key);
    if (!bad) bad=encrypt ? mbedtls_chachapoly_encrypt_and_tag(&c,n,nonce,aad,aad_len,in,out,out+n)
                          : mbedtls_chachapoly_auth_decrypt(&c,n,nonce,aad,aad_len,in+n,in,out);
    mbedtls_chachapoly_free(&c);
    return !bad;
}

/* ---- Tunnel ---- */
typedef struct {
    int used;
    uint32_t own,peer;
    Byte send[32],receive[32];
    uint64_t sent,next,born;
    uint32_t window[WINDOW/32];
} Session;
typedef struct { int active; uint32_t index; Byte secret[32],hash[32],chain[32]; uint64_t sent; } Offer;
typedef struct Waiting { struct Waiting *next; int n; Byte packet[]; } Waiting;
struct Wg {
    Byte secret[32],own[32],peer[32],shared[32],stamp[12];
    uint32_t index;
    Offer offer[2];              /* the running handshake and the one before it */
    Session session[SESSIONS];
    uint32_t current;
    int initiator,waiting;
    Waiting *first,**last;
    uint64_t started,established,data_sent,data_received;
    uint64_t unanswered,owed;    /* since when, or 0 */
    uint64_t second;
    int handshakes;
};
static const Byte construction[]="Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const Byte identifier[]="WireGuard v1 zx2c4 Jason@zx2c4.com";

static void forget(Wg *w) {
    while (w->first) {
        Waiting *item=w->first;
        w->first=item->next;
        SecureZeroMemory(item->packet,item->n);
        free(item);
    }
    w->last=&w->first; w->waiting=0;
}
Wg *wg_new(const Byte secret[32],const Byte own[32],const Byte peer[32],uint32_t index,uint64_t now) {
    Wg *w=calloc(1,sizeof(*w));
    if (!w) return NULL;
    memcpy(w->secret,secret,32); memcpy(w->own,own,32); memcpy(w->peer,peer,32);
    w->index=index<<8; w->last=&w->first; w->second=w->established=now;
    if (!multiply(w->shared,secret,peer)) { wg_free(w); return NULL; }
    return w;
}
void wg_free(Wg *w) {
    if (!w) return;
    forget(w);
    SecureZeroMemory(w,sizeof(*w));
    free(w);
}
static Session *session(Wg *w,uint32_t index,uint64_t now) {
    Session *s=w->session+index%SESSIONS;
    if (s->used && now-s->born>REJECT) SecureZeroMemory(s,sizeof(*s));
    return s->used && s->own==index?s:NULL;
}
static void establish(Wg *w,uint32_t own,uint32_t peer,const Byte *send,const Byte *receive,int initiator,uint64_t now) {
    Session *s=w->session+own%SESSIONS;
    memset(s,0,sizeof(*s));
    s->used=1; s->own=own; s->peer=peer; s->born=w->established=now;
    memcpy(s->send,send,32); memcpy(s->receive,receive,32);
    w->initiator=initiator;
}
static uint32_t new_index(Wg *w) { return w->index=(w->index&~0xffu)|((w->index+1)&0xff); }
static void begin(Byte chain[32],Byte hash[32],const Byte responder[32]) {
    wg_hash(chain,construction,sizeof(construction)-1,NULL,0,NULL,0);
    wg_hash(hash,chain,32,identifier,sizeof(identifier)-1,NULL,0);
    mix(hash,responder,32);
}
static void mac1(Byte out[16],const Byte receiver[32],const Byte *message,size_t n) {
    Byte key[32];
    Hash s;
    wg_hash(key,"mac1----",8,receiver,32,NULL,0);
    hash_start(&s,key,32,16);
    hash_add(&s,message,n);
    hash_end(&s,out);
}
/* TAI64N. Never the same twice, although the clock of Windows is coarse. */
static void timestamp(Byte out[12]) {
    static volatile LONG lock;
    static uint64_t last;
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t=((uint64_t)ft.dwHighDateTime<<32|ft.dwLowDateTime)-116444736000000000ULL;
    while (InterlockedExchange(&lock,1)) Sleep(0);
    if (t<=last) t=last+1;
    last=t;
    InterlockedExchange(&lock,0);
    uint64_t seconds=t/10000000+(1ULL<<62)+37;
    uint32_t nano=(uint32_t)(t%10000000)*100;
    for (int i=0;i<8;i++) out[i]=(Byte)(seconds>>(56-8*i));
    for (int i=0;i<4;i++) out[8+i]=(Byte)(nano>>(24-8*i));
}
static int initiate(Wg *w,Byte *out,uint64_t now) {
    Byte key[32],shared[32],stamp[12];
    Offer o={0};
    int fresh=!w->offer[0].active,n=0;
    o.active=1; o.index=new_index(w); o.sent=now;
    memset(out,0,INIT);
    out[0]=1; store(out+4,o.index);
    begin(o.chain,o.hash,w->peer);
    if (wg_random(o.secret,32) && wg_public(out+8,o.secret) && multiply(shared,o.secret,w->peer)) {
        mix(o.hash,out+8,32);
        derive(o.chain,out+8,32,NULL,NULL);
        derive(o.chain,shared,32,key,NULL);
        cipher(1,key,0,o.hash,32,w->own,32,out+40);
        mix(o.hash,out+40,48);
        derive(o.chain,w->shared,32,key,NULL);
        timestamp(stamp);
        cipher(1,key,0,o.hash,32,stamp,12,out+88);
        mix(o.hash,out+88,28);
        mac1(out+116,w->peer,out,116);
        w->offer[1]=w->offer[0]; w->offer[0]=o;
        if (fresh) w->started=now;
        n=INIT;
    }
    SecureZeroMemory(&o,sizeof(o)); SecureZeroMemory(key,32); SecureZeroMemory(shared,32);
    return n;
}
static int respond(Wg *w,const Byte *in,Byte *out,uint64_t now) {
    Byte chain[32],hash[32],key[32],shared[32],text[32],secret[32],tail[32];
    int n=0;
    begin(chain,hash,w->own);
    mix(hash,in+8,32);
    derive(chain,in+8,32,NULL,NULL);
    if (!multiply(shared,w->secret,in+8)) goto done;
    derive(chain,shared,32,key,NULL);
    if (!cipher(0,key,0,hash,32,in+40,32,text) || mbedtls_ct_memcmp(text,w->peer,32)) goto done;
    mix(hash,in+40,48);
    derive(chain,w->shared,32,key,NULL);
    if (!cipher(0,key,0,hash,32,in+88,12,text) || memcmp(text,w->stamp,12)<=0) goto done;
    mix(hash,in+88,28);

    memset(out,0,RESPONSE);
    uint32_t own=new_index(w);
    out[0]=2; store(out+4,own); memcpy(out+8,in+4,4);
    if (!wg_random(secret,32) || !wg_public(out+12,secret) || !multiply(shared,secret,in+8)) goto done;
    mix(hash,out+12,32);
    derive(chain,out+12,32,NULL,NULL);
    derive(chain,shared,32,NULL,NULL);
    if (!multiply(shared,secret,w->peer)) goto done;
    derive(chain,shared,32,NULL,NULL);
    memset(shared,0,32); /* no preshared key */
    derive(chain,shared,32,tail,key);
    mix(hash,tail,32);
    cipher(1,key,0,hash,32,NULL,0,out+44);
    mac1(out+60,w->peer,out,60);
    memcpy(w->stamp,text,12);
    w->offer[1]=w->offer[0]; memset(w->offer,0,sizeof(*w->offer));
    derive(chain,NULL,0,key,NULL);
    establish(w,own,load(in+4),key,chain,0,now);
    n=RESPONSE;
done:
    SecureZeroMemory(chain,32); SecureZeroMemory(key,32); SecureZeroMemory(shared,32); SecureZeroMemory(secret,32);
    return n;
}
static int confirm(Wg *w,const Byte *in,uint64_t now) {
    Offer *o=NULL;
    Byte chain[32],hash[32],key[32],shared[32],tail[32];
    int ok=0;
    for (int i=0;i<2 && !o;i++) if (w->offer[i].active && w->offer[i].index==load(in+8)) o=w->offer+i;
    if (!o) return 0;
    memcpy(chain,o->chain,32); memcpy(hash,o->hash,32);
    mix(hash,in+12,32);
    derive(chain,in+12,32,NULL,NULL);
    if (!multiply(shared,o->secret,in+12)) goto done;
    derive(chain,shared,32,NULL,NULL);
    if (!multiply(shared,w->secret,in+12)) goto done;
    derive(chain,shared,32,NULL,NULL);
    memset(shared,0,32);
    derive(chain,shared,32,tail,key);
    mix(hash,tail,32);
    if (!cipher(0,key,0,hash,32,in+44,0,tail)) goto done;
    derive(chain,NULL,0,key,NULL);
    establish(w,o->index,load(in+4),chain,key,1,now);
    w->current=o->index;
    SecureZeroMemory(o,sizeof(*o));
    ok=1;
done:
    SecureZeroMemory(chain,32); SecureZeroMemory(key,32); SecureZeroMemory(shared,32);
    return ok;
}
static int encrypt(Wg *w,Session *s,const Byte *packet,int n,Byte *out,uint64_t now) {
    memset(out,0,16);
    out[0]=WG_DATA; store(out+4,s->peer);
    store(out+8,(uint32_t)s->sent); store(out+12,(uint32_t)(s->sent>>32));
    if (!cipher(1,s->send,s->sent++,NULL,0,packet,n,out+16)) return 0;
    w->owed=0;
    if (n) { w->data_sent=now; if (!w->unanswered) w->unanswered=now; }
    return n+WG_OVERHEAD;
}
int wg_seal(Wg *w,const Byte *packet,int n,Byte *out,uint64_t now) {
    if (n<1 || n>WG_PACKET_MAX) return 0;
    Session *s=session(w,w->current,now);
    if (s) return encrypt(w,s,packet,n,out,now);
    Waiting *item=w->waiting<WAITING?malloc(sizeof(*item)+n):NULL;
    if (item) {
        item->next=NULL; item->n=n; memcpy(item->packet,packet,n);
        *w->last=item; w->last=&item->next; w->waiting++;
    }
    return w->offer[0].active?0:initiate(w,out,now);
}
int wg_waiting(Wg *w,Byte *out,uint64_t now) {
    Session *s=session(w,w->current,now);
    Waiting *item=w->first;
    if (!s || !item) return 0;
    int n=encrypt(w,s,item->packet,item->n,out,now);
    if (!(w->first=item->next)) w->last=&w->first;
    w->waiting--;
    SecureZeroMemory(item->packet,item->n);
    free(item);
    return n;
}
/* next is one past the highest number that arrived. */
static int fresh_counter(const Session *s,uint64_t n) {
    return n>=s->next || (n+WINDOW>=s->next && !(s->window[n%WINDOW/32]>>n%32&1));
}
static void mark(Session *s,uint64_t n) {
    if (n>=s->next) {
        if (n-s->next>=WINDOW) memset(s->window,0,sizeof(s->window));
        else for (uint64_t i=s->next;i<n;i++) s->window[i%WINDOW/32]&=~(1u<<i%32);
        s->next=n+1;
    }
    s->window[n%WINDOW/32]|=1u<<n%32;
}
static int decrypt(Wg *w,const Byte *in,int n,Byte *packet,uint64_t now) {
    uint32_t index=load(in+4);
    uint64_t counter=load(in+8)|(uint64_t)load(in+12)<<32;
    Session *s=session(w,index,now);
    n-=WG_OVERHEAD;
    if (!s || counter>=UINT64_MAX-WINDOW || !fresh_counter(s,counter) ||
        !cipher(0,s->receive,counter,NULL,0,in+16,n,packet)) return -1;
    mark(s,counter);
    if (index!=w->current) {
        Session *old=session(w,w->current,now);
        if (!old || s->born>=old->born) w->current=index;
    }
    w->unanswered=0;
    if (!n) return 0;
    int length=n>=20 && packet[0]>>4==4 ? packet[2]<<8|packet[3] :
               n>=40 && packet[0]>>4==6 ? 40+(packet[4]<<8|packet[5]) : -1;
    if (length<1 || length>n) return -1;
    w->data_received=now;
    if (!w->owed) w->owed=now;
    return length;
}
int wg_open(Wg *w,const Byte *in,int n,Byte *packet,Byte *reply,int *reply_len,uint64_t now) {
    Byte mac[16];
    *reply_len=0;
    if (n<WG_OVERHEAD || n>WG_MESSAGE_MAX || in[1] || in[2] || in[3]) return -1;
    if (in[0]==WG_DATA) return decrypt(w,in,n,packet,now);
    if (!(in[0]==1 && n==INIT) && !(in[0]==2 && n==RESPONSE)) return -1;
    mac1(mac,w->own,in,n-32);
    if (mbedtls_ct_memcmp(mac,in+n-32,16)) return -1;
    if (now-w->second>=1000) { w->second=now; w->handshakes=0; }
    if (++w->handshakes>HANDSHAKES) return -1;
    if (in[0]==1) *reply_len=respond(w,in,reply,now);
    else if (confirm(w,in,now)) *reply_len=encrypt(w,session(w,w->current,now),NULL,0,reply,now);
    if (!*reply_len) return -1;
    w->unanswered=0;
    return 0;
}
int wg_tick(Wg *w,Byte *out,uint64_t now) {
    if (w->offer[0].active) {
        if (now-w->started>=ATTEMPT) {
            SecureZeroMemory(w->offer,sizeof(w->offer));
            forget(w);
            w->unanswered=0;
            return 0;
        }
        return now-w->offer[0].sent>=RETRY?initiate(w,out,now):0;
    }
    uint64_t age=now-w->established;
    if ((w->initiator && w->established<w->data_sent && age>=REKEY && age<REJECT) ||
        (w->initiator && w->established<w->data_received && age>=REJECT-KEEPALIVE-RETRY && age<REJECT) ||
        (w->unanswered && now-w->unanswered>=KEEPALIVE+RETRY)) {
        w->unanswered=0;
        return initiate(w,out,now);
    }
    if (w->owed && now-w->owed>=KEEPALIVE) {
        Session *s=session(w,w->current,now);
        w->owed=0;
        return s?encrypt(w,s,NULL,0,out,now):0;
    }
    return 0;
}

/* ---- Self-test ---- */
static int same(const Byte *value,int n,const char *hex) {
    static const char digits[]="0123456789abcdef";
    for (int i=0;i<n;i++) if (hex[2*i]!=digits[value[i]>>4] || hex[2*i+1]!=digits[value[i]&15]) return 0;
    return 1;
}
int wg_selftest(void) {
    Byte a[32],b[32],pa[32],pb[32],out[WG_MESSAGE_MAX],in[WG_MESSAGE_MAX],text[WG_MESSAGE_MAX];
    Byte packet[28]={0x45,0,0,28};
    int n,r,ok=0;
    uint64_t now=1000000;
    wg_hash(a,"abc",3,NULL,0,NULL,0); /* RFC 7693 */
    if (!same(a,32,"508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")) return 0;
    for (int i=0;i<32;i++) { a[i]=(Byte)i; b[i]=(Byte)(i+100); }
    if (!wg_public(pa,a) || !same(pa,32,"8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f") ||
        !wg_public(pb,b)) return 0;
    Wg *one=wg_new(a,pa,pb,1,now),*two=wg_new(b,pb,pa,1,now);
    memset(text,0,32);
    if (!one || !two || multiply(in,a,text)) goto done; /* point of order one */
    n=wg_seal(one,packet,28,out,now);
    if (n!=INIT || wg_open(two,out,n,text,in,&r,now) || r!=RESPONSE || wg_open(two,out,n,text,text,&n,now)!=-1) goto done;
    if (wg_open(one,in,r,text,out,&n,now) || n!=WG_OVERHEAD || wg_open(two,out,n,text,in,&r,now) || r) goto done;
    n=wg_waiting(one,out,now);
    if (n!=60 || wg_open(two,out,n,text,in,&r,now)!=28 || memcmp(text,packet,28)) goto done;
    if (wg_open(two,out,n,text,in,&r,now)!=-1) goto done; /* replay */
    n=wg_seal(two,packet,28,out,now);
    out[20]^=1;
    if (wg_open(one,out,n,text,in,&r,now)!=-1) goto done;
    out[20]^=1;
    ok=wg_open(one,out,n,text,in,&r,now)==28 && wg_seal(one,packet,28,out,now+REJECT+1)==INIT;
done:
    wg_free(one); wg_free(two);
    return ok;
}
