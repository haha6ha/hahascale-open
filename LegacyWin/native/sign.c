/* Ed25519 after TweetNaCl 20140427 (public domain, Bernstein, van Gastel,
 * Janssen, Lange, Schwabe, Smetsers), with SHA-512 of mbed TLS. See sign.h. */
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "sign.h"
#include "mbedtls/sha512.h"

typedef unsigned char Byte;
typedef int64_t Field[16];
static const Field zero,one={1},
    D={0x78a3,0x1359,0x4dca,0x75eb,0xd8ab,0x4141,0x0a4d,0x0070,0xe898,0x7779,0x4079,0x8cc7,0xfe73,0x2b6f,0x6cee,0x5203},
    D2={0xf159,0x26b2,0x9b94,0xebd6,0xb156,0x8283,0x149a,0x00e0,0xd130,0xeef3,0x80f2,0x198e,0xfce7,0x56df,0xd9dc,0x2406},
    X={0xd51a,0x8f25,0x2d60,0xc956,0xa7b2,0x9525,0xc760,0x692c,0xdc5c,0xfdd6,0xe231,0xc0a4,0x53fe,0xcd6e,0x36d3,0x2169},
    Y={0x6658,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666},
    I={0xa0b0,0x4a0e,0x1b27,0xc4ee,0xe478,0xad2f,0x1806,0x2f43,0xd7a7,0x3dfb,0x0099,0x2b4d,0xdf0b,0x4fc1,0x2480,0x2b83};
static const Byte L[32]={0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10};

static void copy(Field r,const Field a) { memmove(r,a,sizeof(Field)); }
static void carry(Field o) {
    for (int i=0;i<16;i++) {
        o[i]+=65536;
        int64_t c=o[i]>>16;
        o[(i+1)*(i<15)]+=c-1+37*(c-1)*(i==15);
        o[i]-=c*65536;
    }
}
static void swap(Field p,Field q,int b) {
    int64_t c=~(int64_t)(b-1);
    for (int i=0;i<16;i++) { int64_t t=c&(p[i]^q[i]); p[i]^=t; q[i]^=t; }
}
static void pack(Byte *o,const Field n) {
    Field m,t;
    copy(t,n); carry(t); carry(t); carry(t);
    for (int j=0;j<2;j++) {
        m[0]=t[0]-0xffed;
        for (int i=1;i<15;i++) { m[i]=t[i]-0xffff-((m[i-1]>>16)&1); m[i-1]&=0xffff; }
        m[15]=t[15]-0x7fff-((m[14]>>16)&1);
        int b=(int)((m[15]>>16)&1);
        m[14]&=0xffff;
        swap(t,m,1-b);
    }
    for (int i=0;i<16;i++) { o[2*i]=(Byte)t[i]; o[2*i+1]=(Byte)(t[i]>>8); }
}
static int differ(const Field a,const Field b) {
    Byte c[32],d[32];
    pack(c,a); pack(d,b);
    return memcmp(c,d,32)!=0;
}
static int parity(const Field a) { Byte d[32]; pack(d,a); return d[0]&1; }
static void add(Field o,const Field a,const Field b) { for (int i=0;i<16;i++) o[i]=a[i]+b[i]; }
static void sub(Field o,const Field a,const Field b) { for (int i=0;i<16;i++) o[i]=a[i]-b[i]; }
static void mul(Field o,const Field a,const Field b) {
    int64_t t[31]={0};
    for (int i=0;i<16;i++) for (int j=0;j<16;j++) t[i+j]+=a[i]*b[j];
    for (int i=0;i<15;i++) t[i]+=38*t[i+16];
    memcpy(o,t,sizeof(Field));
    carry(o); carry(o);
}
static void invert(Field o,const Field a) {
    Field c;
    copy(c,a);
    for (int i=253;i>=0;i--) { mul(c,c,c); if (i!=2 && i!=4) mul(c,c,a); }
    copy(o,c);
}
static void power(Field o,const Field a) { /* 2^252-3 */
    Field c;
    copy(c,a);
    for (int i=250;i>=0;i--) { mul(c,c,c); if (i!=1) mul(c,c,a); }
    copy(o,c);
}
static void plus(Field p[4],Field q[4]) {
    Field a,b,c,d,t,e,f,g,h;
    sub(a,p[1],p[0]); sub(t,q[1],q[0]); mul(a,a,t);
    add(b,p[0],p[1]); add(t,q[0],q[1]); mul(b,b,t);
    mul(c,p[3],q[3]); mul(c,c,D2);
    mul(d,p[2],q[2]); add(d,d,d);
    sub(e,b,a); sub(f,d,c); add(g,d,c); add(h,b,a);
    mul(p[0],e,f); mul(p[1],h,g); mul(p[2],g,f); mul(p[3],e,h);
}
static void write_point(Byte *r,Field p[4]) {
    Field tx,ty,z;
    invert(z,p[2]);
    mul(tx,p[0],z); mul(ty,p[1],z);
    pack(r,ty);
    r[31]^=parity(tx)<<7;
}
static void multiply(Field p[4],Field q[4],const Byte *s) {
    copy(p[0],zero); copy(p[1],one); copy(p[2],one); copy(p[3],zero);
    for (int i=255;i>=0;i--) {
        int b=(s[i/8]>>(i&7))&1;
        for (int j=0;j<4;j++) swap(p[j],q[j],b);
        plus(q,p); plus(p,p);
        for (int j=0;j<4;j++) swap(p[j],q[j],b);
    }
}
static void base(Field p[4],const Byte *s) {
    Field q[4];
    copy(q[0],X); copy(q[1],Y); copy(q[2],one); mul(q[3],X,Y);
    multiply(p,q,s);
}
static void reduce(Byte *r,int64_t x[64]) {
    int64_t c;
    for (int i=63;i>=32;i--) {
        int j;
        c=0;
        for (j=i-32;j<i-12;j++) {
            x[j]+=c-16*x[i]*L[j-(i-32)];
            c=(x[j]+128)>>8;
            x[j]-=c*256;
        }
        x[j]+=c; x[i]=0;
    }
    c=0;
    for (int j=0;j<32;j++) { x[j]+=c-(x[31]>>4)*L[j]; c=x[j]>>8; x[j]&=255; }
    for (int j=0;j<32;j++) x[j]-=c*L[j];
    for (int i=0;i<32;i++) { x[i+1]+=x[i]>>8; r[i]=(Byte)x[i]; }
}
static void reduce_hash(Byte *r) {
    int64_t x[64];
    for (int i=0;i<64;i++) x[i]=r[i];
    memset(r,0,64);
    reduce(r,x);
}
static int hash(Byte out[64],const void *a,int an,const void *b,int bn,const void *c,int cn) {
    mbedtls_sha512_context s;
    mbedtls_sha512_init(&s);
    int bad=mbedtls_sha512_starts(&s,0) || mbedtls_sha512_update(&s,a,an) || mbedtls_sha512_update(&s,b,bn) ||
        mbedtls_sha512_update(&s,c,cn) || mbedtls_sha512_finish(&s,out);
    mbedtls_sha512_free(&s);
    return !bad;
}
static int expand(Byte d[64],const Byte secret[32]) {
    if (!hash(d,secret,32,"",0,"",0)) return 0;
    d[0]&=248; d[31]&=127; d[31]|=64;
    return 1;
}
int sign_public(Byte key[32],const Byte secret[32]) {
    Byte d[64];
    Field p[4];
    if (!expand(d,secret)) return 0;
    base(p,d); write_point(key,p);
    SecureZeroMemory(d,sizeof(d));
    return 1;
}
int sign_make(Byte sig[64],const void *text,int n,const Byte secret[32]) {
    Byte d[64],h[64],r[64],key[32];
    int64_t x[64]={0};
    Field p[4];
    if (!sign_public(key,secret) || !expand(d,secret) || !hash(r,d+32,32,text,n,"",0)) return 0;
    reduce_hash(r);
    base(p,r); write_point(sig,p);
    if (!hash(h,sig,32,key,32,text,n)) return 0;
    reduce_hash(h);
    for (int i=0;i<32;i++) x[i]=r[i];
    for (int i=0;i<32;i++) for (int j=0;j<32;j++) x[i+j]+=h[i]*(int64_t)d[j];
    reduce(sig+32,x);
    SecureZeroMemory(d,sizeof(d)); SecureZeroMemory(r,sizeof(r)); SecureZeroMemory(x,sizeof(x));
    return 1;
}
static int read_negative(Field r[4],const Byte p[32]) {
    Field t,check,num,den,den2,den4,den6;
    copy(r[2],one);
    for (int i=0;i<16;i++) r[1][i]=p[2*i]+((int64_t)p[2*i+1]<<8);
    r[1][15]&=0x7fff;
    mul(num,r[1],r[1]); mul(den,num,D);
    sub(num,num,r[2]); add(den,r[2],den);
    mul(den2,den,den); mul(den4,den2,den2); mul(den6,den4,den2);
    mul(t,den6,num); mul(t,t,den);
    power(t,t);
    mul(t,t,num); mul(t,t,den); mul(t,t,den); mul(r[0],t,den);
    mul(check,r[0],r[0]); mul(check,check,den);
    if (differ(check,num)) mul(r[0],r[0],I);
    mul(check,r[0],r[0]); mul(check,check,den);
    if (differ(check,num)) return 0;
    if (parity(r[0])==p[31]>>7) sub(r[0],zero,r[0]);
    mul(r[3],r[0],r[1]);
    return 1;
}
int sign_check(const Byte sig[64],const void *text,int n,const Byte key[32]) {
    Byte h[64],t[32];
    Field p[4],q[4];
    int i=31;
    while (i && sig[32+i]==L[i]) i--;
    if (sig[32+i]>=L[i]) return 0; /* a second form of the same signature */
    if (!read_negative(q,key) || !hash(h,sig,32,key,32,text,n)) return 0;
    reduce_hash(h);
    multiply(p,q,h);
    base(q,sig+32);
    plus(p,q);
    write_point(t,p);
    return !memcmp(sig,t,32);
}
static void hex(Byte *out,const char *s) {
    for (;*s;s+=2) { char two[3]={s[0],s[1],0}; *out++=(Byte)strtoul(two,NULL,16); }
}
int sign_selftest(void) { /* RFC 8032, tests 1 and 2 */
    Byte secret[32],key[32],sig[64],got[64];
    hex(secret,"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    hex(key,"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    hex(sig,"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    if (!sign_public(got,secret) || memcmp(got,key,32) || !sign_make(got,"",0,secret) || memcmp(got,sig,64) ||
        !sign_check(sig,"",0,key) || sign_check(sig,"a",1,key)) return 0;
    hex(secret,"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    hex(key,"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    hex(sig,"92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    if (!sign_public(got,secret) || memcmp(got,key,32) || !sign_make(got,"\x72",1,secret) || memcmp(got,sig,64)) return 0;
    got[5]^=1;
    return sign_check(sig,"\x72",1,key) && !sign_check(got,"\x72",1,key);
}
