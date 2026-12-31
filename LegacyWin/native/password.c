/* scrypt, RFC 7914, with N=32768, r=8 and p=3. Needs 32 MB for a moment. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "mbedtls/pkcs5.h"
#include "password.h"
#define N 32768
#define P 3
#define WORDS 256 /* 128*r bytes */

#define R(a,b) (((a)<<(b))|((a)>>(32-(b))))
static void salsa(uint32_t b[16]) {
    uint32_t x[16];
    memcpy(x,b,64);
    for (int i=0;i<4;i++) {
#define Q(a,b,c,d) x[b]^=R(x[a]+x[d],7); x[c]^=R(x[b]+x[a],9); x[d]^=R(x[c]+x[b],13); x[a]^=R(x[d]+x[c],18);
        Q(0,4,8,12) Q(5,9,13,1) Q(10,14,2,6) Q(15,3,7,11)
        Q(0,1,2,3) Q(5,6,7,4) Q(10,11,8,9) Q(15,12,13,14)
    }
    for (int i=0;i<16;i++) b[i]+=x[i];
}
static void mix(uint32_t *b,uint32_t *y) {
    uint32_t x[16];
    memcpy(x,b+WORDS-16,64);
    for (int i=0;i<WORDS/16;i++) {
        for (int k=0;k<16;k++) x[k]^=b[16*i+k];
        salsa(x);
        memcpy(y+16*(i/2+(i&1)*WORDS/32),x,64);
    }
    memcpy(b,y,4*WORDS);
}
int password_proof(const char *password,const char *salt,char out[65]) {
    static const size_t size=4*WORDS*(size_t)N;
    uint32_t block[P][WORDS],y[WORDS];
    unsigned char key[32];
    uint32_t *v=VirtualAlloc(NULL,size,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    int ok=v && !mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256,(const unsigned char*)password,strlen(password),
        (const unsigned char*)salt,strlen(salt),1,sizeof(block),(unsigned char*)block);
    for (int p=0;ok && p<P;p++) {
        uint32_t *x=block[p];
        for (int i=0;i<N;i++) { memcpy(v+(size_t)i*WORDS,x,4*WORDS); mix(x,y); }
        for (int i=0;i<N;i++) {
            const uint32_t *w=v+(size_t)(x[WORDS-16]&(N-1))*WORDS;
            for (int k=0;k<WORDS;k++) x[k]^=w[k];
            mix(x,y);
        }
    }
    ok=ok && !mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256,(const unsigned char*)password,strlen(password),
        (unsigned char*)block,sizeof(block),1,sizeof(key),key);
    for (int i=0;ok && i<32;i++) snprintf(out+2*i,3,"%02x",key[i]);
    if (v) { SecureZeroMemory(v,size); VirtualFree(v,0,MEM_RELEASE); }
    SecureZeroMemory(block,sizeof(block)); SecureZeroMemory(y,sizeof(y)); SecureZeroMemory(key,sizeof(key));
    return ok;
}
char *password_body(const cJSON *salted,const char *user,const char *password,const char *code) {
    const char *salt=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(salted,"salt"));
    char proof[65],*body=NULL;
    if (!salt || !*salt || !password_proof(password,salt,proof)) return NULL;
    cJSON *o=cJSON_CreateObject(),*secret=NULL;
    if (cJSON_AddStringToObject(o,"username",user) && (secret=cJSON_AddStringToObject(o,"proof",proof)) &&
        (!code || cJSON_AddStringToObject(o,"code",code))) body=cJSON_PrintUnformatted(o);
    if (secret) SecureZeroMemory(secret->valuestring,64);
    cJSON_Delete(o);
    SecureZeroMemory(proof,sizeof(proof));
    return body;
}
void password_free(char *body) {
    if (body) SecureZeroMemory(body,strlen(body));
    cJSON_free(body);
}
/* Computed by crypto.scryptSync of Node.js, which the server uses. */
int password_selftest(void) {
    char out[65];
    return password_proof("\xe5\xaf\x86\xe7\xa0\x81 secret1","c2FsdC1vZi10aGUtYWNjb3VudC0wMTIzNDU2Nzg5YWI",out) &&
        !strcmp(out,"6925a9780bade6d50896b39193e4e5e6977d0b44351c6a2cc262c31fbec85b02");
}
