#ifndef HAHASCALE_SIGN_H
#define HAHASCALE_SIGN_H
/* Ed25519 (RFC 8032), which mbed TLS 3.6 does not have. */
int sign_public(unsigned char key[32],const unsigned char secret[32]);
int sign_make(unsigned char signature[64],const void *text,int n,const unsigned char secret[32]);
int sign_check(const unsigned char signature[64],const void *text,int n,const unsigned char key[32]);
int sign_selftest(void);
#endif
