#ifndef HAHASCALE_PEER_H
#define HAHASCALE_PEER_H
/* The sealed pairing of two devices, see Native/src/pair.rs. */
typedef struct Pair {
    char code[17],room[13],key[49];
    unsigned char secret[32];
    int host,ack,joined;
    unsigned sent,heard[2]; /* last text and last file name */
    struct { char id[25],name[404]; int size; unsigned number; } file; /* size 0: none */
} Pair;
int pair_new(Pair *p,const char *typed,int host);
int pair_seal(const Pair *p,int kind,unsigned number,const unsigned char nonce[12],const void *data,int size,unsigned char *out);
char *pair_open(const Pair *p,int kind,const unsigned char *sealed,int size,unsigned *number,int *length);
void end_pair(int tell);
#endif
