#ifndef CLASSIC_PACKETS_H
#define CLASSIC_PACKETS_H
/* IP MTU, excluding the 48-byte exit envelope. */
#define HS_IP_MTU 1280
int packet_valid(const unsigned char *p,int n,int self,int outgoing);
int packet_mss(unsigned char *p,int n);
/* The same checks for any two addresses, and the limit for other tunnels. */
int packet_lan(const unsigned char *p,int n);
int packet_clamp(unsigned char *p,int n,int mss);
int packet_too_big(unsigned char result[56],const unsigned char *p,int n,int self);
int packets_selftest(void);
#endif
