#ifndef HAHASCALE_DIRECT_H
#define HAHASCALE_DIRECT_H
/* Single network thread, one tunnel. IPv4 addresses are in network byte order. */
void direct_open(int self, int consent, unsigned long server, unsigned long lan);
void direct_close(void);
void direct_consent(int enabled);
void direct_suspend(int paused);
void direct_forget(int slot);
void direct_tick(void);
void direct_control(const unsigned char *frame, int len);
/* How the account of this peer numbers both devices. By default as here. */
void direct_rename(int slot, int own, int peer);
int direct_send(int slot, const unsigned char *message, int len); /* 1 sent; 0 must relay */
enum { PATH_RELAY, PATH_P2P, PATH_LAN };
int direct_active(int slot); /* preferred, confirmed path for this peer */
/* Round trip of a probe that was sent after this tick count, or -1. */
int direct_probe(int slot, unsigned long since);
int direct_port(void); /* of the own socket, or 0 */
int direct_granted(int slot); /* 1 while a direct path may be probed */
int direct_fallback(int slot); /* relay while retrying direct probes */
int direct_selftest(void); /* 1 pass */
/* callbacks provided by classic.c */
int classic_random(unsigned char *buf, int n); /* 1 pass */
void classic_wss(const unsigned char *frame, int len); /* binary control */
void classic_exit(const unsigned char *envelope, int len); /* protected, always on the relay */
void classic_sealed(int slot, const unsigned char *message, int len); /* protected data, not yet authenticated */
#endif
