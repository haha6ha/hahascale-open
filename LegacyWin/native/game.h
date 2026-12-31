#ifndef HAHASCALE_GAME_H
#define HAHASCALE_GAME_H

/* Single-threaded. The caller owns Winsock and the authenticated tunnel.
 * port=0 stops. peer=0 offers 127.0.0.1:port; otherwise listen locally on
 * 127.0.0.1:localPort and use the selected peer's authorized UDP service.
 * Opening over an active mapping is rejected. Explicitly stop it first. */
int game_open(int self, int peer, int port, int localPort);
void game_close(void);
void game_receive(const unsigned char *packet, int len);
void game_tick(void);
int game_selftest(void);

#endif
