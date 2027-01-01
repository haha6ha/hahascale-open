#ifndef HAHASCALE_TAP_H
#define HAHASCALE_TAP_H
#include <stddef.h>

#define TAP_PACKET_MAX 65535
#define TAP_EFFECTIVE_MTU 1280
enum {
    TAP_OK, TAP_MISSING, TAP_WRONG, TAP_BUSY, TAP_CONFIG, TAP_PRIVILEGE, TAP_MTU,
    TAP_CONFLICT, TAP_DRIVER, TAP_ADDRESS, TAP_ROUTE, TAP_CONTROL, TAP_IO, TAP_CLEANUP
};

/* All stateful calls must run on one network worker, including close, since
 * XP CancelIo only cancels I/O issued by the calling thread. */
int tap_open(int selfSlot);
void tap_close(void);
int tap_check(void); /* call once a second while open */
/* The driver's MTU can be larger than the tunnel's. Process the complete
 * packet for MSS / fragmentation feedback before encapsulation. */
int tap_read(unsigned char packet[TAP_PACKET_MAX]); /* length, 0 idle, -1 error */
int tap_write(const unsigned char *packet, int length); /* 1 accepted, 0 dropped, -1 error */
/* Network byte order. Pin the transport to the supplied address and pause
 * direct / proxy sockets before enabling. To block on grant loss keep the
 * routes and discard egress until the user explicitly disables the exit. */
int tap_exit(int enabled, unsigned long controlIPv4);
/* Routes to these private networks (network byte order) through the adapter,
 * and no others. One that this computer reaches by itself is left alone.
 * 0 when a route could not be set. */
int tap_nets(const unsigned long *nets, const unsigned long *masks, int count);
enum { TAP_NETS = 64 };
int tap_error(void);
const wchar_t *tap_help(int error, int chinese);
int tap_selftest(void); /* no device, registry or route access */
#endif
