#ifndef HAHASCALE_H
#define HAHASCALE_H
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Host byte order. Outbound = 1 from the OS, 0 to the OS. A result of 0
 * rejects the packet. This is a framing check, never a grant of access. */
uint32_t haha_core_version(void);
uint16_t haha_mesh_peer(const uint8_t *packet, size_t length, uint16_t self_slot, int32_t outbound);

#ifdef __cplusplus
}
#endif
#endif
