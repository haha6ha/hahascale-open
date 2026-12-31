#ifndef HAHASCALE_RUNTIME_APPLE
#define HAHASCALE_RUNTIME_APPLE
#include <stdint.h>
#include <stddef.h>

typedef struct hr_session hr_session;
// Call open on a worker. All later operations are serialized on the provider queue.
// All descriptors (0 WSS, 1 UDP4, 2 UDP6) belong to Rust. Stop dispatch sources before closing.
// Open returns null with failure 1 on temporary network failure or 2 for permanent rejection.
// Poll and submit return -1 and -2 respectively for these error classes.
hr_session *hr_open(const char *origin, const char *token, const char *device_id,
                    const char *ip, const char *identity, int32_t shared, uint16_t exit_slot, int32_t *failure);
void hr_close(hr_session *);

// End-to-end encryption. Text outputs end with NUL and return their length, or -1.
// The identity is the secret of this device (64 characters), then one line per known
// device. Create it once per account, keep it in the Keychain and never send it.
// Only hr_public_key goes to the controller, as publicKey of the ticket request.
int32_t hr_new_identity(char *out, size_t);
int32_t hr_public_key(const char *identity, char *out, size_t); // -1: damaged. Do not replace it silently.
// Add each line to the stored identity. 0: nothing new. The buffer needs 90 bytes.
int32_t hr_learned(hr_session *, char *out, size_t);
// 0: known key, 1: changed key (nothing is exchanged until hr_trust), -1: no key.
int32_t hr_safety(hr_session *, uint16_t slot, char *code, size_t);
void hr_trust(hr_session *, uint16_t slot);
int32_t hr_fd(hr_session *, uint8_t index);
int32_t hr_poll(hr_session *);
int32_t hr_submit(hr_session *, const uint8_t *, size_t);
int32_t hr_next(hr_session *, uint8_t *, size_t);
int32_t hr_status(hr_session *);
size_t hr_paths(hr_session *, uint8_t, uint16_t *, size_t);
#endif
