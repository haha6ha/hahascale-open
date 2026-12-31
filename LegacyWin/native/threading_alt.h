#ifndef HAHASCALE_THREADING_ALT_H
#define HAHASCALE_THREADING_ALT_H
/* TLS locks for the systems without SRW locks, see wire.c. Without windows.h,
 * which must not come before winsock2.h. */
typedef struct { void *section; } mbedtls_threading_mutex_t;
#endif
