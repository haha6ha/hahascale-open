/* Use the portable implementations on all x86 machines, including CPUs
 * predating SSE2. This also lets the build check the whole executable. */
#undef MBEDTLS_AESNI_C
/* The MinGW fallback for _gmtime32_s is compiled with SSE. */
#define MBEDTLS_PLATFORM_GMTIME_R_ALT
