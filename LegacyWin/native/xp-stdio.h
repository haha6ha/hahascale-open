/* MSVCRT on NT 5.x lacks the secure printf family. Use the upstream
 * Mbed TLS truncation fallback. cJSON needs only the system strtod for
 * decimal JSON numbers. MinGW's bundled C99 conversion requires SSE2. */
#include <stdio.h>
#include <stdlib.h>
#undef _TRUNCATE
#undef strtod
