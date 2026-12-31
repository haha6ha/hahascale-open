#ifndef PASSWORD_H
#define PASSWORD_H
#include "cJSON.h"
/* The password never leaves this computer. As Native/Links/src/password.rs. */
int password_proof(const char *password,const char *salt,char out[65]);
/* The body of "login" or "register" for the answer of "salt". Free with
 * password_free. NULL: no usable salt or no memory. */
char *password_body(const cJSON *salted,const char *user,const char *password,const char *code);
void password_free(char *body);
int password_selftest(void);
#endif
