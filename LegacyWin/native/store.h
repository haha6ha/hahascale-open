#ifndef HAHASCALE_STORE_H
#define HAHASCALE_STORE_H
#include <windows.h>
/* Files in %LOCALAPPDATA%\P2PLink, as Windows/client/src/store.rs. Secrets are
 * protected by DPAPI for this Windows user and one purpose. */
enum { STORE_KNOWN=2048 };
typedef struct {
    unsigned char secret[32];
    int count;
    struct { unsigned char id[12],key[32]; } known[STORE_KNOWN];
} DeviceKeys;
int store_installation(const char *account,char text[65]);
/* Creates the keys on the first use. 0 when they cannot be read or saved. */
int store_keys(const char *account,DeviceKeys *keys);
int store_save_keys(const char *account,const DeviceKeys *keys);
/* One small file, sealed when it has a purpose. Returns its length, 0 when
 * there is none, -1 when it cannot be used. */
int store_read(const WCHAR *name,const char *purpose,char *out,int limit);
/* The accounts with a kept sign-in, vpn\\<account>.login. */
int store_logins(char (*accounts)[25],int limit);
/* data NULL removes the file. */
int store_write(const WCHAR *name,const char *purpose,const char *data,int n);
/* Saves the installer of an update. Its folder is emptied before and at the next start. */
int store_update(const char *name,const char *data,int n,WCHAR path[MAX_PATH]);
void store_clean_update(void);
/* SHA-256 of a text, in upper case. */
void store_digest(const char *text,WCHAR out[65]);
int store_selftest(void);
#endif
