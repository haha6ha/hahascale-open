#ifndef CLASSIC_PREFERENCES_H
#define CLASSIC_PREFERENCES_H
int prefs_delay_valid(int seconds);
int prefs_delay_save(int seconds);
int prefs_consent(const char *account,int requested); /* OFF, ONCE, ALWAYS or -1 on write failure */
int prefs_adapter(const char *account);
int prefs_adapter_save(const char *account,int enabled);
#endif
