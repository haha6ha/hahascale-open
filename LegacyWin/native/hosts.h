#ifndef HAHASCALE_HOSTS_H
#define HAHASCALE_HOSTS_H
/* The names of the own devices, as lines of the Windows hosts file that end in
 * "# hahascale". Works alike from XP on, unlike a DNS server per domain.
 * lines: "address name\n" each, NULL or "" removes all. 1 when in place. */
int hosts_write(const char *lines);
int hosts_selftest(void);
#endif
