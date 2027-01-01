#ifndef HAHASCALE_OFFER_H
#define HAHASCALE_OFFER_H
#include "cJSON.h"
/* What `serve` and `drive` offer to the other devices of the account, as
 * Native/Serve/src/serve.rs and drive.rs, without HTTPS. Used by the window and
 * by the command. Only values: nothing here reads or writes a file of them.
 *   serve: {"80":{"http":{"/":{"to"|"dir"|"text":...}}},"22":{"tcp":"127.0.0.1:22"}}
 *   drive: {"photos":{"path":"C:\\Photos"}} */
enum { DRIVE_PORT=39995, OFFER_PORTS=33 };
extern int english;
/* What the user wrote, with a full path. NULL with the reason in error. */
cJSON *offer_target(const char *value,int tcp,const char **error);
int offer_folder(const char *value,char *out,int size); /* its full path */
/* The new value of one change, or NULL with the reason. */
cJSON *offer_change(int drive,const cJSON *now,const cJSON *request,const char **error);
cJSON *offer_list(int drive,const cJSON *now); /* as the user center shows it */
/* The value that has these items. What offer_list leaves out stays. */
cJSON *offer_wanted(int drive,const cJSON *now,const cJSON *list,const char **error);
/* The items that are new, for a question. 0: none. */
int offer_added(int drive,const cJSON *now,const cJSON *list,char *out,int size);
char *offer_describe(const cJSON *serve,const char *ip); /* to free */
int offer_ports(const cJSON *serve,const cJSON *drive,unsigned short out[OFFER_PORTS]);
/* The names in a path, each as out gets it. 0 for anything that could leave the folder. */
int path_names(const char *path,int (*each)(void *p,const char *name),void *p);
int offer_selftest(void);
#endif
