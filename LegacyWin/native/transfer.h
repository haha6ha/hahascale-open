#ifndef CLASSIC_TRANSFER_H
#define CLASSIC_TRANSFER_H
#include <windows.h>

enum { TR_CREATE=1, TR_JOIN, TR_SEND, TR_UPLOAD, TR_SAVE, TR_DISCARD, TR_CLOSE };
enum { TR_OK, TR_INVALID, TR_NETWORK, TR_ENDED, TR_FILE, TR_SENT, TR_SAVED, TR_DISCARDED, TR_SAVED_PENDING };
#define TR_LINES 16
typedef struct {
    int online, busy, joined, status;
    unsigned generation; /* bound to this login and room */
    WCHAR code[13]; /* empty until paired or waiting */
    WCHAR fileName[101];
    char fileId[25];
    int fileSize;
    int count;
    WCHAR messages[TR_LINES][513];
    int outgoing[TR_LINES];
} TransferView;
/* UI thread. Poll every 300-500 ms, close when online becomes false.
 * arg = code for TR_JOIN, message for TR_SEND, absolute local path for
 * TR_UPLOAD or TR_SAVE, NULL otherwise. Use the displayed view, including
 * before opening the save dialog. TR_CLOSE can always interrupt a busy room.
 * Zero return means a stale view, invalid arguments or busy. */
void transfer_view(TransferView *out);
int transfer_request(const TransferView *view,int action,const WCHAR *arg);
void transfer_show(HWND owner,int chinese,int dark);
int transfer_ui_selftest(void);

/* Network worker. */
void transfer_online(void);
int transfer_tick(void);
void transfer_offline(void);
int transfer_selftest(void);
#endif
