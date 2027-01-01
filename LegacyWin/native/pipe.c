/* See pipe.h. Windows XP does not tell the process at the other side, so the
 * command looks at the owner of the pipe. The access list admits this user only. */
#include <stdio.h>
#include <stdlib.h>
#include "pipe.h"
#include <aclapi.h>
#include <sddl.h>

enum { SPACE=65536, INSTANCES=8 };

typedef union { TOKEN_USER user; BYTE raw[sizeof(TOKEN_USER)+SECURITY_MAX_SID_SIZE]; } User;
static int user(User *u) {
    HANDLE token;
    DWORD n=0;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) return 0;
    BOOL ok=GetTokenInformation(token,TokenUser,u,sizeof(*u),&n);
    CloseHandle(token);
    return ok;
}
static int name_of(WCHAR name[260],WCHAR sid[200]) {
    User u;
    WCHAR *text;
    if (!user(&u) || !ConvertSidToStringSidW(u.user.User.Sid,&text)) return 0;
    lstrcpynW(sid,text,200);
    LocalFree(text);
#ifdef CLASSIC_LOOPBACK_TEST /* several at once */
    WCHAR test[40];
    if (!GetEnvironmentVariableW(L"HAHASCALE_TEST_PIPE",test,40)) return 0;
    wsprintfW(name,L"\\\\.\\pipe\\hahascale-test-%s",test);
#else
    wsprintfW(name,L"\\\\.\\pipe\\hahascale-cli-%s",sid);
#endif
    return 1;
}
HANDLE pipe_serve(int first) {
    WCHAR name[260],sid[200],access[460];
    SECURITY_ATTRIBUTES rights={sizeof(rights),NULL,FALSE};
    HANDLE pipe=INVALID_HANDLE_VALUE;
    if (!name_of(name,sid)) return NULL;
    wsprintfW(access,L"O:%sD:P(D;;GA;;;NU)(A;;GA;;;%s)",sid,sid);
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(access,SDDL_REVISION_1,&rights.lpSecurityDescriptor,NULL)) {
        pipe=CreateNamedPipeW(name,PIPE_ACCESS_DUPLEX|FILE_FLAG_OVERLAPPED|(first?FILE_FLAG_FIRST_PIPE_INSTANCE:0),
                              PIPE_TYPE_BYTE,INSTANCES,SPACE,SPACE,0,&rights);
        LocalFree(rights.lpSecurityDescriptor);
    }
    return pipe==INVALID_HANDLE_VALUE?NULL:pipe;
}
static int ours(HANDLE pipe) {
    PSID owner=NULL;
    PSECURITY_DESCRIPTOR all=NULL;
    User u;
    int ok=user(&u) && !GetSecurityInfo(pipe,SE_KERNEL_OBJECT,OWNER_SECURITY_INFORMATION,&owner,NULL,NULL,NULL,&all) &&
        owner && EqualSid(owner,u.user.User.Sid);
    if (all) LocalFree(all);
    return ok;
}
HANDLE pipe_connect(void) {
    WCHAR name[260],sid[200];
    DWORD from=GetTickCount();
    if (!name_of(name,sid)) return NULL;
    for (;;) {
        /* The server may only identify this process. */
        HANDLE pipe=CreateFileW(name,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,
                                FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,NULL);
        if (pipe!=INVALID_HANDLE_VALUE) {
            if (ours(pipe)) return pipe;
            CloseHandle(pipe);
            SetLastError(ERROR_ACCESS_DENIED);
            return NULL;
        }
        if (GetLastError()!=ERROR_PIPE_BUSY || GetTickCount()-from>5000) return NULL;
        Sleep(50);
    }
}
enum { ACCEPT, READ, WRITE };
static int run(HANDLE pipe,int what,char *data,int n,DWORD ms) {
    OVERLAPPED o={0};
    DWORD done=0;
    int late=0;
    o.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
    if (!o.hEvent) return PIPE_BROKEN;
    BOOL ok=what==ACCEPT?ConnectNamedPipe(pipe,&o):what==READ?ReadFile(pipe,data,n,NULL,&o):WriteFile(pipe,data,n,NULL,&o);
    DWORD e=ok?0:GetLastError();
    if (ok || e==ERROR_IO_PENDING) {
        if (!ok && WaitForSingleObject(o.hEvent,ms)!=WAIT_OBJECT_0) { late=1; CancelIo(pipe); }
        ok=GetOverlappedResult(pipe,&o,&done,TRUE);
    } else ok=e==ERROR_PIPE_CONNECTED;
    CloseHandle(o.hEvent);
    return ok?(int)done:late?PIPE_LATE:PIPE_BROKEN;
}
int pipe_accept(HANDLE pipe) { return run(pipe,ACCEPT,NULL,0,INFINITE)>=0; }
int pipe_read(HANDLE pipe,char *to,int size,DWORD ms) { return run(pipe,READ,to,size,ms); }
int pipe_write(HANDLE pipe,const char *data,int n,DWORD ms) {
    for (int at=0,k;at<n;at+=k) if ((k=run(pipe,WRITE,(char*)data+at,n-at,ms))<=0) return 0;
    return 1;
}
