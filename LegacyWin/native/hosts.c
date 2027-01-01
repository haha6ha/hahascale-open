/* See hosts.h. Every other byte of the file stays as it is. */
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include "hosts.h"
enum { LIMIT=4*1024*1024 };
static const char MARK[]="# hahascale";

/* Old text without our lines, then the new ones. The caller frees it. */
static char *merge(const char *old,int n,const char *lines,int *size) {
    int count=0,mark=(int)strlen(MARK),at=0;
    for (const char *p=lines;*p;p++) count+=*p=='\n';
    char *out=malloc(n+strlen(lines)+count*(mark+2)+3);
    if (!out) return NULL;
    for (int i=0;i<n;) {
        int end=i;
        while (end<n && old[end]!='\n') end++;
        int last=end;
        while (last>i && (old[last-1]=='\r' || old[last-1]==' ')) last--;
        int next=min(end+1,n);
        if (last-i<mark || memcmp(old+last-mark,MARK,mark)) { memcpy(out+at,old+i,next-i); at+=next-i; }
        i=next;
    }
    if (*lines && at && out[at-1]!='\n') { out[at++]='\r'; out[at++]='\n'; }
    for (const char *p=lines;*p;) {
        int length=(int)strcspn(p,"\n");
        memcpy(out+at,p,length); at+=length;
        out[at++]=' ';
        memcpy(out+at,MARK,mark); at+=mark;
        out[at++]='\r'; out[at++]='\n';
        p+=length; if (*p) p++;
    }
    *size=at;
    return out;
}
int hosts_write(const char *lines) {
    WCHAR path[MAX_PATH]=L"hosts.test";
    if (!lines) lines="";
#ifndef CLASSIC_LOOPBACK_TEST
    UINT length=GetSystemDirectoryW(path,MAX_PATH);
    if (!length || length>MAX_PATH-24) return 0;
    wcscat(path,L"\\drivers\\etc\\hosts");
#endif
    DWORD n=0,done=0,kind=GetFileAttributesW(path);
    char *old=NULL,*text=NULL;
    int size=0,ok=0;
    if (kind==INVALID_FILE_ATTRIBUTES && !*lines) return 1;
    HANDLE f=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);
    if (f!=INVALID_HANDLE_VALUE) {
        n=GetFileSize(f,NULL);
        old=n<LIMIT?malloc(n+1):NULL;
        ok=old && ReadFile(f,old,n,&done,NULL) && done==n;
        CloseHandle(f);
        if (!ok) { free(old); return 0; }
    } else if (GetLastError()!=ERROR_FILE_NOT_FOUND) return 0;
    text=merge(old?old:"",(int)n,lines,&size);
    ok=text && size==(int)n && !memcmp(text,old?old:"",n);
    if (text && !ok) {
        /* In place, so that the rights of the file stay. */
        f=CreateFileW(path,GENERIC_WRITE,FILE_SHARE_READ,NULL,OPEN_ALWAYS,0,NULL);
        if (f!=INVALID_HANDLE_VALUE) {
            ok=WriteFile(f,text,size,&done,NULL) && done==(DWORD)size && SetEndOfFile(f);
            if (!ok && old) { SetFilePointer(f,0,NULL,FILE_BEGIN); WriteFile(f,old,n,&done,NULL); SetEndOfFile(f); }
            CloseHandle(f);
        }
    }
    free(old); free(text);
    return ok;
}
int hosts_selftest(void) {
    static const char old[]="127.0.0.1 localhost\r\n10.203.0.2 a # hahascale\r\n1.1.1.1 x",
        want[]="127.0.0.1 localhost\r\n1.1.1.1 x\r\n10.203.0.3 b # hahascale\r\n",back[]="127.0.0.1 localhost\r\n1.1.1.1 x\r\n";
    int n=0,m=0;
    char *a=merge(old,sizeof(old)-1,"10.203.0.3 b\n",&n),*b=a?merge(a,n,"",&m):NULL;
    int ok=b && n==sizeof(want)-1 && !memcmp(a,want,n) && m==sizeof(back)-1 && !memcmp(b,back,m);
    free(a); free(b);
    return ok;
}
