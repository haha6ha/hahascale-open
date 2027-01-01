/* The installer for Windows XP to 10, 32 and 64 bit: installs, updates, repairs
 * and removes, like Windows/setup does for x64. The same program is copied as Uninstall.exe, which
 * also serves as the list and the source of what was installed.
 * Built by ../Pack-XP.py, which adds the files: RCDATA 1 lists the paths, one
 * per line, and RCDATA 100 and up hold the content. The first is hahascale.exe,
 * and the Chinese font lies inside it at FONT_AT. */
#define COBJMACROS
#include <windows.h>
#include <windowsx.h>
#include <shlobj.h>
#include <tlhelp32.h>

#ifndef TEST_NAME /* the test runs beside an installed one */
#define NAME L"hahascale"
#define KEY L"hahascale-compat"
#define PATH_KEY L"Environment"
#else
#define NAME TEXT(TEST_NAME)
#define KEY TEXT(TEST_NAME)
#define PATH_KEY L"Software\\" NAME
#endif
#define UNUSED __attribute__((unused))
#define UNINSTALL_KEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" KEY
#define RUN_KEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define CLASS_KEY L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}"
#define NET_KEY L"SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}"
#define EXE L"hahascale.exe"
#define REMOVER L"Uninstall.exe"
#define CLI L"cli" /* the folder of the command */
#define FRESH L".haha-new"
#define OLD L".haha-old"
#define DRIVER_5 L"Drivers\\tap-windows-9.9.2_3.exe" /* XP and Server 2003 */
#define DRIVER_6 L"Drivers\\tap-windows-9.21.2.exe"  /* Vista and later */
#define LONG_PATH (MAX_PATH*2)
#define ITEMS 64

typedef enum { INSTALL, UPDATE, REPAIR, UNINSTALL, DOWNGRADE } Action;
typedef enum { FINE, LOCATION, RUNNING, NEWER, CHANGED, DESKTOP_LINK, START_LINK, FOLDER, IO } Fault;
typedef int Version[4]; /* 2.2.0-r1 */
typedef struct { int known; Version version; WCHAR root[MAX_PATH]; } Entry;
typedef struct { int kept,launch_failed,restarted,no_adapter,path; /* path: 1 added, -1 not changed */ Fault fault; DWORD error; } Outcome;

static Entry was;               /* what the window was opened for */
static WCHAR root[MAX_PATH];    /* where this package goes */
static WCHAR self[MAX_PATH];
static HWND window;

static int own_uninstaller(void) { WCHAR *p=wcsrchr(self,'\\'); return p && !lstrcmpiW(p+1,REMOVER); }
static void join(WCHAR *out,const WCHAR *folder,const WCHAR *name) {
    lstrcpyW(out,folder); lstrcatW(out,L"\\"); lstrcatW(out,name);
}

/* ---- the packed files ---- */

static const char *resource(HMODULE m,int id,DWORD *size) {
    HRSRC r=FindResourceW(m,MAKEINTRESOURCEW(id),(LPCWSTR)RT_RCDATA);
    if (!r) return NULL;
    *size=SizeofResource(m,r);
    return LockResource(LoadResource(m,r));
}
/* The n-th path of a package. 0: there are no more. */
static int item(HMODULE m,int n,WCHAR out[MAX_PATH]) {
    DWORD size=0;
    const char *p=resource(m,1,&size),*end=p+size;
    if (!p || n>=ITEMS) return 0;
    while (n-- && p<end) { while (p<end && *p++!='\n'); }
    if (p>=end) return 0;
    int i=0;
    while (p<end && *p!='\n' && i<MAX_PATH-1) out[i++]=*p++;
    out[i]=0;
    return 1;
}
static HMODULE package_at(const WCHAR *folder,const WCHAR *name) {
    WCHAR path[LONG_PATH];
    DWORD size;
    join(path,folder,name);
    HMODULE m=LoadLibraryExW(path,NULL,LOAD_LIBRARY_AS_DATAFILE);
    if (m && !resource(m,1,&size)) { FreeLibrary(m); m=NULL; }
    return m;
}
static int exists(const WCHAR *path) { return GetFileAttributesW(path)!=INVALID_FILE_ATTRIBUTES; }
/* A copy from a CD is read-only: it could not be replaced or removed. */
static int erase(const WCHAR *path) {
    if (!exists(path)) return 1;
    SetFileAttributesW(path,FILE_ATTRIBUTE_NORMAL);
    return DeleteFileW(path);
}
static int make_folders(const WCHAR *path) {
    WCHAR part[LONG_PATH];
    lstrcpyW(part,path);
    for (WCHAR *p=part+3;*p;p++) if (*p=='\\') {
        *p=0;
        if (!CreateDirectoryW(part,NULL) && GetLastError()!=ERROR_ALREADY_EXISTS) return 0;
        *p='\\';
    }
    return 1;
}
static int write_file(const WCHAR *path,const char *data,DWORD size) {
    DWORD done=0;
    HANDLE f=CreateFileW(path,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if (f==INVALID_HANDLE_VALUE) return 0;
    int ok=WriteFile(f,data,size,&done,NULL) && done==size;
    DWORD error=GetLastError();
    CloseHandle(f);
    SetLastError(error);
    return ok;
}
static int unchanged(const WCHAR *path,const char *data,DWORD size) {
    char part[65536];
    DWORD got=0,at=0;
    HANDLE f=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    if (f==INVALID_HANDLE_VALUE) return 0;
    int same=GetFileSize(f,NULL)==size;
    while (same && at<size) {
        same=ReadFile(f,part,sizeof(part),&got,NULL) && got && got<=size-at && !memcmp(part,data+at,got);
        at+=got;
    }
    CloseHandle(f);
    return same;
}
/* Folders that still hold something of the user stay. */
static void remove_empty(WCHAR *path,const WCHAR *folder) {
    for (;;) {
        *wcsrchr(path,'\\')=0;
        if (!lstrcmpiW(path,folder) || !RemoveDirectoryW(path)) return;
    }
}
static void remove_folders(HMODULE m,const WCHAR *folder) {
    WCHAR name[MAX_PATH],path[LONG_PATH];
    for (int i=0;item(m,i,name);i++) {
        join(path,folder,name);
        remove_empty(path,folder);
    }
    RemoveDirectoryW(folder);
}

/* ---- the installation of this user ---- */

static int read_text(HKEY top,const WCHAR *path,const WCHAR *name,WCHAR *out,DWORD bytes) {
    HKEY key;
    DWORD type=0,size=bytes-2;
    memset(out,0,bytes);
    if (RegOpenKeyExW(top,path,0,KEY_QUERY_VALUE,&key)) return 0;
    LONG e=RegQueryValueExW(key,name,NULL,&type,(BYTE*)out,&size);
    RegCloseKey(key);
    return !e && type==REG_SZ;
}
/* Without scanf, which would bring SSE2 instructions along. */
static int parse(const WCHAR *s,Version v) {
    for (int i=0;i<4;i++) {
        if (*s<'0' || *s>'9') return 0;
        for (v[i]=0;*s>='0' && *s<='9' && v[i]<100000;s++) v[i]=v[i]*10+*s-'0';
        if (*s++!=L"..-"[i]) return 0;
        if (i==2 && *s++!='r') return 0;
    }
    return 1;
}
static void name_version(WCHAR out[60],const Version v) { wsprintfW(out,L"%d.%d.%d-r%d",v[0],v[1],v[2],v[3]); }
static void own_version(Version v) { parse(TEXT(VERSION),v); }
static int compare(const Version a,const Version b) {
    for (int i=0;i<4;i++) if (a[i]!=b[i]) return a[i]<b[i]?-1:1;
    return 0;
}
static int newer(void) { Version v; own_version(v); return was.known && compare(was.version,v)>0; }
static int within(const WCHAR *path,const WCHAR *folder) {
    int n=lstrlenW(folder);
    while (n && folder[n-1]=='\\') n--;
    return n && CompareStringW(LOCALE_INVARIANT,NORM_IGNORECASE,path,min(lstrlenW(path),n),folder,n)==CSTR_EQUAL &&
        (!path[n] || path[n]=='\\');
}
static int programs(WCHAR out[MAX_PATH]) {
    if (SHGetFolderPathW(NULL,CSIDL_LOCAL_APPDATA,NULL,0,out)!=S_OK || lstrlenW(out)>150) return 0;
    lstrcatW(out,L"\\Programs");
    return 1;
}
/* By feature: Windows names an older version to programs in compatibility mode. */
static int vista(void) { return GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"GetTickCount64")!=NULL; }
/* A chosen folder must be a plain local one that this account can own. */
static int parent_ok(const WCHAR *path) {
    static const int reserved[]={CSIDL_WINDOWS,CSIDL_PROGRAM_FILES,CSIDL_PROGRAM_FILES_COMMON,CSIDL_COMMON_APPDATA,CSIDL_PROGRAM_FILESX86};
    WCHAR other[MAX_PATH],drive[4]={path[0],':','\\',0};
    int n=lstrlenW(path);
    if (programs(other) && !lstrcmpiW(path,other)) return 1;
    if (n<4 || n>150 || path[1]!=':' || path[2]!='\\') return 0;
    UINT kind=GetDriveTypeW(drive);
    if (kind!=DRIVE_FIXED && kind!=DRIVE_REMOVABLE) return 0;
    for (int i=0;i<5;i++) if (SHGetFolderPathW(NULL,reserved[i],NULL,0,other)==S_OK && within(path,other)) return 0;
    /* A 32-bit program is told only the (x86) one on 64-bit Windows. */
    DWORD wide=GetEnvironmentVariableW(L"ProgramW6432",other,MAX_PATH);
    if (wide && wide<MAX_PATH && within(path,other)) return 0;
    if (GetTempPathW(MAX_PATH,other) && GetLongPathNameW(other,other,MAX_PATH) && within(path,other)) return 0;
    if (!lstrcmpiW(wcsrchr(path,'\\')+1,NAME) || (was.known && within(path,was.root))) return 0;
    lstrcpyW(other,path);
    for (WCHAR *p;(p=wcsrchr(other,'\\')) && p>other+1;*p=0) {
        DWORD a=GetFileAttributesW(other);
        if (a==INVALID_FILE_ATTRIBUTES || !(a&FILE_ATTRIBUTE_DIRECTORY) || a&FILE_ATTRIBUTE_REPARSE_POINT) return 0;
    }
    return 1;
}
/* The record counts only when it names a folder this program could have made. */
static Entry installed(void) {
    Entry e;
    WCHAR v[64];
    memset(&e,0,sizeof(e));
    if (read_text(HKEY_CURRENT_USER,UNINSTALL_KEY,L"InstallLocation",e.root,sizeof(e.root)) &&
        read_text(HKEY_CURRENT_USER,UNINSTALL_KEY,L"DisplayVersion",v,sizeof(v)) &&
        parse(v,e.version)) {
        WCHAR *p=wcsrchr(e.root,'\\');
        if (p && e.root[1]==':' && e.root[2]=='\\' && p>e.root+2 && !lstrcmpiW(p+1,NAME)) e.known=1;
    }
    if (!e.known) memset(&e,0,sizeof(e));
    return e;
}
static int text_value(HKEY key,const WCHAR *name,const WCHAR *v) {
    return !RegSetValueExW(key,name,0,REG_SZ,(const BYTE*)v,(lstrlenW(v)+1)*sizeof(WCHAR));
}
static int publish(const WCHAR *folder,const Version v,DWORD size) {
    HKEY key;
    WCHAR t[LONG_PATH];
    DWORD one=1;
    LONG e=RegCreateKeyExW(HKEY_CURRENT_USER,UNINSTALL_KEY,0,NULL,0,KEY_SET_VALUE,NULL,&key,NULL);
    if (e) { SetLastError(e); return 0; }
    name_version(t,v);
    int ok=text_value(key,L"DisplayName",NAME) && text_value(key,L"DisplayVersion",t) &&
        text_value(key,L"Publisher",L"hahascale") && text_value(key,L"InstallLocation",folder);
    join(t,folder,EXE);
    ok=ok && text_value(key,L"DisplayIcon",t);
    wsprintfW(t,L"\"%s\\" REMOVER L"\"",folder);
    ok=ok && text_value(key,L"UninstallString",t);
    size/=1024;
    RegSetValueExW(key,L"EstimatedSize",0,REG_DWORD,(BYTE*)&size,4);
    RegSetValueExW(key,L"NoModify",0,REG_DWORD,(BYTE*)&one,4);
    RegSetValueExW(key,L"NoRepair",0,REG_DWORD,(BYTE*)&one,4);
    RegCloseKey(key);
    return ok;
}
/* The app's own "Start with Windows" follows it. Another program's value stays. */
static void autostart(const WCHAR *from,const WCHAR *to) {
    HKEY key;
    WCHAR now[LONG_PATH],own[LONG_PATH],next[LONG_PATH*2];
    if (!read_text(HKEY_CURRENT_USER,RUN_KEY,L"hahascale",now,sizeof(now))) return;
    int n=wsprintfW(own,L"\"%s\\" EXE L"\"",from);
    if (CompareStringW(LOCALE_INVARIANT,NORM_IGNORECASE,now,min(lstrlenW(now),n),own,n)!=CSTR_EQUAL) return;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,RUN_KEY,0,KEY_SET_VALUE,&key)) return;
    if (to) {
        wsprintfW(next,L"\"%s\\" EXE L"\"%s",to,now+n);
        text_value(key,L"hahascale",next);
    } else RegDeleteValueW(key,L"hahascale");
    RegCloseKey(key);
}

/* ---- PATH of this user ---- */

enum { PATH_MAX_TEXT=32767 };
static int path_is(const WCHAR *at,int n,const WCHAR *folder) {
    while (n && (*at==' ' || *at=='"')) { at++; n--; }
    while (n && (at[n-1]==' ' || at[n-1]=='"' || at[n-1]=='\\')) n--;
    return n==lstrlenW(folder) && CompareStringW(LOCALE_INVARIANT,NORM_IGNORECASE,at,n,folder,n)==CSTR_EQUAL;
}
/* Takes the command of these installations off PATH and adds the one of add.
 * Everything else in the value stays as it is. With look it only says whether one is there. */
static int set_path(const WCHAR *first,const WCHAR *second,const WCHAR *add,int look) {
    WCHAR old[2][LONG_PATH]={{0}},to[LONG_PATH]={0};
    HKEY key;
    DWORD type=REG_EXPAND_SZ,size=PATH_MAX_TEXT*sizeof(WCHAR);
    DWORD_PTR r;
    int n=0,any=0,found=0,ok=0;
    if (first) join(old[0],first,CLI);
    if (second) join(old[1],second,CLI);
    if (add) join(to,add,CLI);
    WCHAR *now=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,(PATH_MAX_TEXT+1)*2*sizeof(WCHAR)),*next=now+PATH_MAX_TEXT+1;
    if (!now) return 0;
    if (wcschr(to,';') || RegCreateKeyExW(HKEY_CURRENT_USER,PATH_KEY,0,NULL,0,KEY_QUERY_VALUE|(look?0:KEY_SET_VALUE),NULL,&key,NULL)) goto end;
    LONG e=RegQueryValueExW(key,L"Path",NULL,&type,(BYTE*)now,&size);
    if (e==ERROR_FILE_NOT_FOUND) { type=REG_EXPAND_SZ; *now=0; }
    else if (e || (type!=REG_SZ && type!=REG_EXPAND_SZ)) goto close;
    for (const WCHAR *p=now;;) {
        const WCHAR *stop=wcschr(p,';');
        int part=stop?(int)(stop-p):lstrlenW(p);
        if ((*old[0] && path_is(p,part,old[0])) || (*old[1] && path_is(p,part,old[1]))) found=1;
        else {
            if (any) next[n++]=';';
            any=1;
            memcpy(next+n,p,part*sizeof(WCHAR)); n+=part;
        }
        if (!stop) break;
        p=stop+1;
    }
    if (look) { ok=found; goto close; }
    if (*to) {
        if (n+lstrlenW(to)+1>=PATH_MAX_TEXT) goto close;
        if (n && next[n-1]!=';') next[n++]=';';
        lstrcpyW(next+n,to);
    }
    ok=!lstrcmpW(now,next) || !RegSetValueExW(key,L"Path",0,type,(BYTE*)next,(lstrlenW(next)+1)*sizeof(WCHAR));
    if (ok && lstrcmpW(now,next)) SendMessageTimeoutW(HWND_BROADCAST,WM_SETTINGCHANGE,0,(LPARAM)L"Environment",SMTO_ABORTIFHUNG,1000,&r);
close:
    RegCloseKey(key);
end:
    HeapFree(GetProcessHeap(),0,now);
    return ok;
}

/* ---- shortcuts ---- */

static int link_path(int where,WCHAR out[LONG_PATH]) {
    if (SHGetFolderPathW(NULL,where,NULL,0,out)!=S_OK) return 0;
    lstrcatW(out,L"\\" NAME L".lnk");
    return 1;
}
static int with_link(const WCHAR *path,const WCHAR *folder,WCHAR target[MAX_PATH]) {
    IShellLinkW *s=NULL;
    IPersistFile *f=NULL;
    int ok=0;
    if (CoCreateInstance(&CLSID_ShellLink,NULL,CLSCTX_INPROC_SERVER,&IID_IShellLinkW,(void**)&s)!=S_OK) return 0;
    if (IShellLinkW_QueryInterface(s,&IID_IPersistFile,(void**)&f)==S_OK) {
        if (folder) {
            WCHAR exe[LONG_PATH];
            join(exe,folder,EXE);
            IShellLinkW_SetPath(s,exe);
            IShellLinkW_SetWorkingDirectory(s,folder);
            ok=IPersistFile_Save(f,path,TRUE)==S_OK;
        } else ok=IPersistFile_Load(f,path,STGM_READ)==S_OK && IShellLinkW_GetPath(s,target,MAX_PATH,NULL,0)==S_OK;
        IPersistFile_Release(f);
    }
    IShellLinkW_Release(s);
    return ok;
}
static int make_link(int where,const WCHAR *folder) {
    WCHAR path[LONG_PATH];
    return link_path(where,path) && with_link(path,folder,NULL);
}
/* 1: the shortcut opens the recorded installation. 0: none. -1: something else. */
static int own_link(int where,const WCHAR *folder) {
    WCHAR path[LONG_PATH],target[MAX_PATH]={0},exe[LONG_PATH];
    if (!link_path(where,path) || !exists(path)) return 0;
    join(exe,folder,EXE);
    return with_link(path,NULL,target) && !lstrcmpiW(target,exe)?1:-1;
}
static void remove_link(int where,const WCHAR *folder) {
    WCHAR path[LONG_PATH];
    if (own_link(where,folder)==1 && link_path(where,path)) erase(path);
}

/* ---- the running client ---- */

static BOOL CALLBACK end_window(HWND w,LPARAM pid) {
    WCHAR name[32]={0};
    DWORD owner=0,thread=GetWindowThreadProcessId(w,&owner);
    DWORD_PTR r;
    if (owner==(DWORD)pid && GetClassNameW(w,name,32) && !lstrcmpW(name,L"hahascale")) {
        /* As at the end of a session: it closes its connection and tray icon. */
        SendMessageTimeoutW(w,WM_ENDSESSION,TRUE,0,SMTO_ABORTIFHUNG,20000,&r);
        PostThreadMessageW(thread,WM_QUIT,0,0);
    }
    return TRUE;
}
/* Ends the installed copy. Copies elsewhere are left alone. */
static int stop(const WCHAR *folder) {
    PROCESSENTRY32W p;
    WCHAR exe[LONG_PATH];
    int ok=1;
    HANDLE list=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if (list==INVALID_HANDLE_VALUE) return 0;
    join(exe,folder,EXE);
    p.dwSize=sizeof(p);
    for (BOOL more=Process32FirstW(list,&p);more;more=Process32NextW(list,&p)) {
        MODULEENTRY32W m;
        if (lstrcmpiW(p.szExeFile,EXE)) continue;
        HANDLE mods=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,p.th32ProcessID);
        if (mods==INVALID_HANDLE_VALUE) continue;
        m.dwSize=sizeof(m);
        int mine=Module32FirstW(mods,&m) && !lstrcmpiW(m.szExePath,exe);
        CloseHandle(mods);
        HANDLE process=mine?OpenProcess(SYNCHRONIZE,FALSE,p.th32ProcessID):NULL;
        if (!process) continue;
        EnumWindows(end_window,(LPARAM)p.th32ProcessID);
        ok&=WaitForSingleObject(process,30000)==WAIT_OBJECT_0;
        CloseHandle(process);
    }
    CloseHandle(list);
    /* Whatever still holds the program: another login, or a copy that did not end. */
    HANDLE f=CreateFileW(exe,GENERIC_WRITE,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    if (f!=INVALID_HANDLE_VALUE) CloseHandle(f);
    else if (GetLastError()==ERROR_SHARING_VIOLATION) ok=0;
    return ok;
}
static HANDLE start(WCHAR *command,const WCHAR *folder,int show) {
    STARTUPINFOW s={0};
    PROCESS_INFORMATION p;
    s.cb=sizeof(s); s.dwFlags=STARTF_USESHOWWINDOW; s.wShowWindow=show;
    if (!CreateProcessW(NULL,command,NULL,NULL,FALSE,0,NULL,folder,&s,&p)) return NULL;
    CloseHandle(p.hThread);
    return p.hProcess;
}
static int launch(const WCHAR *folder) {
    WCHAR command[LONG_PATH];
    wsprintfW(command,L"\"%s\\" EXE L"\"",folder);
    HANDLE p=start(command,folder,SW_SHOWNORMAL);
    if (!p) return 0;
    int ok=WaitForSingleObject(p,400)==WAIT_TIMEOUT && !WaitForInputIdle(p,12000) && WaitForSingleObject(p,0)==WAIT_TIMEOUT;
    CloseHandle(p);
    return ok;
}

/* ---- the TAP adapter ---- */

typedef struct { WCHAR guid[64],name[256]; } Adapter;
static int adapters(Adapter list[16]) {
    int n=0;
    for (int i=0;i<1000 && n<16;i++) {
        WCHAR path[400],id[128];
        wsprintfW(path,CLASS_KEY L"\\%04d",i);
        if (!read_text(HKEY_LOCAL_MACHINE,path,L"ComponentId",id,sizeof(id)) || lstrcmpiW(id,L"tap0901") ||
            !read_text(HKEY_LOCAL_MACHINE,path,L"NetCfgInstanceId",list[n].guid,sizeof(list[n].guid))) continue;
        wsprintfW(path,NET_KEY L"\\%s\\Connection",list[n].guid);
        if (read_text(HKEY_LOCAL_MACHINE,path,L"Name",list[n].name,sizeof(list[n].name))) n++;
    }
    return n;
}
static int adapter_ready(void) {
    Adapter list[16];
    int n=adapters(list);
    while (n--) if (!lstrcmpW(list[n].name,L"hahascale")) return 1;
    return 0;
}
static int run(WCHAR *command,const WCHAR *folder,int show) {
    DWORD code=1;
    HANDLE p=start(command,folder,show);
    if (!p) return 0;
    WaitForSingleObject(p,INFINITE);
    GetExitCodeProcess(p,&code);
    CloseHandle(p);
    return !code;
}
/* The one for this Windows, if the package has it. */
static const char *driver_for(const WCHAR **name,DWORD *size) {
    WCHAR other[MAX_PATH];
    const WCHAR *driver=vista()?DRIVER_6:DRIVER_5;
    *name=wcsrchr(driver,'\\')+1;
    for (int i=0;item(NULL,i,other);i++) if (!lstrcmpiW(other,driver)) return resource(NULL,100+i,size);
    return NULL;
}
/* Runs as administrator. The driver goes to a folder that only administrators
 * can change. Only an adapter that appears now is renamed, never one of another
 * VPN, whose driver this older one would replace. */
static int add_adapter(void) {
    Adapter before[16],after[16];
    WCHAR command[LONG_PATH*2],folder[MAX_PATH],exe[LONG_PATH];
    const WCHAR *name;
    DWORD size=0;
    const char *data=driver_for(&name,&size);
    int old=adapters(before),found=-1,fresh=0;
    if (old || !data || SHGetFolderPathW(NULL,CSIDL_PROGRAM_FILES,NULL,0,folder)!=S_OK) return 0;
    wsprintfW(folder+lstrlenW(folder),L"\\hahascale-driver-%lu",GetCurrentProcessId());
    if (!CreateDirectoryW(folder,NULL)) return 0;
    join(exe,folder,name);
    wsprintfW(command,L"\"%s\"",exe);
    int ok=write_file(exe,data,size) && run(command,NULL,SW_SHOWNORMAL);
    erase(exe);
    RemoveDirectoryW(folder);
    if (!ok) return 0;
    for (int tries=0;tries<20 && !fresh;tries++) {
        int n=adapters(after);
        for (int i=0;i<n;i++) {
            int known=0;
            for (int j=0;j<old;j++) known|=!lstrcmpiW(after[i].guid,before[j].guid);
            if (!known) { found=i; fresh++; }
        }
        if (!fresh) Sleep(500);
    }
    if (fresh!=1) return 0;
    wsprintfW(command,L"netsh.exe interface set interface name=\"%s\" newname=\"hahascale\"",after[found].name);
    run(command,NULL,SW_HIDE);
    return adapter_ready();
}
static int install_adapter(void) {
    if (IsUserAnAdmin()) return add_adapter();
    SHELLEXECUTEINFOW s={0};
    s.cbSize=sizeof(s);
    s.fMask=SEE_MASK_NOCLOSEPROCESS;
    s.hwnd=window;
    s.lpVerb=L"runas";
    s.lpFile=self;
    s.lpParameters=L"--adapter";
    s.nShow=SW_SHOWNORMAL;
    if (!ShellExecuteExW(&s) || !s.hProcess) return 0;
    WaitForSingleObject(s.hProcess,INFINITE);
    CloseHandle(s.hProcess);
    return adapter_ready();
}

/* ---- install and remove ---- */

enum { WM_PROGRESS=WM_APP, WM_DONE };
static void progress(int n) { PostMessageW(window,WM_PROGRESS,n,0); }
static int changed(void) { Entry e=installed(); return memcmp(&e,&was,sizeof(e))!=0; }
static Outcome fault(Fault f) { Outcome o={0}; o.error=GetLastError(); o.fault=f; return o; }

/* Removes what is still as installed. Uninstall.exe itself goes last. */
static int remove_files(const WCHAR *folder,int *kept) {
    WCHAR name[MAX_PATH],path[LONG_PATH];
    Version v;
    int here=0;
    HMODULE m=NULL;
    join(path,folder,REMOVER);
    if (!lstrcmpiW(path,self)) here=1;
    else m=package_at(folder,REMOVER);
    own_version(v);
    if (!here && !m && compare(was.version,v)) return 0;
    for (int i=0;item(m,i,name);i++) {
        DWORD size=0;
        const char *data=resource(m,100+i,&size);
        join(path,folder,name);
        if (exists(path) && (!unchanged(path,data,size) || !erase(path))) *kept=1;
    }
    remove_folders(m,folder);
    if (m) FreeLibrary(m);
    join(path,folder,REMOVER);
    if (!here && !erase(path)) *kept=1;
    RemoveDirectoryW(folder);
    if (!here && exists(folder)) *kept=1;
    return 1;
}
static Outcome uninstall(void) {
    Outcome o={0};
    if (changed() || !was.known) return fault(CHANGED);
    if (!stop(was.root)) return fault(RUNNING);
    progress(30);
    if (!remove_files(was.root,&o.kept)) return fault(FOLDER);
    progress(80);
    remove_link(CSIDL_PROGRAMS,was.root);
    remove_link(CSIDL_DESKTOPDIRECTORY,was.root);
    autostart(was.root,NULL);
    set_path(was.root,NULL,NULL,0); /* a folder left there does no harm */
    RegDeleteKeyW(HKEY_CURRENT_USER,UNINSTALL_KEY);
    progress(100);
    return o;
}
/* Files are written beside the old ones first and swapped at the end, so that a
 * failure leaves the installation as it was. */
static Outcome install(Action action,int desktop,int driver,int command) {
    Outcome o={0};
    WCHAR name[MAX_PATH],path[LONG_PATH],fresh[LONG_PATH],old[LONG_PATH],to[MAX_PATH],parent[MAX_PATH];
    Version v;
    int count=0,swapped=0,had[ITEMS+1]={0};
    DWORD total=0,size=0,done=0;
    HMODULE from=NULL;
    own_version(v);
    if (changed() || (action==DOWNGRADE && !newer())) return fault(CHANGED);
    int in_place=was.known && (action==REPAIR || action==DOWNGRADE || !lstrcmpiW(root,was.root));
    lstrcpyW(to,in_place?was.root:root);
    lstrcpyW(parent,to);
    *wcsrchr(parent,'\\')=0;
    if (!in_place) {
        if (!parent_ok(parent)) return fault(LOCATION);
        for (int i=0;item(NULL,i,name);i++) { join(path,to,name); if (exists(path)) return fault(FOLDER); }
        join(path,to,REMOVER);
        if (exists(path)) return fault(FOLDER);
    }
    int menu=own_link(CSIDL_PROGRAMS,was.known?was.root:to),desk=own_link(CSIDL_DESKTOPDIRECTORY,was.known?was.root:to);
    if (menu<0) return fault(START_LINK);
    if (desktop && desk<0) return fault(DESKTOP_LINK);
    if (action==REPAIR && newer()) {
        /* The installed version repairs itself from its own copy. */
        if (!(from=package_at(was.root,REMOVER))) return fault(NEWER);
        memcpy(v,was.version,sizeof(v));
    }
    for (;item(from,count,name);count++) { resource(from,100+count,&size); total+=size; }
    int all=count+(from==NULL);
    for (int i=0;i<all;i++) {
        const char *data=NULL;
        if (i<count) { item(from,i,name); data=resource(from,100+i,&size); }
        else lstrcpyW(name,REMOVER);
        join(path,to,name); lstrcpyW(fresh,path); lstrcatW(fresh,FRESH);
        if (!make_folders(path)) goto failed;
        if (data?!write_file(fresh,data,size):!erase(fresh) || !CopyFileW(self,fresh,FALSE) ||
            !SetFileAttributesW(fresh,FILE_ATTRIBUTE_NORMAL)) goto failed;
        if (data) done+=size;
        progress((int)(done*70.0/total));
    }
    if (changed()) { o=fault(CHANGED); goto undo; }
    if (was.known && !stop(was.root)) { o=fault(RUNNING); goto undo; }
    progress(76);
    for (;swapped<all;swapped++) {
        if (!item(from,swapped,name)) lstrcpyW(name,REMOVER);
        join(path,to,name);
        lstrcpyW(fresh,path); lstrcatW(fresh,FRESH);
        lstrcpyW(old,path); lstrcatW(old,OLD);
        if (exists(path)) {
            SetFileAttributesW(path,FILE_ATTRIBUTE_NORMAL);
            if (!erase(old) || !MoveFileW(path,old)) goto failed;
            had[swapped]=1;
        }
        if (!MoveFileW(fresh,path)) {
            DWORD e=GetLastError();
            if (had[swapped]) MoveFileW(old,path);
            SetLastError(e);
            goto failed;
        }
    }
    progress(86);
    if (!make_link(CSIDL_PROGRAMS,to) || (desktop && !make_link(CSIDL_DESKTOPDIRECTORY,to)) || !publish(to,v,total)) goto failed;
    /* A desktop shortcut that was not asked for still follows the app. */
    if (!desktop && desk==1 && !in_place) make_link(CSIDL_DESKTOPDIRECTORY,to);
    if (was.known && !in_place) autostart(was.root,to);

    /* Files that only the replaced version had. */
    HMODULE past=!from && in_place?package_at(to,REMOVER OLD):NULL;
    for (int i=0;past && item(past,i,name);i++) {
        WCHAR other[MAX_PATH];
        int still=0;
        for (int j=0;!still && item(NULL,j,other);j++) still=!lstrcmpiW(name,other);
        const char *data=resource(past,100+i,&size);
        join(path,to,name);
        if (!still && unchanged(path,data,size) && erase(path)) remove_empty(path,to);
    }
    if (past) FreeLibrary(past);
    for (int i=0;i<all;i++) if (had[i]) {
        if (!item(from,i,name)) lstrcpyW(name,REMOVER);
        join(old,to,name); lstrcatW(old,OLD);
        if (!erase(old)) o.kept=1;
    }
    if (from) FreeLibrary(from);
    join(path,to,CLI L"\\" EXE);
    command=command && exists(path);
    int set=set_path(was.known?was.root:NULL,to,command?to:NULL,0);
    o.path=set?command:-1;
    if (driver) o.no_adapter=!install_adapter();
    progress(93);
    if (action!=INSTALL) {
        /* An installation elsewhere stays until the new one has started. */
        o.restarted=launch(to);
        o.launch_failed=!o.restarted;
        if (o.restarted && !in_place && !remove_files(was.root,&o.kept)) o.kept=1;
    }
    progress(100);
    return o;
failed:
    o=fault(IO);
undo:
    while (swapped-->0) {
        if (!item(from,swapped,name)) lstrcpyW(name,REMOVER);
        join(path,to,name);
        lstrcpyW(old,path); lstrcatW(old,OLD);
        erase(path);
        if (had[swapped]) MoveFileW(old,path);
    }
    for (int i=0;i<all;i++) {
        if (!item(from,i,name)) lstrcpyW(name,REMOVER);
        join(fresh,to,name); lstrcatW(fresh,FRESH);
        erase(fresh);
    }
    if (o.fault!=IO) ; /* nothing was swapped */
    else if (was.known) {
        if (menu==1) make_link(CSIDL_PROGRAMS,was.root);
        if (desk==1) make_link(CSIDL_DESKTOPDIRECTORY,was.root);
        publish(was.root,was.version,total);
    } else {
        remove_link(CSIDL_PROGRAMS,to);
        remove_link(CSIDL_DESKTOPDIRECTORY,to);
        RegDeleteKeyW(HKEY_CURRENT_USER,UNINSTALL_KEY);
    }
    if (!in_place) remove_folders(from,to);
    if (from) FreeLibrary(from);
    return o;
}

/* ---- the window ---- */

#define WHITE RGB(255,255,255)
#define PURPLE RGB(167,26,255)
#define INK RGB(38,30,60)
#define GREY RGB(98,90,118)
#define BORDER RGB(222,208,237)
#define CARD RGB(247,245,252)
/* The control numbers. 1 and 2 are what Enter and Escape press. */
enum { ACCEPT=1, CANCEL, LANGUAGE, PLACE, OLDER, REMOVE, DESKTOP, TERMS, ADAPTER, COMMAND };
/* Left, top, width and height at 96 dots per inch. */
static const int buttons[][5]={
    {DESKTOP,33,226,495,31},{ADAPTER,33,254,495,31},{COMMAND,33,254,495,31},{PLACE,422,172,106,36},{OLDER,32,318,182,42},
    {REMOVE,222,318,146,42},{ACCEPT,382,318,146,42},{LANGUAGE,432,30,96,32},{TERMS,26,366,508,26}};
#define BUTTONS 9

static struct { Action plan,action; int busy,percent,done,chinese,desktop,driver,command,update; Outcome out; } ui; /* update: started by the app, where the user has agreed */
static int extra;               /* room for the lines of the command and the adapter */
static int driver_line;           /* the adapter line is there */
static int dpi=96;
static const WCHAR *latin,*han;
static int system_han;          /* message boxes can show Chinese */
static double megabytes;

static const WCHAR *l(const WCHAR *zh,const WCHAR *en) { return ui.chinese?zh:en; }
/* For the boxes that Windows draws. */
static const WCHAR *box(const WCHAR *zh,const WCHAR *en) { return ui.chinese && system_han?zh:en; }
static int CALLBACK seen(const LOGFONTW *f UNUSED,const TEXTMETRICW *m UNUSED,DWORD kind UNUSED,LPARAM out) { *(int*)out=1; return 0; }
static int font_there(const WCHAR *name) {
    LOGFONTW f={0};
    int found=0;
    HDC dc=GetDC(NULL);
    f.lfCharSet=DEFAULT_CHARSET;
    lstrcpyW(f.lfFaceName,name);
    EnumFontFamiliesExW(dc,&f,seen,(LPARAM)&found,0);
    ReleaseDC(NULL,dc);
    return found;
}
static void choose_fonts(void) {
    DWORD size=0,count=0;
    latin=font_there(L"Segoe UI")?L"Segoe UI":L"Tahoma";
    han=font_there(L"Microsoft YaHei UI")?L"Microsoft YaHei UI":font_there(L"Microsoft YaHei")?L"Microsoft YaHei":NULL;
    system_han=han || font_there(L"SimSun");
    if (han) return;
    const char *exe=resource(NULL,100,&size);
    han=exe && size>=FONT_AT+FONT_SIZE && AddFontMemResourceEx((void*)(exe+FONT_AT),FONT_SIZE,NULL,&count) && count?
        L"hahascale XP":L"SimSun";
}
static int px(int v) { return (v*dpi+48)/96; }
static RECT rect(int x,int y,int w,int h) {
    if (y>=259) y+=extra;
    RECT r={px(x),px(y),px(x+w),px(y+h)};
    return r;
}
static HFONT font(int points,int bold,int chinese) {
    return CreateFontW(-points*dpi/72,0,0,0,bold?FW_BOLD:FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,chinese?han:latin);
}
static void text(HDC dc,const WCHAR *s,RECT r,int points,int bold,COLORREF color,UINT flags) {
    int chinese=ui.chinese;
    for (const WCHAR *p=s;*p;p++) chinese|=*p>=0x2e80 && *p<0xfb00;
    HFONT f=font(points,bold,chinese);
    HGDIOBJ old=SelectObject(dc,f);
    SetBkMode(dc,TRANSPARENT);
    SetTextColor(dc,color);
    if (flags&DT_WORDBREAK) {
        RECT need=r;
        DrawTextW(dc,s,-1,&need,flags|DT_CALCRECT|DT_NOPREFIX);
        r.top+=max(0,((r.bottom-r.top)-(need.bottom-need.top))/2);
    }
    DrawTextW(dc,s,-1,&r,flags|DT_NOPREFIX);
    SelectObject(dc,old);
    DeleteObject(f);
}
/* A rounded area with smooth corners: drawn four times larger, then reduced. */
static void rounded(HDC dc,RECT r,COLORREF fill,COLORREF border,int radius) {
    int w=r.right-r.left,h=r.bottom-r.top,d=px(radius)*8;
    HDC big=CreateCompatibleDC(dc);
    HGDIOBJ own[3]={CreateCompatibleBitmap(dc,w*4,h*4),CreateSolidBrush(fill),CreatePen(PS_INSIDEFRAME,px(1)*4,border)},old[3];
    for (int i=0;i<3;i++) old[i]=SelectObject(big,own[i]);
    PatBlt(big,0,0,w*4,h*4,WHITENESS);
    RoundRect(big,0,0,w*4,h*4,d,d);
    SetStretchBltMode(dc,HALFTONE);
    SetBrushOrgEx(dc,0,0,NULL);
    StretchBlt(dc,r.left,r.top,w,h,big,0,0,w*4,h*4,SRCCOPY);
    for (int i=0;i<3;i++) { SelectObject(big,old[i]); DeleteObject(own[i]); }
    DeleteDC(big);
}
static const WCHAR *action_name(Action a,int native) {
    static WCHAR older[64];
    int zh=ui.chinese && (!native || system_han);
    if (a==DOWNGRADE) { wsprintfW(older,L"%s%s",zh?L"安装旧版 ":L"Install ",TEXT(VERSION)); return older; }
    static const WCHAR *const names[][2]={{L"安装",L"Install"},{L"更新",L"Update"},{L"修复",L"Repair"},{L"解除安装",L"Uninstall"}};
    return names[a][!zh];
}
static int idle(void) { return !ui.busy && !ui.done; }
static int visible(int id) {
    switch (id) {
    case ACCEPT: case LANGUAGE: return 1;
    case PLACE: case TERMS: return idle() && (ui.plan==INSTALL || ui.plan==UPDATE);
    case OLDER: return idle() && ui.plan==REPAIR && newer();
    case REMOVE: return idle() && (ui.plan==UPDATE || ui.plan==REPAIR);
    case ADAPTER: return idle() && driver_line;
    default: return idle() && ui.plan!=UNINSTALL;
    }
}
static const WCHAR *label(int id) {
    switch (id) {
    case ACCEPT: return ui.done?l(L"完成",L"Done"):action_name(ui.action,0);
    case LANGUAGE: return ui.chinese?L"English":L"简体中文";
    case PLACE: return l(L"更改位置",L"Change…");
    case OLDER: return action_name(DOWNGRADE,0);
    case REMOVE: return action_name(UNINSTALL,0);
    case TERMS: return l(L"安装或更新即表示同意用户协议和隐私政策（点此查看）",L"By installing you accept the terms and privacy policy (view)");
    case COMMAND: return l(L"添加到 PATH，可在 cmd 和 PowerShell 中使用 hahascale 命令",L"Add hahascale to PATH, for cmd and PowerShell");
    case ADAPTER: return l(L"安装虚拟网卡驱动（需要管理员）",L"Install the adapter driver (administrator)");
    default: return l(L"创建或更新 hahascale 桌面快捷方式",L"Create or update the hahascale desktop shortcut");
    }
}
static const WCHAR *heading(void) {
    static const WCHAR *const words[][2][2]={
        {{L"为当前 Windows 账户安装 hahascale",L"Install hahascale for this Windows account"},{L"安装完成",L"Installation complete"}},
        {{L"有新版本可用",L"An update is available"},{L"更新完成",L"Update complete"}},
        {{L"已安装 hahascale",L"hahascale is already installed"},{L"修复完成",L"Repair complete"}},
        {{L"解除安装 hahascale",L"Uninstall hahascale"},{L"解除安装完成",L"Uninstall complete"}},
        {{L"正在安装旧版",L"Installing an earlier version"},{L"旧版安装完成",L"Earlier version installed"}}};
    return words[ui.action][ui.done][!ui.chinese];
}
static void versions(WCHAR out[200]) {
    int removing=ui.action==UNINSTALL;
    Version own;
    WCHAR now[60],target[60];
    own_version(own);
    const int *t=ui.action==REPAIR?was.version:own;
    name_version(target,t);
    if (ui.done && !removing) lstrcpyW(now,target);
    else if (was.known) name_version(now,was.version);
    else lstrcpyW(now,l(L"未安装",L"Not installed"));
    wsprintfW(out,L"%s%s",ui.done && removing?l(L"已移除版本  ",L"Removed version  "):l(L"当前版本  ",L"Current version  "),now);
    if (!removing && !ui.done) { lstrcatW(out,l(L"         目标版本  ",L"         Target version  ")); lstrcatW(out,target); }
}
static void note(WCHAR out[400]) {
    const WCHAR *s;
    if (ui.busy) s=l(L"正在处理，请稍候…",L"Please wait…");
    else if (ui.done) {
        s=ui.action==UNINSTALL?l(L"已保留个人设置、账户数据和虚拟网卡驱动。",L"Your personal settings, account data and the adapter driver were kept."):
            ui.out.launch_failed?l(L"未能自动启动 hahascale，请从开始菜单手动打开。",L"hahascale could not start. Open it from the Start menu."):
            ui.out.restarted?l(L"hahascale 已重新启动。",L"hahascale has restarted."):
            l(L"请从开始菜单打开 hahascale。",L"Open hahascale from the Start menu.");
        lstrcpyW(out,s);
        if (ui.out.path>0) lstrcatW(out,l(L"新打开的命令行窗口可以使用 hahascale 命令。",L" The hahascale command works in new command prompts."));
        if (ui.out.path<0) lstrcatW(out,l(L"未能更改 PATH，请在 Windows 的环境变量设置中手动更改。",L" PATH could not be changed. Change it in the environment variables of Windows."));
        if (ui.out.kept) { lstrcatW(out,L"\n"); lstrcatW(out,l(L"保留了原安装目录中的部分文件。",L"Some files from the previous installation were kept.")); }
        return;
    } else if (ui.action==INSTALL) s=l(L"安装完成后，请从开始菜单打开 hahascale。",L"After installation, open hahascale from the Start menu.");
    else if (ui.action==UPDATE) s=l(L"更新时将关闭 hahascale，完成后会自动重启应用。网络连接可能会短暂中断。",
        L"Updating will close and automatically restart hahascale. Your network connection may be interrupted briefly.");
    else if (ui.action==REPAIR && newer()) s=l(L"已安装的版本较新。将使用本机缓存修复并重启应用，保留当前版本。",
        L"Repair uses the installed version’s local files and restarts hahascale without downgrading.");
    else if (ui.action==REPAIR) s=l(L"修复将还原程序文件，完成后会自动重启 hahascale。网络连接可能会短暂中断。",
        L"Repairing will restore app files and automatically restart hahascale. Your network connection may be interrupted briefly.");
    else s=l(L"将保留个人设置、账户数据和修改过的文件。",L"Personal settings, account data and modified files will be kept.");
    lstrcpyW(out,s);
}
static void draw_button(const DRAWITEMSTRUCT *d) {
    int id=(int)d->CtlID,main=id==ACCEPT,down=d->itemState&ODS_SELECTED,off=d->itemState&ODS_DISABLED;
    int focus=(d->itemState&ODS_FOCUS) && !(d->itemState&ODS_NOFOCUSRECT);
    COLORREF fill=main?down?RGB(123,10,194):off?BORDER:PURPLE:down?CARD:WHITE;
    COLORREF border=main?fill:id==PLACE || id==REMOVE?BORDER:WHITE;
    PatBlt(d->hDC,0,0,d->rcItem.right,d->rcItem.bottom,WHITENESS);
    rounded(d->hDC,d->rcItem,fill,focus?main?INK:PURPLE:border,12);
    text(d->hDC,label(id),d->rcItem,id==TERMS?9:10,main,main?WHITE:off?BORDER:PURPLE,DT_CENTER|DT_VCENTER|DT_SINGLELINE);
}
static void paint(HDC dc,RECT all) {
    const UINT line=DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS;
    WCHAR s[400];
    HBRUSH b=CreateSolidBrush(PURPLE);
    RECT top=rect(0,0,560,4);
    PatBlt(dc,0,0,all.right,all.bottom,WHITENESS);
    FillRect(dc,&top,b);
    DeleteObject(b);
    HICON icon=LoadImageW(GetModuleHandleW(NULL),MAKEINTRESOURCEW(1),IMAGE_ICON,px(36),px(36),0);
    DrawIconEx(dc,px(32),px(29),icon,px(36),px(36),0,NULL,DI_NORMAL);
    DestroyIcon(icon);
    text(dc,L"hahascale",rect(81,21,342,33),16,1,INK,line);
    wsprintfW(s,L"%s     •     %d.%d MiB",l(L"Windows 极致兼容版",L"Windows Ultra Compatible"),(int)megabytes,(int)(megabytes*10)%10);
    text(dc,s,rect(83,55,330,22),9,0,GREY,line);
    text(dc,heading(),rect(32,87,496,36),14,1,ui.done?PURPLE:INK,line);
    versions(s);
    text(dc,s,rect(32,124,496,26),10,0,GREY,line);
    int whole=!visible(PLACE);
    rounded(dc,rect(32,162,whole?496:382,56),CARD,CARD,12);
    text(dc,ui.action==UPDATE || ui.action==INSTALL?root:was.root,rect(44,162,whole?472:358,56),9,0,GREY,DT_VCENTER|DT_SINGLELINE|DT_PATH_ELLIPSIS);
    note(s);
    text(dc,s,rect(32,259,496,48),9,0,ui.done && ui.out.launch_failed?RGB(158,70,0):GREY,DT_WORDBREAK);
    if (ui.busy) {
        rounded(dc,rect(32,236,496,8),BORDER,BORDER,4);
        if (ui.percent>1) rounded(dc,rect(32,236,496*min(ui.percent,100)/100,8),PURPLE,PURPLE,4);
    }
}
static void refresh(void) {
    static HFONT f;
    HFONT next=font(10,0,ui.chinese);
    for (int i=0;i<BUTTONS;i++) {
        const int *a=buttons[i];
        HWND b=GetDlgItem(window,a[0]);
        RECT r=rect(a[1],a[2],a[3],a[4]);
        if (a[0]==ADAPTER) OffsetRect(&r,0,px(28));
        SendMessageW(b,WM_SETFONT,(WPARAM)next,0);
        SetWindowTextW(b,label(a[0]));
        EnableWindow(b,!ui.busy);
        SetWindowPos(b,NULL,r.left,r.top,r.right-r.left,r.bottom-r.top,
            SWP_NOZORDER|SWP_NOACTIVATE|(visible(a[0])?SWP_SHOWWINDOW:SWP_HIDEWINDOW));
        InvalidateRect(b,NULL,FALSE);
    }
    if (f) DeleteObject(f);
    f=next;
    InvalidateRect(window,NULL,FALSE);
}
static int tell(UINT flags,const WCHAR *title,const WCHAR *s) { return MessageBoxW(window,s,title,flags); }
static void show_fault(const WCHAR *title,Fault f,DWORD error) {
    WCHAR s[900],why[400]={0};
    switch (f) {
    case LOCATION: lstrcpyW(s,box(L"请选择本机磁盘上属于你的文件夹。不能使用系统目录、Program Files、网络路径、磁盘根目录、链接文件夹或已有的 hahascale 文件夹。",
        L"Choose a folder on a local drive that you own. System folders, Program Files, network paths, drive roots, linked folders and existing hahascale folders cannot be used.")); break;
    case RUNNING: lstrcpyW(s,box(L"无法关闭正在运行的 hahascale。请从系统托盘退出后重试。",
        L"hahascale could not be closed. Choose Quit from its tray menu, then try again.")); break;
    case NEWER: lstrcpyW(s,box(L"当前安装包缺少新版的修复文件。请使用对应版本或更高版本的安装包，不会降级。",
        L"This package lacks repair files for the newer installation. Use a matching or newer installer. No downgrade was performed.")); break;
    case CHANGED: lstrcpyW(s,box(L"安装状态已变化。请关闭并重新打开安装包，再选择操作。",
        L"The installed version has changed. Close and reopen the installer to refresh the available actions.")); break;
    case DESKTOP_LINK: lstrcpyW(s,box(L"无法确认 hahascale 桌面快捷方式归属，已保留原文件。请取消勾选桌面快捷方式，或重命名原快捷方式后重试。",
        L"The desktop shortcut could not be verified. It was left unchanged. Uncheck the desktop shortcut option or rename the existing shortcut and try again.")); break;
    case START_LINK: lstrcpyW(s,box(L"无法确认 hahascale 开始菜单快捷方式归属，已保留原文件。请核对它指向的程序，重命名原快捷方式后重试。",
        L"The Start menu shortcut could not be verified. It was left unchanged. Check its target and rename the shortcut before trying again.")); break;
    case FOLDER: lstrcpyW(s,box(L"安装目录或安装记录存在冲突。请核对 hahascale 的安装状态后重试。",
        L"Check the existing hahascale folder and installation record before trying again.")); break;
    default:
        FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM|FORMAT_MESSAGE_IGNORE_INSERTS,NULL,error,0,why,400,NULL);
        wsprintfW(s,L"%s\n%s (%lu)",box(L"请关闭 hahascale，并检查磁盘空间、目录权限和安装包完整性。",
            L"Close hahascale and check free space, folder permissions and the integrity of the package."),why,error);
    }
    tell(MB_ICONWARNING,title,s);
}
static int CALLBACK browse_start(HWND w,UINT msg,LPARAM lp UNUSED,LPARAM folder) {
    if (msg==BFFM_INITIALIZED) SendMessageW(w,BFFM_SETSELECTIONW,TRUE,folder);
    return 0;
}
static void place(void) {
    WCHAR folder[MAX_PATH],picked[MAX_PATH]={0};
    BROWSEINFOW b={0};
    lstrcpyW(folder,root);
    *wcsrchr(folder,'\\')=0;
    b.hwndOwner=window;
    b.pszDisplayName=picked;
    b.lpszTitle=box(L"选择安装位置。将在其中创建 " NAME L" 文件夹。",L"Choose the folder for hahascale. It will hold a new folder " NAME L".");
    b.ulFlags=BIF_RETURNONLYFSDIRS|BIF_NEWDIALOGSTYLE;
    b.lpfn=browse_start;
    b.lParam=(LPARAM)folder;
    LPITEMIDLIST id=SHBrowseForFolderW(&b);
    if (!id) return;
    int ok=SHGetPathFromIDListW(id,picked);
    CoTaskMemFree(id);
    /* The folder of the present installation means: stay there. */
    if (ok && was.known && !lstrcmpiW(picked,was.root)) *wcsrchr(picked,'\\')=0;
    WCHAR here[MAX_PATH];
    lstrcpyW(here,was.root);
    if (was.known) *wcsrchr(here,'\\')=0;
    if (!ok || !(parent_ok(picked) || (was.known && !lstrcmpiW(picked,here)))) { show_fault(L"hahascale",LOCATION,0); return; }
    join(root,picked,NAME);
    refresh();
}
static DWORD WINAPI work(void *p UNUSED) {
    static Outcome o;
    CoInitialize(NULL);
    o=ui.action==UNINSTALL?uninstall():install(ui.action,ui.desktop,ui.driver,ui.command);
    CoUninitialize();
    PostMessageW(window,WM_DONE,0,(LPARAM)&o);
    return 0;
}
static void apply(Action a,int ask) {
    WCHAR s[500],now[60];
    name_version(now,was.version);
    if (ask && a==DOWNGRADE) {
        wsprintfW(s,box(L"确认从 hahascale %s 换回 %s？\n将保留个人设置，重启应用时连接会短暂中断。旧版可能缺少部分功能。",
            L"Replace hahascale %s with %s?\nThe app will restart and briefly disconnect. Settings are kept. Some features may be unavailable."),now,TEXT(VERSION));
        if (tell(MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2,L"hahascale",s)!=IDYES) return;
    } else if (ask && a==UNINSTALL) {
        wsprintfW(s,box(L"确认解除安装 hahascale %s？\n这将关闭应用并断开网络连接。个人设置和账户数据会保留。",
            L"Uninstall hahascale %s?\nThis closes the app and disconnects the network. Your personal settings and account data will be kept."),now);
        if (tell(MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2,L"hahascale",s)!=IDYES) return;
    }
    ui.desktop=IsDlgButtonChecked(window,DESKTOP)==BST_CHECKED;
    ui.command=IsDlgButtonChecked(window,COMMAND)==BST_CHECKED;
    ui.driver=visible(ADAPTER) && IsDlgButtonChecked(window,ADAPTER)==BST_CHECKED;
    ui.action=a; ui.busy=1; ui.percent=0;
    refresh();
    HANDLE t=CreateThread(NULL,0,work,NULL,0,NULL);
    if (t) CloseHandle(t);
    else { ui.busy=0; ui.action=ui.plan; refresh(); }
}
static void finished(Outcome o) {
    WCHAR title[100];
    wsprintfW(title,L"%s%s",action_name(ui.action,1),box(L"失败",L" failed"));
    ui.busy=0;
    if (o.fault) ui.action=ui.plan;
    else { ui.done=1; ui.out=o; }
    refresh();
    SetFocus(GetDlgItem(window,ACCEPT));
    if (o.fault) show_fault(title,o.fault,o.error);
    else if (o.no_adapter) tell(MB_ICONWARNING,L"hahascale",box(
        L"已安装，但虚拟网卡未就绪。可再次打开安装包选择「修复」重试，或在「网络连接」把一张闲置的 TAP-Windows Adapter V9 重命名为小写 hahascale。应用内功能不受影响。",
        L"Installed, but the adapter is not ready. Open this installer again and choose Repair, or rename an unused TAP-Windows Adapter V9 to hahascale in lowercase in Network Connections. In-app features work without it."));
    else if (ui.update && o.restarted) DestroyWindow(window);
}
static void command(int id) {
    if (ui.busy) return;
    if (id==CANCEL || (id==ACCEPT && ui.done)) DestroyWindow(window);
    else if (id==ACCEPT) apply(ui.plan,1);
    else if (id==OLDER) apply(DOWNGRADE,1);
    else if (id==REMOVE) apply(UNINSTALL,1);
    else if (id==PLACE) place();
    else if (id==LANGUAGE) { ui.chinese=!ui.chinese; refresh(); }
    else if (id==TERMS && (INT_PTR)ShellExecuteW(NULL,NULL,L"https://haha2.cc.cd/terms.html",NULL,NULL,SW_SHOWNORMAL)<=32)
        tell(MB_ICONINFORMATION,L"hahascale",box(L"无法打开浏览器，请访问 https://haha2.cc.cd/terms.html",L"Could not open browser. Visit https://haha2.cc.cd/terms.html"));
}
static LRESULT CALLBACK message(HWND w,UINT msg,WPARAM wp,LPARAM lp) {
    static HWND last;
    switch (msg) {
    case WM_COMMAND: if (HIWORD(wp)==BN_CLICKED) command(LOWORD(wp)); return 0;
    /* Default button changes would take the look of the drawn buttons. */
    case DM_GETDEFID: {
        /* Enter presses the button that has the keyboard. */
        int id=GetDlgCtrlID(GetFocus());
        return MAKELONG(id>0 && id!=DESKTOP && id!=ADAPTER && id!=COMMAND?id:ACCEPT,DC_HASDEFID);
    }
    case WM_PROGRESS: ui.percent=(int)wp; InvalidateRect(w,NULL,FALSE); return 0;
    case WM_DONE: finished(*(Outcome*)lp); return 0;
    case WM_DRAWITEM: draw_button((const DRAWITEMSTRUCT*)lp); return TRUE;
    case WM_CTLCOLORSTATIC: case WM_CTLCOLORBTN:
        SetTextColor((HDC)wp,INK);
        SetBkColor((HDC)wp,WHITE);
        return (LRESULT)GetStockObject(WHITE_BRUSH);
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT p;
        RECT r;
        HDC dc=BeginPaint(w,&p),memory=CreateCompatibleDC(dc);
        GetClientRect(w,&r);
        HBITMAP b=CreateCompatibleBitmap(dc,r.right,r.bottom);
        HGDIOBJ old=SelectObject(memory,b);
        paint(memory,r);
        BitBlt(dc,0,0,r.right,r.bottom,memory,0,0,SRCCOPY);
        SelectObject(memory,old);
        DeleteObject(b);
        DeleteDC(memory);
        EndPaint(w,&p);
        return 0;
    }
    /* Coming back from another window keeps the keyboard where it was. */
    case WM_ACTIVATE:
        if (LOWORD(wp)==WA_INACTIVE && IsChild(w,GetFocus())) last=GetFocus();
        break;
    case WM_SETFOCUS: if (last) SetFocus(last); return 0;
    case WM_CLOSE: command(CANCEL); return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(w,msg,wp,lp);
}
/* The running Uninstall.exe cannot delete itself. */
static void leave(void) {
    WCHAR shell[MAX_PATH],command[MAX_PATH*5],temp[MAX_PATH];
    if (!own_uninstaller() || !ui.done || !GetEnvironmentVariableW(L"ComSpec",shell,MAX_PATH)) return;
    wsprintfW(command,L"\"%s\" /d /c \"ping -n 3 127.0.0.1 >nul & del \"%s\" & rd \"%s\"\"",shell,self,was.root);
    GetTempPathW(MAX_PATH,temp);
    HANDLE p=start(command,temp,SW_HIDE);
    if (p) CloseHandle(p);
}
int WINAPI wWinMain(HINSTANCE module,HINSTANCE before UNUSED,WCHAR *line,int show UNUSED) {
    WNDCLASSEXW c={0};
    WCHAR name[MAX_PATH];
    const WCHAR *adapter;
    DWORD size=0;
    Version own;
    DWORD n=GetModuleFileNameW(NULL,self,MAX_PATH);
    if (!n || n>=MAX_PATH) return 1;
    if (!lstrcmpW(line,L"--adapter")) return !add_adapter(); /* as administrator, for another copy of this */
    if (!programs(root)) return 1;
    lstrcatW(root,L"\\" NAME);
    CreateMutexW(NULL,TRUE,L"Local\\HahaP2PLinkSetup");
    if (GetLastError()==ERROR_ALREADY_EXISTS) {
        tell(MB_ICONINFORMATION,L"hahascale",L"Another hahascale installer or uninstaller is running. Close it before trying again.");
        return 3;
    }
    OleInitialize(NULL);
    was=installed();
    own_version(own);
    if (own_uninstaller()) {
        lstrcpyW(name,self);
        *wcsrchr(name,'\\')=0;
        if (!was.known || lstrcmpiW(name,was.root)) { show_fault(L"hahascale",FOLDER,0); return 1; }
        ui.plan=UNINSTALL;
    } else {
        ui.plan=!was.known?INSTALL:compare(was.version,own)<0?UPDATE:REPAIR;
        ui.update=!lstrcmpW(line,L"--update");
    }
    ui.action=ui.plan;
    if (was.known) lstrcpyW(root,was.root);
    choose_fonts();
    for (int i=0;item(NULL,i,name);i++) if (resource(NULL,100+i,&size)) megabytes+=size/1048576.;
    driver_line=ui.plan!=UNINSTALL && driver_for(&adapter,&size) && (vista() || IsUserAnAdmin()) && !adapter_ready();
    extra=ui.plan==UNINSTALL?0:driver_line?56:28;
    HDC dc=GetDC(NULL);
    dpi=GetDeviceCaps(dc,LOGPIXELSX);
    ReleaseDC(NULL,dc);

    c.cbSize=sizeof(c);
    c.lpfnWndProc=message;
    c.hInstance=module;
    c.hIcon=LoadIconW(module,MAKEINTRESOURCEW(1));
    c.hIconSm=LoadImageW(module,MAKEINTRESOURCEW(1),IMAGE_ICON,GetSystemMetrics(SM_CXSMICON),GetSystemMetrics(SM_CYSMICON),LR_SHARED);
    c.hCursor=LoadCursorW(NULL,IDC_ARROW);
    c.lpszClassName=L"hahascale setup";
    RegisterClassExW(&c);
    DWORD style=WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX|WS_CLIPCHILDREN;
    RECT r={0,0,px(560),px(400+extra)},area={0,0,800,600};
    AdjustWindowRectEx(&r,style,FALSE,WS_EX_CONTROLPARENT);
    SystemParametersInfoW(SPI_GETWORKAREA,0,&area,0);
    int w=r.right-r.left,h=r.bottom-r.top;
    window=CreateWindowExW(WS_EX_CONTROLPARENT,c.lpszClassName,L"hahascale",style,(area.left+area.right-w)/2,(area.top+area.bottom-h)/2,
        w,h,NULL,NULL,module,NULL);
    if (!window) return 1;
    for (int i=0;i<BUTTONS;i++) {
        int id=buttons[i][0];
        CreateWindowExW(0,L"BUTTON",NULL,WS_CHILD|WS_TABSTOP|(id==DESKTOP || id==ADAPTER || id==COMMAND?BS_AUTOCHECKBOX:BS_OWNERDRAW),
            0,0,0,0,window,(HMENU)(INT_PTR)id,module,NULL);
    }
    CheckDlgButton(window,DESKTOP,ui.plan==INSTALL || own_link(CSIDL_DESKTOPDIRECTORY,was.root)==1?BST_CHECKED:BST_UNCHECKED);
    CheckDlgButton(window,COMMAND,was.known && set_path(was.root,NULL,NULL,1)?BST_CHECKED:BST_UNCHECKED);
    /* An update asks for no administrator. */
    CheckDlgButton(window,ADAPTER,ui.update?BST_UNCHECKED:BST_CHECKED);
    refresh();
    ShowWindow(window,SW_SHOWNORMAL);
    /* Removing is never one accidental Enter away. */
    SetFocus(GetDlgItem(window,ui.plan==UNINSTALL?LANGUAGE:ACCEPT));
    if (ui.update) apply(newer()?DOWNGRADE:ui.plan,0);
    MSG m;
    while (GetMessageW(&m,NULL,0,0)>0) if (!IsDialogMessageW(window,&m)) { TranslateMessage(&m); DispatchMessageW(&m); }
    leave();
    return 0;
}
