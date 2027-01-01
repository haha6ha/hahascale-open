/* Identities of this device. See store.h. */
#include <windows.h>
#include <wincrypt.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "store.h"
#include "wg.h"
#include "mbedtls/sha256.h"

typedef unsigned char Byte;
enum { KEYS_LIMIT=256*1024, LINE=1+24+1+64 };
enum { MISSING, FOUND, DAMAGED, FAILED };
static const char KEYS[]="hahascale|device-keys|v1";

static int account_id(const char *s) { return s && strlen(s)==24 && strspn(s,"0123456789abcdef")==24; }
static void to_hex(char *out,const Byte *p,int n) { for (int i=0;i<n;i++) sprintf(out+2*i,"%02x",p[i]); }
static int from_hex(Byte *out,const char *s,int n) {
    static const char digits[]="0123456789abcdef";
    for (int i=0;i<2*n;i++) {
        const char *d=s[i]?strchr(digits,s[i]):NULL;
        if (!d) return 0;
        out[i/2]=(Byte)(out[i/2]<<4|(d-digits));
    }
    return 1;
}

/* The folder of the store, then name. Folders are created on demand. */
static int locate(WCHAR path[MAX_PATH],const WCHAR *name,int create) {
#ifdef CLASSIC_LOOPBACK_TEST
    if (!GetCurrentDirectoryW(MAX_PATH-80,path)) return 0;
#else
    if (SHGetFolderPathW(NULL,CSIDL_LOCAL_APPDATA,NULL,0,path)!=S_OK) return 0;
#endif
    if (wcslen(path)+wcslen(name)+60>MAX_PATH) return 0; /* room for a temporary name */
    wcscat(path,L"\\P2PLink");
    if (create) CreateDirectoryW(path,NULL);
    const WCHAR *folder=wcschr(name,'\\');
    if (create && folder) {
        size_t n=wcslen(path);
        wcscat(path,L"\\"); wcsncat(path,name,folder-name);
        CreateDirectoryW(path,NULL);
        path[n]=0;
    }
    wcscat(path,L"\\"); wcscat(path,name);
    return 1;
}
/* A small regular file. Links and unexpected sizes count as damaged. */
static int read_file(const WCHAR *path,Byte *out,DWORD limit,DWORD *size) {
    DWORD kind=GetFileAttributesW(path);
    if (kind==INVALID_FILE_ATTRIBUTES) {
        DWORD e=GetLastError();
        return e==ERROR_FILE_NOT_FOUND || e==ERROR_PATH_NOT_FOUND?MISSING:FAILED;
    }
    if (kind&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) return DAMAGED;
    HANDLE f=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    if (f==INVALID_HANDLE_VALUE) return FAILED;
    DWORD high,low=GetFileSize(f,&high);
    int result=high || !low || low>limit?DAMAGED:ReadFile(f,out,low,size,NULL) && *size==low?FOUND:FAILED;
    CloseHandle(f);
    return result;
}
/* A reader sees the old or the new content. */
static int replace(const WCHAR *path,const Byte *data,DWORD n) {
    WCHAR temp[MAX_PATH+40];
    Byte id[8];
    DWORD done=0,kind=GetFileAttributesW(path);
    if ((kind!=INVALID_FILE_ATTRIBUTES && kind&FILE_ATTRIBUTE_REPARSE_POINT) || !wg_random(id,8)) return 0;
    wcscpy(temp,path); wcscat(temp,L".");
    WCHAR *end=temp+wcslen(temp);
    for (int i=0;i<8;i++) wsprintfW(end+2*i,L"%02x",id[i]);
    wcscat(temp,L".tmp");
    HANDLE f=CreateFileW(temp,GENERIC_WRITE,0,NULL,CREATE_NEW,0,NULL);
    if (f==INVALID_HANDLE_VALUE) return 0;
    int ok=WriteFile(f,data,n,&done,NULL) && done==n && FlushFileBuffers(f);
    CloseHandle(f);
    ok=ok && MoveFileExW(temp,path,MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH);
    if (!ok) DeleteFileW(temp);
    return ok;
}
/* The result is freed with release. */
static int protection(int seal,const Byte *data,DWORD n,const char *purpose,DATA_BLOB *out) {
    DATA_BLOB in={n,(Byte*)data},entropy={(DWORD)strlen(purpose),(Byte*)purpose};
    out->pbData=NULL; out->cbData=0;
    return (seal?CryptProtectData(&in,NULL,&entropy,NULL,NULL,CRYPTPROTECT_UI_FORBIDDEN,out):
                 CryptUnprotectData(&in,NULL,&entropy,NULL,NULL,CRYPTPROTECT_UI_FORBIDDEN,out)) && out->pbData;
}
static void release(DATA_BLOB *b) {
    if (!b->pbData) return;
    SecureZeroMemory(b->pbData,b->cbData);
    LocalFree(b->pbData);
}
static void vpn_name(WCHAR out[40],const char *account,const char *ending) {
    wsprintfW(out,L"vpn\\%S.%S",account,ending);
}

int store_installation(const char *account,char text[65]) {
    WCHAR name[40],path[MAX_PATH];
    Byte raw[32];
    DWORD n=0;
    if (!account_id(account)) return 0;
    vpn_name(name,account,"id");
    if (!locate(path,name,1)) return 0;
    int found=read_file(path,raw,32,&n);
    if (found==MISSING) found=wg_random(raw,32) && replace(path,raw,32)?FOUND:FAILED,n=32;
    if (found!=FOUND || n!=32) return 0;
    to_hex(text,raw,32);
    SecureZeroMemory(raw,32);
    return 1;
}

/* The secret, then a line "device key" for every known device. */
static int parse(const char *s,DWORD n,DeviceKeys *keys) {
    if (n<64 || (n-64)%LINE || (n-64)/LINE>STORE_KNOWN || !from_hex(keys->secret,s,32)) return 0;
    keys->count=(int)(n-64)/LINE;
    for (int i=0;i<keys->count;i++) {
        const char *line=s+64+i*LINE;
        if (line[0]!='\n' || line[25]!=' ' || !from_hex(keys->known[i].id,line+1,12) ||
            !from_hex(keys->known[i].key,line+26,32)) return 0;
    }
    return 1;
}
int store_save_keys(const char *account,const DeviceKeys *keys) {
    WCHAR name[40],path[MAX_PATH];
    DATA_BLOB sealed={0};
    if (!account_id(account)) return 0;
    vpn_name(name,account,"keys");
    DWORD n=64+keys->count*LINE;
    char *text=malloc(n+1);
    if (!text) return 0;
    to_hex(text,keys->secret,32);
    for (int i=0;i<keys->count;i++) {
        char *line=text+64+i*LINE;
        line[0]='\n'; to_hex(line+1,keys->known[i].id,12);
        line[25]=' '; to_hex(line+26,keys->known[i].key,32);
    }
    int ok=locate(path,name,1) && protection(1,(Byte*)text,n,KEYS,&sealed) && replace(path,sealed.pbData,sealed.cbData);
    release(&sealed);
    SecureZeroMemory(text,n);
    free(text);
    return ok;
}
int store_keys(const char *account,DeviceKeys *keys) {
    WCHAR name[40],path[MAX_PATH],bad[MAX_PATH];
    DWORD n=0;
    memset(keys,0,sizeof(*keys));
    if (!account_id(account)) return 0;
    vpn_name(name,account,"keys");
    if (!locate(path,name,1)) return 0;
    Byte *raw=malloc(2*KEYS_LIMIT);
    if (!raw) return 0;
    int found=read_file(path,raw,2*KEYS_LIMIT,&n);
    if (found==FOUND) {
        DATA_BLOB plain={0};
        if (!protection(0,raw,n,KEYS,&plain) || !parse((char*)plain.pbData,plain.cbData,keys)) found=DAMAGED;
        release(&plain);
    }
    free(raw);
    if (found==FOUND) return 1;
    /* A damaged file never becomes readable again. Keep it aside. The other
     * devices report the new key as a changed one. */
    wcscpy(bad,path); wcscat(bad,L".bad");
    if (found==DAMAGED && !MoveFileExW(path,bad,MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)) return 0;
    if (found==FAILED) return 0;
    memset(keys,0,sizeof(*keys));
    return wg_random(keys->secret,32) && store_save_keys(account,keys);
}

int store_read(const WCHAR *name,const char *purpose,char *out,int limit) {
    WCHAR path[MAX_PATH];
    DWORD n=0,size=limit+1024; /* room for the seal */
    if (!locate(path,name,0)) return -1;
    Byte *raw=malloc(size);
    if (!raw) return -1;
    int found=read_file(path,raw,size,&n),length=-1;
    if (found==MISSING) { free(raw); return 0; }
    if (found==FOUND && purpose) {
        DATA_BLOB plain={0};
        if (protection(0,raw,n,purpose,&plain) && plain.cbData && plain.cbData<=(DWORD)limit) {
            length=(int)plain.cbData;
            memcpy(out,plain.pbData,length);
        }
        release(&plain);
    } else if (found==FOUND && n<=(DWORD)limit) memcpy(out,raw,length=(int)n);
    SecureZeroMemory(raw,size);
    free(raw);
    return length;
}
int store_write(const WCHAR *name,const char *purpose,const char *data,int n) {
    WCHAR path[MAX_PATH];
    if (!locate(path,name,data!=NULL)) return 0;
    if (!data) {
        DWORD e=DeleteFileW(path)?0:GetLastError();
        return !e || e==ERROR_FILE_NOT_FOUND || e==ERROR_PATH_NOT_FOUND;
    }
    if (!purpose) return replace(path,(const Byte*)data,n);
    DATA_BLOB sealed={0};
    int ok=protection(1,(const Byte*)data,n,purpose,&sealed) && replace(path,sealed.pbData,sealed.cbData);
    release(&sealed);
    return ok;
}
int store_logins(char (*accounts)[25],int limit) {
    WCHAR path[MAX_PATH];
    WIN32_FIND_DATAW f;
    int n=0;
    if (!locate(path,L"vpn\\*.login",0)) return 0;
    HANDLE h=FindFirstFileW(path,&f);
    if (h==INVALID_HANDLE_VALUE) return 0;
    do if (n<limit && wcslen(f.cFileName)==30 && WideCharToMultiByte(CP_ACP,0,f.cFileName,24,accounts[n],24,NULL,NULL)==24) {
        accounts[n][24]=0;
        n+=account_id(accounts[n]);
    } while (FindNextFileW(h,&f));
    FindClose(h);
    return n;
}
/* The installer of an update, one at a time. It cannot remove itself. */
void store_clean_update(void) {
    WCHAR path[MAX_PATH];
    WIN32_FIND_DATAW f;
    if (!locate(path,L"update",0)) return;
    DWORD kind=GetFileAttributesW(path);
    if (kind==INVALID_FILE_ATTRIBUTES || kind&FILE_ATTRIBUTE_REPARSE_POINT || !(kind&FILE_ATTRIBUTE_DIRECTORY)) return;
    WCHAR *end=path+wcslen(path);
    wcscpy(end,L"\\*");
    HANDLE h=FindFirstFileW(path,&f);
    if (h!=INVALID_HANDLE_VALUE) {
        do if (end-path+1+wcslen(f.cFileName)<MAX_PATH) { wcscpy(end+1,f.cFileName); DeleteFileW(path); } while (FindNextFileW(h,&f));
        FindClose(h);
    }
    *end=0;
    RemoveDirectoryW(path);
}
int store_update(const char *name,const char *data,int n,WCHAR path[MAX_PATH]) {
    WCHAR file[120];
    store_clean_update();
    return wsprintfW(file,L"update\\%S",name)>0 && locate(path,file,1) && replace(path,(const Byte*)data,n);
}
void store_digest(const char *text,WCHAR out[65]) {
    Byte hash[32]={0};
    mbedtls_sha256((const Byte*)text,strlen(text),hash,0);
    for (int i=0;i<32;i++) wsprintfW(out+2*i,L"%02X",hash[i]);
}

/* No file of the user is touched. */
int store_selftest(void) {
    static DeviceKeys keys;
    char text[64+LINE+1];
    DATA_BLOB sealed={0},plain={0},other={0};
    memset(text,'a',sizeof(text));
    text[64]='\n'; text[64+25]=' '; text[64+LINE]=0;
    int ok=parse(text,64+LINE,&keys) && keys.count==1 && keys.secret[31]==0xaa && keys.known[0].key[31]==0xaa &&
        !parse(text,64+LINE-1,&keys) && !parse(text+1,64+LINE-1,&keys) && !account_id("../x") &&
        protection(1,(Byte*)text,64,KEYS,&sealed) && protection(0,sealed.pbData,sealed.cbData,KEYS,&plain) &&
        plain.cbData==64 && !memcmp(plain.pbData,text,64) && !protection(0,sealed.pbData,sealed.cbData,"x",&other);
    release(&sealed); release(&plain); release(&other);
    SecureZeroMemory(&keys,sizeof(keys));
    return ok;
}
