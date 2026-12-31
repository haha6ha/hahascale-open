/* Persist only a non-sensitive retry interval and explicit opt-in. Bind
 * consent to this Windows account, control origin and stable account ID. */
#include <windows.h>
#include <wincrypt.h>
#include <string.h>
#include "classic.h"
#include "preferences.h"

#define STORE "Software\\hahascale\\Classic\\Preferences"
#define DELAY "RetrySeconds"
#define ORIGIN "always\nhttps://haha2.cc.cd\n"
#define MAX_RECORD 8192
#ifdef CLASSIC_LOOPBACK_TEST
/* No registry access during integration. DPAPI and account binding remain real. */
static BYTE testRecord[2][MAX_RECORD];
static DWORD testSize[2];
static DWORD testDelay=5;
static char testOwner[2][26];
static int read_value(const char *name,DWORD type,BYTE *data,DWORD *size) {
    if (type==REG_DWORD) { memcpy(data,&testDelay,sizeof(testDelay)); return 1; }
    int key=name[0]=='T';
    if (!testSize[key] || strcmp(name,testOwner[key]) || *size<testSize[key]) return 0;
    *size=testSize[key]; memcpy(data,testRecord[key],*size);
    return 1;
}
static int write_value(const char *name,DWORD type,const BYTE *data,DWORD size) {
    if (type==REG_DWORD) { memcpy(&testDelay,data,sizeof(testDelay)); return 1; }
    if (size>MAX_RECORD) return 0;
    int key=name[0]=='T';
    if (!size && strcmp(name,testOwner[key])) return 1;
    strcpy(testOwner[key],name); testSize[key]=size;
    if (size) memcpy(testRecord[key],data,size);
    return 1;
}
#else
static int read_value(const char *name,DWORD type,BYTE *data,DWORD *size) {
    HKEY key;
    DWORD actual=0;
    if (RegOpenKeyExA(HKEY_CURRENT_USER,STORE,0,KEY_QUERY_VALUE,&key)!=ERROR_SUCCESS) return 0;
    LONG rc=RegQueryValueExA(key,name,NULL,&actual,data,size);
    RegCloseKey(key);
    return rc==ERROR_SUCCESS && actual==type;
}
static int write_value(const char *name,DWORD type,const BYTE *data,DWORD size) {
    HKEY key;
    LONG rc=RegCreateKeyExA(HKEY_CURRENT_USER,STORE,0,NULL,0,KEY_SET_VALUE,NULL,&key,NULL);
    if (rc!=ERROR_SUCCESS) return 0;
    rc=data ? RegSetValueExA(key,name,0,type,data,size) : RegDeleteValueA(key,name);
    RegCloseKey(key);
    return rc==ERROR_SUCCESS || (!data && rc==ERROR_FILE_NOT_FOUND);
}
#endif
int prefs_delay_valid(int s) {
    return s==0 || s==1 || s==3 || s==5 || s==10 || s==15 || s==30 || s==60;
}
int classic_retry_seconds(void) {
    DWORD n=0,size=sizeof(n);
    return read_value(DELAY,REG_DWORD,(BYTE*)&n,&size) && size==sizeof(n) && prefs_delay_valid((int)n) ? (int)n : 5;
}
int prefs_delay_save(int seconds) {
    DWORD delay=(DWORD)seconds;
    return prefs_delay_valid(seconds) && write_value(DELAY,REG_DWORD,(BYTE*)&delay,sizeof(delay));
}
/* Preserve the original direct-consent record exactly. TAP has a separate
 * key and DPAPI binding, so neither preference can enable the other. */
static int preference(const char *account,int requested,int adapter) {
    if (!account || strlen(account)!=24 || strspn(account,"0123456789abcdef")!=24 ||
        requested<HS_DIRECT_SAVED || requested>HS_DIRECT_ALWAYS) return -1;
    char name[26]={'T'};
    memcpy(name+adapter,account,25);
    if (requested==HS_DIRECT_OFF || requested==HS_DIRECT_ONCE)
        return write_value(name,REG_BINARY,NULL,0) ? requested : -1;

    BYTE binding[sizeof(ORIGIN)-1+25]=ORIGIN;
    DWORD length=sizeof(ORIGIN)-1+24+adapter;
    memcpy(binding+sizeof(ORIGIN)-1,name,24+adapter);
    DATA_BLOB input={length,binding}, output={0};
    int result;
    if (requested==HS_DIRECT_ALWAYS) {
        if (!CryptProtectData(&input,L"hahascale Classic",NULL,NULL,NULL,CRYPTPROTECT_UI_FORBIDDEN,&output)) return -1;
        result=output.cbData>0 && output.cbData<=MAX_RECORD &&
            write_value(name,REG_BINARY,output.pbData,output.cbData) ? HS_DIRECT_ALWAYS : -1;
    } else {
        BYTE record[MAX_RECORD];
        input.cbData=sizeof(record); input.pbData=record;
        if (!read_value(name,REG_BINARY,record,&input.cbData) || !input.cbData ||
            !CryptUnprotectData(&input,NULL,NULL,NULL,NULL,CRYPTPROTECT_UI_FORBIDDEN,&output)) return HS_DIRECT_OFF;
        result=output.cbData==length && !memcmp(output.pbData,binding,length)
            ? HS_DIRECT_ALWAYS : HS_DIRECT_OFF;
    }
    if (output.pbData) {
        SecureZeroMemory(output.pbData,output.cbData);
        LocalFree(output.pbData);
    }
    return result;
}
int prefs_consent(const char *account,int requested) {
    return preference(account,requested,0);
}
int prefs_adapter(const char *account) {
    return preference(account,HS_DIRECT_SAVED,1)==HS_DIRECT_ALWAYS;
}
int prefs_adapter_save(const char *account,int enabled) {
    return preference(account,enabled?HS_DIRECT_ALWAYS:HS_DIRECT_OFF,1)>=0;
}
