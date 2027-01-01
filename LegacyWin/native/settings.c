/* Choices of this PC, in the files that Windows/client/src/store.rs uses. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app.h"
#include "store.h"

#define RUN L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
static const char *const languages[]={"system","zh","en"},*const themes[]={"system","light","dark"};

static int preview(void) { return A.demo; }
static const char *read_text(const WCHAR *name,char out[64]) {
    int n=preview()?0:store_read(name,NULL,out,63);
    out[max(n,0)]=0;
    char *p=out;
    if (!strncmp(p,"\xef\xbb\xbf",3)) p+=3;
    while (*p==' ' || *p=='\t' || *p=='\r' || *p=='\n') p++;
    for (char *e=p+strlen(p);e>p && strchr(" \t\r\n",e[-1]);) *--e=0;
    return p;
}
static int write_text(const WCHAR *name,const char *s) { return preview() || store_write(name,NULL,s,(int)strlen(s)); }
static int find(const char *const *list,const char *s) {
    for (int i=1;i<3;i++) if (!strcmp(list[i],s)) return i;
    return 0;
}
void save_language(Language v) { write_text(L"ui-language.txt",languages[v]); }
int save_theme(Theme v) { return write_text(L"ui-theme.txt",themes[v]); }
int save_reconnect(void) {
    char s[24];
    snprintf(s,sizeof(s),"%d %d",A.reconnect?1:0,A.delay);
    return write_text(L"haha-reconnect.txt",s);
}
int save_update_check(int on) { return write_text(L"update-check.txt",on?"1":"0"); }
int save_auto_update(int on) { return write_text(L"auto-update.txt",on?"1":"0"); }
int save_shields(int on) { return write_text(L"shields-up.txt",on?"1":"0"); }
int save_update_source(int github) { return write_text(L"update-source.txt",github?"github":"site"); }
int save_ping_count(int n) {
    char s[12];
    snprintf(s,sizeof(s),"%d",n);
    return write_text(L"haha-ping-count.txt",s);
}

/* ---- start with Windows ---- */

static int own_command(WCHAR out[MAX_PATH+20]) {
    WCHAR path[MAX_PATH];
    DWORD n=GetModuleFileNameW(NULL,path,MAX_PATH);
    if (!n || n>=MAX_PATH) return 0;
    lstrcpyW(out,L"\""); lstrcatW(out,path); lstrcatW(out,L"\" --background");
    return 1;
}
static int run_value(WCHAR *out,DWORD chars) {
    HKEY key;
    DWORD type=0,size=(chars-1)*sizeof(WCHAR);
    if (RegOpenKeyExW(HKEY_CURRENT_USER,RUN,0,KEY_QUERY_VALUE,&key)) return 0;
    LONG e=RegQueryValueExW(key,L"hahascale",NULL,&type,(BYTE*)out,&size);
    RegCloseKey(key);
    if (e || type!=REG_SZ) return 0;
    out[size/sizeof(WCHAR)]=0;
    return 1;
}
static int autostart_on(void) {
    WCHAR own[MAX_PATH+20],now[MAX_PATH+40];
    return own_command(own) && run_value(now,MAX_PATH+40) && !lstrcmpiW(own,now);
}
int set_autostart(int on) {
    WCHAR own[MAX_PATH+20];
    HKEY key;
    if (preview()) return 0;
    if (own_command(own) && !RegCreateKeyExW(HKEY_CURRENT_USER,RUN,0,NULL,0,KEY_SET_VALUE,NULL,&key,NULL)) {
        if (on) RegSetValueExW(key,L"hahascale",0,REG_SZ,(BYTE*)own,(lstrlenW(own)+1)*sizeof(WCHAR));
        else RegDeleteValueW(key,L"hahascale");
        RegCloseKey(key);
    }
    A.autostart=autostart_on();
    return A.autostart==!!on;
}
/* The program was moved: follow it when the old one is gone. */
static void repair_autostart(void) {
    WCHAR now[MAX_PATH+40];
    if (!run_value(now,MAX_PATH+40) || now[0]!='"') return;
    WCHAR *end=wcschr(now+1,'"');
    if (!end || lstrcmpiW(end,L"\" --background")) return;
    *end=0;
    if (GetFileAttributesW(now+1)==INVALID_FILE_ATTRIBUTES) set_autostart(1);
}

void load_settings(void) {
    static const int counts[]={10,30,100,0},delays[]={1,3,5,10,15,30,60};
    char raw[64];
    int on,seconds;
    /* English until another language is chosen. */
    const char *chosen=read_text(L"ui-language.txt",raw);
    A.language=*chosen?find(languages,chosen):LANG_EN;
    english=A.language==LANG_EN || (A.language==LANG_SYSTEM && PRIMARYLANGID(GetUserDefaultUILanguage())!=LANG_CHINESE);
    A.theme=find(themes,read_text(L"ui-theme.txt",raw));
    A.ping.count=10;
    const char *s=read_text(L"haha-ping-count.txt",raw);
    for (int i=0;i<4 && *s;i++) if (counts[i]==atoi(s)) A.ping.count=counts[i];
    A.updateCheck=strcmp(read_text(L"update-check.txt",raw),"0")!=0;
    A.autoUpdate=!strcmp(read_text(L"auto-update.txt",raw),"1");
    A.shields=!strcmp(read_text(L"shields-up.txt",raw),"1");
    A.updateGithub=!strcmp(read_text(L"update-source.txt",raw),"github");
    A.reconnect=1; A.delay=5;
    if (sscanf(read_text(L"haha-reconnect.txt",raw),"%d %d",&on,&seconds)==2)
        for (int i=0;i<7;i++) if (delays[i]==seconds) { A.delay=seconds; A.reconnect=on==1; }
    if (preview()) return;
    repair_autostart();
    A.autostart=autostart_on();
}
