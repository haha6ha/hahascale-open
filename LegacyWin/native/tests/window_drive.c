/* Drives the real window for window.mjs. Never linked into a release. The
 * first line of stdin is the port of the local fixture. */
#ifndef CLASSIC_LOOPBACK_TEST
#error Requires isolated HTTPS fixture
#endif
#include <windows.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../app.h"
#include "../core.h"
#include "../peer.h"

int classic_test_port;
static char line[4096],chosen[1024];
int test_choice(WCHAR *path) { return MultiByteToWideChar(CP_UTF8,0,chosen,-1,path,1024)>1; }
static HANDLE done;

static Act named(Node *n,const char *name) {
    Act found={0},a;
    for (Node *k=n->first;k;k=k->next) if ((a=named(k,name)).f) found=a;
    if (!found.f && n->on.f && !n->off && n->name && !strncmp(n->name,name,strlen(name))) return n->on;
    return found;
}
static int menu(Node *n,const char *name) {
    if (n->menu.f && n->name && !strncmp(n->name,name,strlen(name))) { drop_menu(n->menu); return 1; }
    for (Node *k=n->first;k;k=k->next) if (menu(k,name)) return 1;
    return 0;
}
static void state(void) {
    cJSON *o=cJSON_CreateObject(),*list;
#define INT(k,v) cJSON_AddNumberToObject(o,k,v)
#define STR(k,v) cJSON_AddStringToObject(o,k,v)
    STR("ask",asking()?asking():""); INT("shields",A.shields); INT("updateCheck",A.updateCheck);
    STR("page",A.screen.name); STR("note",A.bubble?A.bubble:""); STR("ip",A.myIp); STR("account",A.account);
    INT("session",A.session); INT("working",A.working); INT("changing",A.changing); INT("paused",A.paused); INT("frozen",A.frozen);
    INT("persistent",A.persistent); INT("retrying",retrying()); INT("stale",A.stale); INT("shared",A.sharedCount);
    INT("adapter",A.adapter); INT("alwaysAdapter",A.alwaysAdapter);
    INT("exit",A.exit); INT("exitPeer",A.exitPeer); INT("full",A.full); INT("alwaysExit",A.alwaysExit); INT("offers",A.offerCount);
    INT("direct",A.directShare); INT("directPending",A.directPending); INT("directCount",A.directCount);
    INT("pingRunning",A.ping.running); INT("pingCount",A.ping.last.count); INT("pingReceived",A.ping.last.received);
    INT("release",A.release); INT("pair",A.pair!=NULL); INT("joined",A.pair && A.pair->joined);
    STR("exitLabel",exit_label()); STR("history",typed_text("pair-history")); INT("incoming",A.pair?A.pair->file.size:0); STR("pairCode",A.pair?A.pair->code:"");
    list=cJSON_AddArrayToObject(o,"devices");
    for (int i=0;i<A.deviceCount+A.sharedCount;i++) {
        Device *d=i<A.deviceCount?A.devices+i:A.shared+i-A.deviceCount;
        cJSON *row=cJSON_CreateObject();
        char code[64];
        Path p=core_path(d->ip);
        cJSON_AddStringToObject(row,"ip",d->ip); cJSON_AddStringToObject(row,"name",d->name);
        cJSON_AddNumberToObject(row,"online",d->online);
        cJSON_AddStringToObject(row,"path",path_label(p));
        cJSON_AddNumberToObject(row,"safety",core_safety(d->ip,code)); cJSON_AddStringToObject(row,"code",code);
        cJSON_AddItemToArray(list,row);
    }
    char *text=cJSON_PrintUnformatted(o);
    puts(text);
    cJSON_free(text); cJSON_Delete(o);
}
static void picture(const char *path) {
    int w=452,h=691;
    const unsigned head[]={54,40,w,-h,1|32<<16,0,0,0,0,0,0};
    unsigned size=54+w*h*4,none=0;
    A.width=0;
    app_paint(NULL,w,h);
    FILE *f=fopen(path,"wb");
    if (!f) return;
    fwrite("BM",1,2,f); fwrite(&size,4,1,f); fwrite(&none,4,1,f); fwrite(head,1,44,f);
    fwrite(gfx_bits(),4,w*h,f);
    fclose(f);
}
int mock_post(const unsigned char *p,int n); /* card_mock.c */
int mock_take(unsigned char *p);
static void run(void *p UNUSED) {
    char *rest=strchr(line,' ');
    if (rest) *rest++=0; else rest=line+strlen(line);
    if (!strcmp(line,"STATE")) state();
    else if (!strcmp(line,"TAP")) {
        A.dirty=1; app_settle();
        Node *all=page_view();
        Act act=named(all,rest);
        if (A.frozen || !act.f) puts("NONE");
        else { fire(act); puts("OK"); }
        A.dirty=1;
    } else if (!strcmp(line,"MENU")) {
        A.dirty=1; app_settle();
        puts(menu(page_view(),rest)?"OK":"NONE");
        A.dirty=1;
    } else if (!strcmp(line,"PUT")) {
        char *text=strchr(rest,' ');
        *text++=0;
        /* As a person: into the live input control, key by key. */
        WCHAR keys[256],kind[16]=L"";
        A.dirty=1; app_settle();
        edit_field(rest); app_settle();
        HWND input=GetFocus();
        GetClassNameW(input,kind,16);
        MultiByteToWideChar(CP_UTF8,0,text,-1,keys,256);
        SendMessageW(input,WM_CHAR,1,1); /* Ctrl+A */
        for (WCHAR *k=keys;*k;k++) SendMessageW(input,WM_CHAR,*k,1);
        stop_editing();
        puts(!lstrcmpiW(kind,L"Edit") && !strcmp(typed_text(rest),text)?"OK":"LOST");
    } else if (!strcmp(line,"YES")) { unask(1); puts("OK"); }
    else if (!strcmp(line,"NO")) { unask(0); puts("OK"); }
    else if (!strcmp(line,"FILE")) { lstrcpynA(chosen,rest,sizeof(chosen)); puts("OK"); }
    else if (!strcmp(line,"ACCOUNT")) { open_account(NULL,0); puts("OK"); }
    else if (!strcmp(line,"HOME")) { go_home(NULL,0); puts("OK"); }
    else if (!strcmp(line,"PIC")) { picture(rest); puts("OK"); }
    else if (!strcmp(line,"CARD")) { /* a packet as hex for the tunnel, if any. Returns those that came */
        unsigned char p[1280];
        int n=(int)strlen(rest)/2;
        for (int i=0;i<n && i<1280;i++) { unsigned v=0; sscanf(rest+2*i,"%2x",&v); p[i]=(unsigned char)v; }
        printf(!n || mock_post(p,n)?"+":"-");
        for (int count=0;count<32 && (n=mock_take(p));count++) { putchar(' '); for (int i=0;i<n;i++) printf("%02x",p[i]); }
        puts("");
    }
    else if (!strcmp(line,"QUIT")) { quit(NULL,0); puts("OK"); }
    else puts("UNKNOWN");
    fflush(stdout);
    SetEvent(done);
}
static unsigned __stdcall drive(void *p UNUSED) {
    while (!win_visible() || !A.screen.name) Sleep(20);
    while (fgets(line,sizeof(line),stdin)) {
        line[strcspn(line,"\r\n")]=0;
        win_post(run,NULL);
        WaitForSingleObject(done,INFINITE);
    }
    return 0;
}
__attribute__((constructor)) static void prepare(void) {
    char text[40];
    if (!fgets(text,sizeof(text),stdin)) ExitProcess(3);
    classic_test_port=atoi(text);
    done=CreateEventW(NULL,FALSE,FALSE,NULL);
    CloseHandle((HANDLE)_beginthreadex(NULL,0,drive,NULL,0,NULL));
}
