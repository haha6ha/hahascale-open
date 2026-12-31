/* Draws every page without a window or a server, as Windows/client/src/pages.rs
 * does, so that both can be compared. usage: pages <folder> */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../app.h"
#include "../core.h"
#include "../peer.h"

static const char *folder;
static int safety=-1;

/* ---- in place of the window and the tunnel ---- */
void after(Alarm w UNUSED,DWORD ms UNUSED,void (*f)(void) UNUSED) { }
void cancel(Alarm w UNUSED) { }
int waiting(Alarm w UNUSED) { return 0; }
float win_scale(void) { return 1; }
int win_visible(void) { return 1; }
int win_tray(void) { return 0; }
void win_redraw(void) { }
void win_colors(void) { }
void win_edit(const char *k UNUSED,const char *t UNUSED,int l UNUSED,int s UNUSED) { }
void win_place(const Box *b UNUSED) { }
void win_stop_edit(void) { }
void win_set_text(const char *t UNUSED) { }
void win_tip(const char *t UNUSED) { }
void win_balloon(const char *t UNUSED) { }
void win_hide(void) { }
void win_show(void) { }
void win_destroy(void) { }
int win_copy(const char *t UNUSED) { return 1; }
int win_browse(const char *u UNUSED) { return 0; }
void win_pick(const char *s UNUSED,const char *t UNUSED,void (*d)(const WCHAR*) UNUSED) { }
void save_language(Language v UNUSED) { }
int save_theme(Theme v UNUSED) { return 1; }
int save_reconnect(void) { return 1; }
int save_update_check(int n UNUSED) { return 1; }
int save_ping_count(int n UNUSED) { return 1; }
int set_autostart(int n UNUSED) { return 1; }
void load_settings(void) { A.reconnect=1; A.delay=5; A.updateCheck=1; A.ping.count=10; }
Path core_path(const char *ip UNUSED) { Path p={0,0,-1,-1,safety==1,WAY_LOCAL}; return p; }
int core_exit_path(const char *ip UNUSED) { return -1; }
int core_safety(const char *ip,char code[64]) {
    lstrcpynA(code,"12345 67890 12345 67890 12345 67890",64);
    return strcmp(ip,"10.203.0.9")?-1:safety;
}
int may_use_exit(int slot UNUSED) { return 0; }
void api_call(const char *p UNUSED,cJSON *b,Done d UNUSED,const char *s UNUSED,int n UNUSED) { cJSON_Delete(b); }
void api_read(const char *p UNUSED,void (*d)(cJSON*) UNUSED,void (*f)(void) UNUSED) { }
void api_save(const char *p UNUSED,cJSON *b,Act a UNUSED) { cJSON_Delete(b); }
void core_trust(const char *ip UNUSED) { }
void core_ping(const char *ip UNUSED,int s UNUSED,int c UNUSED,unsigned id UNUSED) { }
void core_stop_ping(void) { }
void core_login(const char *u UNUSED,const char *p UNUSED,const char *i UNUSED) { }
void core_browser_login(void) { }
void core_cancel_login(void) { }
void core_direct(DirectShare m UNUSED) { }
void core_exit(int p UNUSED,int k UNUSED) { }
void core_search_exits(void) { }
DO(toggle_connection) { }
DO(refresh_devices) { }
DO(stop_retry) { }
DO(sign_out) { }
DO(quit) { }
DO(pin) { }
DO(toggle_adapter) { }
DO(toggle_always_adapter) { }
DO(toggle_always_exit) { }
void session_over(void) { }
void update_polling(void) { }
int retrying(void) { return 0; }
void reconnect_changed(void) { }
void check_release(int m UNUSED) { }
int wg_random(void *p,int n) { memset(p,7,n); return 1; }

/* ---- pictures ---- */
static void picture(const char *name,int w,int h) {
    char path[MAX_PATH];
    const unsigned head[]={54,40,w,-h,1|32<<16,0,0,0,0,0,0};
    unsigned size=54+w*h*4,none=0;
    A.width=0;
    app_paint(NULL,w,h);
    snprintf(path,sizeof(path),"%s/%s.bmp",folder,name);
    FILE *f=fopen(path,"wb");
    if (!f) exit(3);
    fwrite("BM",1,2,f); fwrite(&size,4,1,f); fwrite(&none,4,1,f); fwrite(head,1,44,f);
    fwrite(gfx_bits(),4,w*h,f);
    fclose(f);
}
static void save(const char *name,int w,int h) {
    char other[80];
    snprintf(other,sizeof(other),"en-%s",name);
    english=1; picture(other,w,h);
    english=0; picture(name,w,h);
}
static Act named(Node *n,const char *name) {
    Act found={0},a;
    /* The upper layers come last. */
    for (Node *k=n->first;k;k=k->next) if ((a=named(k,name)).f) found=a;
    if (found.f) return found;
    if (n->on.f && n->name && !strncmp(n->name,name,strlen(name))) return n->on;
    return found;
}
static void tap(const char *name) {
    view_reset();
    Node *all=page_view();
    view_layout(all,A.width,A.height);
    Act act=named(all,name);
    if (!act.f) { fprintf(stderr,"no %s\n",name); exit(2); }
    fire(act);
}
static Device device(const char *ip,const char *name,const char *os,int online,int favorite,int blocked) {
    Device d={0};
    char meta[600];
    strcpy(d.id,"a"); strcpy(d.ip,ip); strcpy(d.ipv6,"fd7a:115c:a1e0::1"); strcpy(d.name,name); strcpy(d.os,os);
    d.online=online; d.favorite=favorite; d.blocked=blocked;
    snprintf(meta,sizeof(meta),"{\"id\":\"a\",\"ip\":\"%s\",\"owner\":\"lin\",\"ownerId\":\"o\",\"name\":\"%s\",\"hostname\":\"%s-host\",\"version\":\"1.9.17\","
             "\"lastSeen\":\"2026-12-29 10:00\",\"labels\":[\"home\",\"nas\"],\"favorite\":%s}",ip,name,name,favorite?"true":"false");
    d.meta=cJSON_Parse(meta);
    return d;
}
static void ping(int count,int received,int last,int end) {
    Ping p={count,received,13,12,14,last,end,-1};
    A.ping.running=1;
    ping_update(A.ping.id,p);
}
#define W 452
#define H 691
int main(int argc,char **argv) {
    static Device devices[4],shared[1];
    if (argc<2 || !gfx_init()) return 1;
    folder=argv[1];
    gfx_scale(1);
    app_init();
    A.light=1;
    save("01-login",W,H);
    tap("注册");
    save("02-register",W,H);
    put("user","alex"); put("password","secret1");
    tap("注册并连接");
    tap("我已阅读");
    save("03-register-agreed",W,H);

    A.session=1; A.light=1;
    strcpy(A.account,"lin"); strcpy(A.myIp,"10.203.0.7");
    devices[0]=device("10.203.0.7","DESKTOP-书房","Windows",1,0,0);
    devices[1]=device("10.203.0.9","nas","Linux",1,1,0);
    devices[2]=device("10.203.0.12","Pixel 9","Android",0,0,0);
    devices[3]=device("10.203.0.13","a-really-long-device-name-that-must-shorten","macOS",0,0,1);
    strcpy(shared[0].id,"b"); strcpy(shared[0].ip,"10.203.1.4"); strcpy(shared[0].name,"office"); strcpy(shared[0].owner,"chen");
    strcpy(shared[0].access,"80,443"); shared[0].online=shared[0].exitNode=1; shared[0].slot=260;
    A.devices=devices; A.deviceCount=4; A.shared=shared; A.sharedCount=1;
    A.prefs=cJSON_Parse("{\"networkName\":\"Lin 的网络\",\"receiveInvites\":true,\"sessionLoginDays\":30}");
    go_home(NULL,0); say("");
    save("10-home",W,H);
    save("11-home-narrow",380,441);
    save("12-home-wide",1000,700);
    save("13-home-low",700,420);
    A.light=0;
    save("14-home-dark",W,H);
    A.light=1;
    A.release=1; A.version[0]=A.version[1]=A.version[2]=9;
    strcpy(A.words[0],"修复断网后无法重连，请尽快更新。"); strcpy(A.words[1],"Fixes reconnecting after a network loss.");
    save("14-update",W,H);
    tap("稍后");
    if (A.release) return 4;
    put("search","nas"); save("15-search",W,H);
    put("search","zzz"); save("16-nothing",W,H);
    put("search","");
    tap("筛选设备"); save("17-filter",W,H);
    popup_off();
    say("已复制  10.203.0.9"); save("18-bubble",W,H);
    approve("断开网络并清除本机的登录状态？",ACT0(go_home)); save("19-ask",W,H);
    popup_off(); say("");
    tap("nas  10.203.0.9"); save("20-details",W,H);
    safety=0; save("20-encrypted",W,900);
    safety=1; save("20-key-changed",W,900);
    tap("编辑资料"); save("21-edit",W,H);
    go_home(NULL,0);
    tap("office  10.203.1.4  查看分享详情"); save("22-shared",W,H);
    go_home(NULL,0);
    choose_exit(NULL,0); save("23-exit",W,H);
    go_home(NULL,0);
    safety=-1;
    ping_device("10.203.0.9",0);
    save("24-ping",W,H);
    ping(1,1,12,0); save("24-ping-run-1",W,H);
    ping(2,1,-1,0); save("24-ping-run-2",W,H);
    ping(3,2,14,1); save("24-ping-stopped-3",W,H);
    ping(10,10,13,1); save("24-ping-complete",W,H);
    A.ping.shared=1; A.ping.share=shared[0]; save("24-ping-shared",W,H);
    A.ping.shared=0;
    stop_test(); go_home(NULL,0);
    A.paused=1; save("25-paused",W,H); A.paused=0;
    open_account(NULL,0); save("30-settings",W,1500);
    A.light=0; save("31-settings-dark",W,H); A.light=1;
    network_settings(NULL,0); save("32-network",W,1000);
    vpn_settings(NULL,0); save("33-vpn",W,H);
    open_account(NULL,0);
    static const char *options[]={"语言","主题","Windows 选项","网络显示名","Windows 登录有效期"};
    for (int i=0;i<5;i++) {
        char name[20];
        A.syncing=0;
        tap(options[i]);
        snprintf(name,sizeof(name),"4%d-option",i);
        save(name,W,H);
        open_account(NULL,0);
    }
    A.rows=cJSON_Parse("[{\"id\":\"1\",\"client\":\"Windows\",\"expiresAt\":\"2027-01-20T08:00:00Z\",\"current\":true},{\"id\":\"2\",\"client\":\"Android\",\"expiresAt\":\"2027-01-21T08:00:00Z\"}]");
    show_sessions(); save("50-sessions",W,H);
    share_list(NULL,0);
    A.shares=cJSON_Parse("[{\"id\":\"1\",\"state\":\"accepted\",\"deviceName\":\"nas\",\"recipient\":\"chen\",\"owner\":\"lin\",\"access\":\"80,443\",\"exitNode\":true,\"accessUntil\":\"2027-01-20T08:00:00Z\"},"
        "{\"id\":\"2\",\"state\":\"pending\",\"deviceName\":\"pc\",\"recipient\":\"wang\",\"owner\":\"lin\",\"access\":\"all\",\"expiresAt\":\"2027-01-20T08:00:00Z\"},"
        "{\"id\":\"3\",\"state\":\"revoked\",\"deviceName\":\"old\",\"recipient\":\"wu\",\"owner\":\"lin\",\"access\":\"22\"}]");
    save("51-shares",W,H);
    tap("接收邀请"); save("52-invite",W,H);
    go_home(NULL,0);
    open_transfer(NULL,0); save("60-transfer",W,H);
    A.pair=calloc(1,sizeof(Pair));
    if (!pair_new(A.pair,"ABCDEFGHJKLMNPQR",0)) return 5;
    /* The same sample as in pair.rs. */
    static const unsigned char want[]={0x4a,0x6e,0x75,0xe4,0x50,0x68,0xf5,0x50,0x56,0x41,0xe1,0xab,0x8f,0x9e,0xe7,0xca,0x00,0xfa,0xd8,0xd7,0x2c,0x0e,0x90,0x92,0xe4,0x47},
        nonce[12]={0,1,2,3,4,5,6,7,8,9,10,11};
    unsigned char sealed[38];
    unsigned number;
    int length;
    A.pair->host=1;
    if (strcmp(A.pair->room,"c3d40ecd0beb") || !pair_seal(A.pair,1,7,nonce,"你好",6,sealed) || memcmp(sealed+12,want,26)) return 6;
    if (pair_open(A.pair,1,sealed,38,&number,&length)) return 7;
    A.pair->host=0;
    char *open=pair_open(A.pair,1,sealed,38,&number,&length);
    if (!open || strcmp(open,"你好") || number!=7) return 8;
    save("61-waiting",W,H);
    A.pair->joined=1; strcpy(A.pair->file.name,"notes.txt"); A.pair->file.size=2048;
    save("62-paired",W,H);
    puts("pages drawn");
    return 0;
}
