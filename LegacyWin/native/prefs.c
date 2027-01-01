/* Settings and their sheets, see prefs.rs. All of them work offline except
 * the choices that the server keeps. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app.h"
#include "core.h"
#include "release.h"

#define ROWS 20
static const int durations[]={1,3,7,14,30,90,180,365,730};
static const int delays[]={1,3,5,10,15,30,60};

/* ---- shared ---- */

const char *jstr(const cJSON *v,const char *name) {
    const cJSON *f=cJSON_GetObjectItemCaseSensitive(v,name);
    return cJSON_IsString(f)?f->valuestring:"";
}
int jyes(const cJSON *v,const char *name) { return cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(v,name)); }
int jint(const cJSON *v,const char *name) {
    const cJSON *f=cJSON_GetObjectItemCaseSensitive(v,name);
    return cJSON_IsNumber(f)?f->valueint:0;
}
static int blank(const char *s) { return !s[strspn(s," \t")]; }
Node **previous_next(int start,int count,void (*go)(const char*,int)) {
    Node **two=mem(2*sizeof(Node*));
    two[0]=off(button(L("上一页","Previous"),ACT(go,NULL,-ROWS)),!start);
    two[1]=off(button(L("下一页","Next"),ACT(go,NULL,ROWS)),start+ROWS>=count);
    return two;
}
/* "2026-01-31 08:00" in local time. */
const char *event_time(const char *v) {
    SYSTEMTIME utc={0},t;
    FILETIME file;
    int n[7]={0},end=0;
    size_t length=strlen(v);
    if (length==20) sscanf(v,"%4d-%2d-%2dT%2d:%2d:%2dZ%n",n,n+1,n+2,n+3,n+4,n+5,&end);
    else if (length==24) sscanf(v,"%4d-%2d-%2dT%2d:%2d:%2d.%3dZ%n",n,n+1,n+2,n+3,n+4,n+5,n+6,&end);
    if (!end || end!=(int)length) return "—";
    utc.wYear=n[0]; utc.wMonth=n[1]; utc.wDay=n[2]; utc.wHour=n[3]; utc.wMinute=n[4]; utc.wSecond=n[5];
    /* Also refuses dates that do not exist. */
    if (!SystemTimeToFileTime(&utc,&file) || !SystemTimeToTzSpecificLocalTime(NULL,&utc,&t)) return "—";
    return fmt("%04d-%02d-%02d %02d:%02d",t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute);
}
const char *duration_label(int days) {
    int months=days==730?24:days==365?12:days/30,n=months?months:days;
    if (english) return fmt("%d %s%s",n,months?"month":"day",n==1?"":"s");
    return fmt("%d%s",n,months?" 个月":" 天");
}
static const char *language_name(int v) { return v==LANG_ZH?"简体中文":v==LANG_EN?"English":L("跟随系统","Use system language"); }
static const char *theme_name(int v) { return v==THEME_LIGHT?L("浅色","Light"):v==THEME_DARK?L("深色","Dark"):L("跟随系统","Use system theme"); }
static const char *source_name(int github) { return github?"GitHub":L("官网","Official website"); }
static const char *share_name(int v) {
    return v==SHARE_ONCE?L("仅本次连接","This connection only"):v==SHARE_ALWAYS?L("始终开启","Always on"):L("关闭","Off");
}
static const char *direct_title(void) { return L("跨账号直连","Direct connections for shares"); }
static const char *delay_name(int seconds) { return fmt("%d%s",seconds,L(" 秒",seconds==1?" second":" seconds")); }

/* ---- the frame ---- */

static struct { char title[128]; void (*refresh)(const char*,int); Node *(*build)(void); } list[2]; /* account, shares */
static DO(switch_language) { if (!A.saving && !busy()) choose_language(english?LANG_ZH:LANG_EN); }
static Node *list_page(int which) {
    Node *language=pad(sized(plain(english?"中文":"EN",ACT0(switch_language)),48,48),2,5);
    language->name=english?"切换到中文":"Switch to English";
    language->tip=1; language->font.size=14;
    Node *head=ROW(icon_button("back",L("返回","Back"),T_INK,ACT0(go_home)),
                   grow(left(bold(text(list[which].title,20,T_INK)),6)),language,
                   list[which].refresh?icon_button("refresh",L("刷新","Refresh"),T_MUTED,ACT0(list[which].refresh)):NULL,
                   which?avatar():NULL);
    Node *all=COL(bottom(head,8),scroll(which?"shares":"account",pads(LAYERS(list[which].build()),0,0,0,12)));
    all->v=STRETCH;
    return all;
}
static Node *account_list(void) { return list_page(0); }
static Node *shares_list(void) { return list_page(1); }
/* A settings page. The two lists fill the window, the rest are sheets. */
void preference(const char *name,const char *title,void (*refresh)(const char*,int),Node *(*build)(void)) {
    int which=!strcmp(name,"shares");
    if (!which && strcmp(name,"account")) { sheet(name,title,settings_back,refresh,build); return; }
    lstrcpynA(list[which].title,title,sizeof(list[which].title));
    list[which].refresh=refresh; list[which].build=build;
    show(name,which?shares_list:account_list);
}
void choose_language(Language to) {
    save_language(to);
    A.language=to;
    english=to==LANG_EN || (to==LANG_SYSTEM && PRIMARYLANGID(GetUserDefaultUILanguage())!=LANG_CHINESE);
    if (!A.session) {
        char user[100];
        lstrcpynA(user,typed_text("user"),sizeof(user));
        login_note("");
        put("user",user);
    } else if (page_is("shares")) share_list(NULL,A.incoming);
    else draw_settings();
    update_tray();
}
static DO(pick_language) { if (!A.saving && !busy()) choose_language(n); }
static DO(pick_theme) {
    if (A.saving || busy()) return;
    A.theme=n;
    int saved=save_theme(n);
    app_retint();
    draw_settings();
    if (!saved) say(L("无法保存主题选择，仅本次生效。","Theme changed for this session only."));
}

/* ---- the list ---- */

static Node *settings_page(void);
void draw_settings(void) { preference("account",L("设置","Settings"),open_account,settings_page); }
static void settings_came(cJSON *data) {
    int days=jint(data,"sessionLoginDays"),known=!days;
    for (int i=0;i<9;i++) known|=durations[i]==days;
    A.syncing=0;
    if (!known || !cJSON_IsString(cJSON_GetObjectItemCaseSensitive(data,"networkName"))) {
        cJSON_Delete(data);
        say(L("暂时无法读取账号数据，请刷新重试。","Could not load account data. Refresh to retry."));
        return;
    }
    cJSON_Delete(A.prefs);
    A.prefs=data;
    say("");
}
static void settings_failed(void) { A.syncing=0; }
static void me_came(cJSON *data) {
    const cJSON *user=cJSON_GetObjectItemCaseSensitive(data,"user");
    int same=!jyes(data,"demo") && !strcmp(jstr(user,"username"),A.account);
    A.admin=same && !strcmp(jstr(user,"role"),"admin");
    cJSON_Delete(data);
    if (!same) { session_over(); return; }
    api_read("settings",settings_came,settings_failed);
}
DO(open_account) {
    if (A.closing || busy() || A.saving) return;
    if (!page_is("account")) view_unscroll("account");
    /* The retry owns the connection. The settings are read once it succeeds. */
    A.syncing=A.session && !A.autoAttempt;
    draw_settings();
    if (!A.syncing) return;
    say(L("正在同步设置…","Syncing settings…"));
    api_read("me",me_came,settings_failed);
}
/* Sharing needs live data. Every other settings page works offline. */
int settings_open(void) {
    return page_is("account") || (!page_is("account-share") && !strncmp(A.screen.name,"account-",8));
}
static DO(windows_options);
DO(settings_back) {
    if (A.saving) return;
    const char *from="account";
    if (page_is("account-share")) { share_list(NULL,A.incoming); return; }
    if (page_is("account-vpn")) from=A.vpnFrom;
    else if (page_is("account-direct")) from=A.directFrom;
    else if (page_is("account-network") && A.networkFromHome) from="home";
    if (!strcmp(from,"account-network")) network_settings(NULL,0);
    else if (!strcmp(from,"account-windows")) windows_options(NULL,0);
    else if (!strcmp(from,"exit")) choose_exit(NULL,0);
    else if (!strcmp(from,"home")) go_home(NULL,0);
    else if (!A.prefs && A.session) {
        float kept=view_offset("account",0,1e9f);
        open_account(NULL,0);
        view_scroll("account",kept);
    } else draw_settings();
}

/* ---- connection rows ---- */

static void adapter_rows(Node *rows) {
    int online=A.session && !A.paused && *A.myIp,can=online && !A.working && !A.closing && !A.changing && A.exit!=EXIT_PENDING;
    const char *detail=!online?L("连接私人网络后可用","Connect to the private network first"):
        A.adapter?fmt("%s%s",L("已启用 · ","On · "),A.myIp):L("已关闭 · 仅应用内连接","Off · In-app connection only");
    const char *always=online && !A.persistent?L("需要可保存的登录状态。","A saved sign-in is required."):
        L("此账号在本机连接时自动启用，Windows 只需授权一次。手动断开后暂停，重新连接时恢复。",
          "Enable on connection for this account and PC. Windows asks for approval once. A manual disconnect pauses it until you reconnect.");
    add(rows,switch_row(L("虚拟网卡","Virtual adapter"),detail,A.adapter,can,ACT0(toggle_adapter)));
    add(rows,switch_row(L("总是开启","Always on"),always,A.alwaysAdapter,can && A.persistent,ACT0(toggle_always_adapter)));
}
/* n: 0 off, otherwise the seconds. */
static DO(set_reconnect) {
    if (A.closing) return;
    A.reconnect=n>0;
    if (n>0) A.delay=n;
    A.delays=0;
    int saved=save_reconnect();
    if (!n) { cancel(AT_RETRY); if (A.autoAttempt) stop_retry(NULL,0); }
    else if (!A.autoAttempt && A.paused) reconnect_changed();
    update_tray();
    A.dirty=1;
    if (!saved) say(L("无法保存设置，仅在本次运行生效。","Couldn't save. This change applies until you quit."));
}
static DO(show_delays) { A.delays=!A.delays; A.dirty=1; }
static void reconnect_rows(Node *rows) {
    add(rows,switch_row(L("断线自动重连","Auto-reconnect"),
        L("网络意外中断时自动重试。手动断开后保持断开。","Retry after a network interruption. Disconnecting manually stops retries."),
        A.reconnect,1,ACT(set_reconnect,NULL,A.reconnect?0:A.delay)));
    if (A.reconnect) {
        const char *title=L("重试间隔","Retry interval");
        Node *line=ROW(grow(bold(text(title,15,T_INK))),right(bold(text(delay_name(A.delay),15,T_VIOLET)),8),icon("next",T_MUTED,16));
        line->min_h=48;
        add(rows,press(line,title,ACT0(show_delays)));
        if (A.delays) for (int i=0;i<7;i++) {
            int now=delays[i]==A.delay;
            add(rows,top(choice(fmt("%s%s",delay_name(delays[i]),now?L("（当前）"," (current)"):""),now,ACT(set_reconnect,NULL,delays[i])),4));
        }
    }
    adapter_rows(rows);
}
static DO(flip_autostart) {
    int saved=set_autostart(!A.autostart);
    A.dirty=1;
    if (!saved) say(L("无法更改开机自启动，请检查 Windows 启动应用设置。","Could not change this. Check Startup apps in Windows settings."));
}
static DO(flip_update_check) {
    int now=!A.updateCheck;
    A.dirty=1;
    if (!save_update_check(now)) { say(L("无法保存设置。","Could not save the setting.")); return; }
    A.updateCheck=now;
    if (now) check_release(0);
    else A.release=0;
}

static DO(choose_source) {
    if (!save_update_source(n)) { say(L("无法保存设置。","Could not save the setting.")); return; }
    A.updateGithub=n;
    A.release=0; A.checked=0;
    draw_settings();
    check_release(0);
}
static Node *sources_page(void) {
    Node *n=COL(bottom(hint(L("检查更新和下载安装包都使用这里的选择。","Used to check for updates and to download them.")),12));
    for (int i=0;i<2;i++) add(n,bottom(choice(source_name(i),i==A.updateGithub,ACT(choose_source,NULL,i)),9));
    return n;
}
static DO(update_sources) { preference("account-update",L("更新来源","Update source"),NULL,sources_page); }

/* ---- kept by the server ---- */

static cJSON *kept;
static char keptName[32],keptNote[128];
static DO(setting_saved) {
    if (A.prefs && kept) {
        cJSON_DeleteItemFromObject(A.prefs,keptName);
        cJSON_AddItemToObject(A.prefs,keptName,kept);
        kept=NULL;
    }
    draw_settings();
    say(keptNote);
}
static void keep(const char *name,cJSON *value,const char *note) {
    if (A.saving) { cJSON_Delete(value); return; }
    cJSON_Delete(kept);
    kept=value;
    lstrcpynA(keptName,name,sizeof(keptName));
    lstrcpynA(keptNote,note,sizeof(keptNote));
    cJSON *body=cJSON_CreateObject();
    cJSON_AddItemToObject(body,name,cJSON_Duplicate(value,1));
    api_save("settings/general",body,ACT0(setting_saved));
}
static Node *languages_page(void) {
    Node *n=node(K_COL);
    for (int i=LANG_SYSTEM;i<=LANG_EN;i++) add(n,bottom(choice(language_name(i),i==(int)A.language,ACT(pick_language,NULL,i)),9));
    return n;
}
static DO(languages) { preference("account-language",L("语言","Language"),NULL,languages_page); }
static Node *themes_page(void) {
    Node *n=node(K_COL);
    for (int i=THEME_SYSTEM;i<=THEME_DARK;i++) add(n,bottom(choice(theme_name(i),i==(int)A.theme,ACT(pick_theme,NULL,i)),9));
    return n;
}
static DO(themes) { preference("account-theme",L("主题","Theme"),NULL,themes_page); }
static DO(save_name) {
    char *name=fmt("%s",typed_text("network-name"));
    while (*name==' ') name++;
    size_t length=strlen(name);
    while (length && name[length-1]==' ') name[--length]=0;
    keep("networkName",cJSON_CreateString(name),L("显示名称已更新","Name updated"));
}
static Node *name_page(void) {
    Node *save=primary(L("保存","Save"),ACT0(save_name));
    save->enter=1;
    return COL(text(L("留空使用默认名称","Leave blank for the default name"),14,T_MUTED),
               margin(field("network-name",L("网络显示名","Network name"),"",36,0),0,12,0,18),save);
}
static DO(edit_network) {
    if (!A.prefs) return;
    put("network-name",jstr(A.prefs,"networkName"));
    preference("account-name",L("网络显示名","Network name"),NULL,name_page);
    start_typing("network-name");
}
static DO(save_invites) { keep("receiveInvites",cJSON_CreateBool(n),L("邀请设置已更新","Invite preference updated")); }
static DO(invites) {
    if (!A.prefs) return;
    int next=!jyes(A.prefs,"receiveInvites");
    approve(next?L("开启后，其他用户可以向你创建新分享。","Other users will be able to send you new shares."):
                 L("关闭后，其他用户将无法向你创建新分享。已接受的分享会保留。","Other users will no longer be able to send you new shares. Existing shares are kept."),
            ACT(save_invites,NULL,next));
}
static DO(save_length) { keep("sessionLoginDays",cJSON_CreateNumber(n),L("已更新登录有效期","Session length updated")); }
static Node *length_page(void) {
    Node *n=COL(margin(text(L("仅对本机本次登录立即生效。使用时自动续期，重新登录恢复 14 天。",
        "Applies immediately to this sign-in only. Renews with use. Signing in again resets it to 14 days."),14,T_MUTED),0,2,0,16));
    for (int i=0;i<9;i++) {
        int now=durations[i]==jint(A.prefs,"sessionLoginDays");
        add(n,bottom(choice(fmt("%s%s",duration_label(durations[i]),now?L(" · 当前"," · Current"):""),now,ACT(save_length,NULL,durations[i])),9));
    }
    return n;
}
static DO(session_length) { if (A.prefs) preference("account-duration",L("Windows 登录有效期","Windows session length"),NULL,length_page); }

/* ---- sessions and activity ---- */

static Node *loading_page(void) { return text(L("读取中…","Loading…"),14,T_MUTED); }
static DO(sessions);
static DO(end_session) { api_save(fmt("sessions/%s/revoke",s),cJSON_CreateObject(),ACT0(sessions)); }
static DO(end_others) { api_save("sessions/revoke-others",cJSON_CreateObject(),ACT0(sessions)); }
static DO(ask_session) {
    const cJSON *v;
    cJSON_ArrayForEach(v,A.rows) if (!strcmp(jstr(v,"id"),s)) {
        const char *name=jstr(v,"client"),*when=event_time(jstr(v,"expiresAt"));
        if (blank(name)) name=L("未知客户端","Unknown client");
        approve(fmt("%s\n%s\n%s",L("注销此登录会话？","Sign out this session?"),name,english?fmt("Expires %s",when):fmt("%s 到期",when)),ACT(end_session,s,0));
        return;
    }
}
static DO(ask_others) { approve(L("注销此账号的所有其他网页和客户端会话？","Sign out every other browser and app session?"),ACT0(end_others)); }
static DO(sessions_turn) { A.rowsStart+=n; show_sessions(); }
static Node *sessions_page(void) {
    Node *out=node(K_COL);
    const cJSON *v;
    int count=cJSON_GetArraySize(A.rows),others=0,i=0;
    if (!count) add(out,text(L("暂无会话","No sessions"),14,T_MUTED));
    cJSON_ArrayForEach(v,A.rows) {
        int now=jyes(v,"current"),at=i++;
        others|=!now;
        if (at<A.rowsStart || at>=A.rowsStart+ROWS) continue;
        const char *name=jstr(v,"client"),*when=event_time(jstr(v,"expiresAt"));
        if (blank(name)) name=L("未知客户端","Unknown client");
        const char *expiry=english?fmt("Expires %s",when):fmt("%s 到期",when);
        if (now) {
            add(out,top(bold(text(fmt("%s%s",name,L(" · 本次登录"," · This sign-in")),15,T_VIOLET)),7));
            add(out,margin(hint(expiry),0,4,0,7));
        } else add(out,off(option(name,expiry,ACT(ask_session,jstr(v,"id"),0)),blank(jstr(v,"id"))));
    }
    if (count>ROWS) {
        Node **two=previous_next(A.rowsStart,count,sessions_turn);
        for (int k=0;k<2;k++) left(two[k],8)->width=110;
        add(out,bottom(ROW(grow(text(fmt("%d / %d",A.rowsStart/ROWS+1,(count+ROWS-1)/ROWS),15,T_INK)),two[0],two[1]),14));
    }
    if (others) add(out,button(L("注销其他所有会话","Sign out all other sessions"),ACT0(ask_others)));
    return out;
}
void show_sessions(void) {
    view_unscroll("account-sessions");
    preference("account-sessions",L("登录会话","Sessions"),sessions,sessions_page);
}
/* Keeps only the list of an answer. */
static int take_rows(cJSON *data,const char *name) {
    cJSON *rows=cJSON_DetachItemFromObjectCaseSensitive(data,name);
    cJSON_Delete(data);
    if (!cJSON_IsArray(rows)) {
        cJSON_Delete(rows);
        say(L("暂时无法读取账号数据，请刷新重试。","Could not load account data. Refresh to retry."));
        return 0;
    }
    cJSON_Delete(A.rows);
    A.rows=rows; A.rowsStart=0;
    return 1;
}
static void sessions_came(cJSON *data) { if (take_rows(data,"sessions")) show_sessions(); }
static DO(sessions) {
    preference("account-sessions",L("登录会话","Sessions"),sessions,loading_page);
    api_read("sessions",sessions_came,NULL);
}
static DO(activity);
static Node *activity_page(void) {
    Node *out=node(K_COL);
    const cJSON *v;
    int i=0;
    cJSON_ArrayForEach(v,A.rows) {
        if (i++==30) break;
        const char *detail=jstr(v,"detail"),*when=event_time(jstr(v,"at"));
        add(out,group(COL(top(bold(text(jstr(v,"action"),15,T_INK)),7),
                          margin(hint(blank(detail)?when:fmt("%s  ·  %s",when,detail)),0,5,0,7))));
    }
    return i?out:text(L("暂无活动记录","No recent activity"),14,T_MUTED);
}
static void activity_came(cJSON *data) {
    if (take_rows(data,"logs")) preference("account-activity",L("最近活动","Recent activity"),activity,activity_page);
}
static DO(activity) {
    preference("account-activity",L("最近活动","Recent activity"),activity,loading_page);
    api_read("logs",activity_came,NULL);
}

/* ---- direct connections for shares ---- */

static const char *direct_state(void) {
    if (A.directFailed) return L("无法清除保存的同意 · 请重试关闭","Could not clear saved consent · Retry turning off");
    if (A.directPending) return L("正在确认…","Confirming…");
    return share_name(A.session?A.directShare:SHARE_OFF);
}
/* Without support there is nothing to consent to, unless a saved choice must
 * be revoked. */
static int direct_available(void) {
    return A.session && !A.directPending && ((A.directCapable && !A.paused) || A.directShare==SHARE_ALWAYS || A.directFailed);
}
static Node *direct_page(void) {
    int capable=A.session && A.directCapable && !A.paused;
    Node *body=COL(margin(bold(text(fmt("%s · %s",A.account,SITE),14,T_VIOLET)),0,8,0,10),
        hint(L("「仅本次连接」在断线时结束。「始终开启」只保存在本机，重连或重新登录此账号时生效。选择「关闭」可取消。",
               "This connection only ends on disconnect. Always on is saved on this device for this account and server, including after reconnecting or signing in again. Choose Off to revoke it.")),
        top(hint(L("开启后，与本机有有效分享关系且双方都同意直连的设备可能看到你的公网 IP。同一网络中的设备还可能看到你的局域网地址。请只对可信账号开启。服务和出口权限仍由控制端决定。",
                   "Devices with an active share to or from this device may see your public IP if both sides agree. Devices on the same network may also see your LAN address. Enable this only for trusted accounts. The controller still enforces service and exit permissions.")),10));
    for (int m=SHARE_OFF;m<=SHARE_ALWAYS;m++)
        add(body,top(off(choice(share_name(m),!A.directFailed && m==(int)A.directShare,ACT(set_direct,NULL,m)),A.directPending || (m!=SHARE_OFF && !capable)),10));
    if (A.directFailed) add(body,top(text(direct_state(),13,T_AMBER),10));
    else if (!capable) add(body,top(hint(L("连接 VPN 后才能开启跨账号直连。","Connect to the VPN to allow direct connections.")),10));
    else if (A.directShare!=SHARE_OFF)
        add(body,top(hint(L("已允许尝试直连。对方未同意、网络不通或控制端不允许时使用中继。",
                            "Direct connections are allowed. The relay is used if the other device has not agreed, the network is unreachable or the controller restricts access.")),10));
    return body;
}
static DO(direct_sheet) {
    if (!page_is("account-direct")) A.directFrom=A.screen.name;
    preference("account-direct",direct_title(),NULL,direct_page);
}
/* Exit and private network sheets show a button, Settings shows a row. */
Node *direct_option(void) { return off(button(fmt("%s · %s",direct_title(),direct_state()),ACT0(direct_sheet)),!direct_available()); }
static DO(apply_direct) { if (A.session && !A.working && !A.closing) core_direct(n); }
DO(set_direct) {
    if (!A.session || A.working || A.closing || A.directPending) return;
    if (n==SHARE_OFF) { core_direct(SHARE_OFF); return; }
    const char *scope=n==SHARE_ALWAYS?
        fmt(L("在此电脑上为账号 %s 始终开启跨账号 P2P 直连？重连或重启后也会尝试直连，直到你关闭此设置。",
              "Always allow cross-account P2P for %s on this PC? This applies after reconnecting or restarting until you turn it off."),A.account):
        L("仅本次连接允许跨账号 P2P 直连？断开后自动关闭。","Allow cross-account P2P for this connection only? Disconnecting turns it off.");
    approve(fmt("%s\n\n%s",scope,
        L("仅限已获授权且双方都同意的现有和新增共享。对方可能看到你的公网和局域网地址。请仅对可信用户开启。服务和出口权限不变。",
          "Only authorized current and future shares where both sides agree are eligible. Peers may see your public and LAN addresses. Enable only for trusted users. Service and exit permissions stay unchanged.")),
        ACT(apply_direct,NULL,n));
}

/* ---- network and Windows ---- */

static DO(copy_mine) { copy_text(A.myIp); }
static Node *network_page(void) {
    int connected=!A.paused && *A.myIp;
    const char *state=!connected?L("已断开","Disconnected"):!A.directCount?L("已连接 · 暂无已验证的直连设备","Connected · No confirmed direct peers"):
        fmt(L("已连接 · 直连 %d 台","Connected · Direct peers: %d"),A.directCount);
    Node *body=COL(bottom(bold(text(state,17,connected?T_GREEN:T_MUTED)),12),data_row(L("控制端","Server"),SITE));
    if (connected) {
        add(body,data_row(L("内网 IP","Private IP"),A.myIp));
        add(body,data_row(L("仅路由","Only route"),A.full?exit_label():"10.203.0.0/16"));
    }
    if (A.networkFromHome) reconnect_rows(body);
    if (connected) {
        add(body,margin(button(L("复制 IP","Copy IP"),ACT0(copy_mine)),0,6,0,10));
        add(body,hint(L("长按或右键点击设备可测试延迟。","Hold or right-click a device to test latency.")));
    }
    add(body,top(hint(A.full?
        L("出口设备可能看到未加密内容，只选择可信设备。中继服务器不能读取。断开后会恢复原来的网络。",
          "The exit device can see unencrypted traffic. Choose a trusted device. The relay cannot read it. Disconnecting restores the original network."):
        L("可访问同账号设备及明确分享的服务。没有选择出口时，其他应用的公网流量不经过 VPS。",
          "Reach devices on your account and services shared with you. Without an exit node, other apps’ internet traffic stays off the VPS.")),16));
    add(body,top(hint(L("同账号设备会交换网络地址，服务和出口流量优先尝试直连。跨账号默认中继，双方均同意后才尝试直连。设备之间的流量端到端加密，VPS 不能读取。",
        "Devices on your account exchange network addresses for direct paths, including exit traffic. Shared devices use the relay unless both sides opt in. Traffic between devices is end-to-end encrypted. The VPS cannot read it.")),8));
    if (A.session) add(body,top(direct_option(),12));
    return add(body,top(primary(connected?L("断开连接","Disconnect"):L("重新连接","Reconnect"),ACT0(toggle_connection)),14));
}
DO(network_settings) {
    if (!page_is("account-network") && !page_is("account-vpn") && !page_is("account-direct")) A.networkFromHome=page_is("home");
    preference("account-network",L("私人网络","Private network"),NULL,network_page);
}
static Node *vpn_page(void) {
    Node *rows=node(K_COL);
    adapter_rows(rows);
    return COL(group(rows),hint(L("虚拟网卡默认总是开启，Windows 只需管理员确认一次。它让其他应用访问私人网络，不会自动选择出口节点。",
        "The adapter is always on by default. Windows asks for administrator approval once. It connects other apps to your private network. Exit selection stays separate.")));
}
DO(vpn_settings) {
    if (!page_is("account-vpn")) A.vpnFrom=A.screen.name;
    preference("account-vpn",L("系统 VPN 设置","System VPN settings"),NULL,vpn_page);
}
static Node *windows_page(void) {
    Node *rows=node(K_COL);
    reconnect_rows(rows);
    return COL(group(rows),
        group(COL(top(bold(text(L("后台运行","Background"),15,T_INK)),7),
            margin(hint(win_tray()?L("最小化或点 × 后，hahascale 仍在托盘运行。单击图标打开，右键退出程序。","Minimize or close to keep running. Click the tray icon to open, right-click to quit."):
                                   L("系统托盘不可用。请最小化窗口保持在线。","Tray unavailable. Minimize this window to stay online.")),0,5,0,8),
            top(bold(text(L("登录状态","Saved sign-in"),15,T_INK)),8),
            margin(hint(A.persistent?L("登录状态由当前 Windows 账户加密保存。退出账号会清除登录状态。","Your Windows account protects this session. Sign out to clear it."):
                                     L("当前登录仅在程序运行期间有效。","This sign-in is available only while the app is running.")),0,5,0,8))),
        button(L("退出程序","Quit app"),ACT0(quit)));
}
static DO(windows_options) { preference("account-windows",L("Windows 选项","Windows options"),NULL,windows_page); }
static DO(web) { open_web(s); }
static DO(check_updates) { check_release(1); }
static Node *settings_page(void) {
    const cJSON *d=A.prefs;
    int ready=d && !A.syncing,days=jint(d,"sessionLoginDays");
    const char *missing=A.syncing?L("正在同步…","Syncing…"):L("点上方刷新重试","Refresh to retry");
    Node *profile=COL(bold(text(A.account,20,T_INK)),
        margin(hint(fmt("%s · %s",A.admin?L("管理员","Administrator"):L("普通用户","Member"),SITE)),0,4,0,6),
        data_row(L("管理范围","Managed devices"),L("同账号设备","Devices on this account")),
        option(L("私人网络","Private network"),A.paused?L("连接状态与接入说明","Connection status and setup"):
               L("连接状态、内网 IP 和延迟测试","Connection, private IP and latency test"),ACT0(network_settings)));
    reconnect_rows(profile);
    if (A.session) add(profile,off(option(direct_title(),direct_state(),ACT0(direct_sheet)),!direct_available()));
    const char *name=!d?missing:*jstr(d,"networkName")?jstr(d,"networkName"):L("默认名称","Default name");
    const char *receive=!d?missing:jyes(d,"receiveInvites")?L("已开启","On"):L("已关闭","Off");
    const char *length=!d?missing:!days?L("需更新控制端","Server update required"):duration_label(days);
    Node *choices=COL(option(L("语言","Language"),language_name(A.language),ACT0(languages)),
        option(L("主题","Theme"),theme_name(A.theme),ACT0(themes)),
        switch_row(L("开机自启动","Start with Windows"),
                   L("登录 Windows 后在托盘中启动，并恢复上次的连接。","Starts in the tray when you sign in to Windows and restores your last connection."),
                   A.autostart,1,ACT0(flip_autostart)),
        switch_row(L("自动检查更新","Check for updates automatically"),
                   L("每次启动时检查，有新版本时在页面内提示。","Checks at every start and shows a notice when there is a new version."),
                   A.updateCheck,1,ACT0(flip_update_check)),
        option(L("更新来源","Update source"),source_name(A.updateGithub),ACT0(update_sources)),
        off(option(L("网络显示名","Network name"),name,ACT0(edit_network)),!ready),
        off(option(L("接收新邀请","Receive new invites"),receive,ACT0(invites)),!ready),
        off(option(L("Windows 登录有效期","Windows session length"),length,ACT0(session_length)),!ready || !days));
    Node *actions=COL(option(L("设备互传","Device transfer"),L("同账号设备 · HTTPS 中继","Same account · HTTPS relay"),ACT0(open_transfer)),
        option(L("登录会话","Sessions"),L("查看或注销其他会话","View or sign out of other sessions"),ACT0(sessions)),
        option(L("最近活动","Recent activity"),L("显示最近 30 条操作","View the last 30 actions"),ACT0(activity)),
        option(L("网页用户中心","Web console"),L("在浏览器中单独登录","Sign in separately in a browser"),ACT(web,"",0)),
        A.admin?option(L("管理后台","Admin console"),L("管理员需在浏览器中重新登录","Administrators must sign in again in a browser"),ACT(web,"admin",0)):NULL,
        option(L("协议和隐私","Terms and privacy"),L("用户协议和隐私政策","Terms of use and privacy policy"),ACT(web,"terms",0)),
        option(L("检查更新","Check for updates"),fmt("%s%s",L("当前版本 ","Current version "),CLASSIC_FULL_VERSION),ACT0(check_updates)));
    Node *out=tone(button(L("退出登录","Sign out"),ACT0(sign_out)),T_DANGER);
    out->back=T_SURFACE;
    Node *foot=press(pad(centered(text(fmt("hahascale   ·   Windows %s",CLASSIC_FULL_VERSION),13,T_MUTED)),12,11),
                     L("Windows 选项","Windows options"),ACT0(windows_options));
    foot->tip=1;
    return COL(group(profile),group(choices),group(actions),out,margin(foot,0,16,0,8));
}
