/* Signing in, latency tests, the exit sheet and sharing. See link.rs,
 * paths.rs, ping.rs, route.rs and shares.rs. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app.h"
#include "core.h"
#include "console.h"

static char *trimmed(const char *s) {
    char *t=fmt("%s",s),*end;
    while (*t==' ' || *t=='\t') t++;
    end=t+strlen(t);
    while (end>t && (end[-1]==' ' || end[-1]=='\t')) *--end=0;
    return t;
}
static int units_of(const char *s) { return MultiByteToWideChar(CP_UTF8,0,s,-1,NULL,0)-1; }
static DO(web) { open_web(s); }
static DO(copy_act) { copy_text(s); }

/* ---- sign-in ---- */

#define DEVICE_PAGE SITE "/user/#/device"
static DO(switch_language) { if (!A.working && !A.session) choose_language(english?LANG_ZH:LANG_EN); }
static Node *login_bar(void) {
    Node *language=pad(plain(english?"简体中文":"English",ACT0(switch_language)),10,5);
    language->font.size=14;
    return margin(ROW(right(mark(),9),grow(single(bold(text("hahascale",18,T_INK)))),language,
                      icon_button("web",L("打开官网","Open website"),T_ACCENT,ACT(web,"site",0))),18,8,-2,8);
}
static Node *login_layout(Node *bar,Node *body) {
    body->max_w=414; body->v=CENTER;
    Node *all=COL(bar,grow(margin(body,24,0,16,0)));
    all->v=STRETCH;
    return right(scroll("login",all),8);
}
static DO(agree) { A.agreed=!A.agreed; A.dirty=1; }
/* Nobody registers without having seen the terms. Not ticked in advance. */
static Node *agreement(void) {
    const char *words=L("我已阅读并同意用户协议和隐私政策","I have read and accept the terms and privacy policy");
    Node *tick=LAYERS(A.agreed?icon("check",T_WHITE,16):NULL);
    right(look(sized(tick,22,22),A.agreed?T_ACCENT:T_SURFACE,A.agreed?T_ACCENT:T_MUTED,6),10);
    Node *n=ROW(tick,grow(text(words,14,T_INK)));
    n->min_h=48;
    return press(n,words,ACT0(agree));
}
static void sign_in_page(const char *note,int registering);
static DO(other_form) { if (!A.working && !A.session) sign_in_page("",!A.registering); }
static DO(submit) {
    if (A.working || A.session) return;
    const char *user=trimmed(typed_text("user")),*password=typed_text("password");
    if (units_of(user)<2) { say(L("请输入 2–24 个字符的用户名。","Enter a username of 2–24 characters.")); return; }
    if (units_of(password)<6) { say(L("密码至少 6 位。","Enter at least 6 characters for your password.")); return; }
    if (A.registering && !A.agreed) {
        say(L("请先阅读并同意用户协议和隐私政策。","Read and accept the terms and privacy policy first."));
        return;
    }
    lstrcpynA(A.account,user,sizeof(A.account));
    core_login(A.account,password,A.registering?trimmed(typed_text("code")):NULL);
    put("password",""); put("code","");
    stop_editing();
    A.frozen=1;
    say(L("正在登录并连接…","Signing in and connecting…"));
}
static DO(browser_sign_in) {
    if (A.working || A.session) return;
    lstrcpynA(A.account,trimmed(typed_text("user")),sizeof(A.account));
    put("password","");
    core_browser_login();
}
static Node *login_form(void) {
    int r=A.registering;
    const char *user=L("用户名","Username"),*password=L("密码","Password"),*code=L("注册码","Registration code");
    Node *form=COL(
        margin(bold(text(r?L("创建账号","Create an account"):L("登录我的网络","Sign in to your network"),27,T_INK)),0,15,0,8),
        bottom(text(L("登录后，用内网 IP 访问同一账号下的设备。","Sign in to reach devices on this account using their private IPs."),15,T_MUTED),6),
        label(user),field("user",user,L("输入账号名称","Enter your username"),24,0),
        label(password),field("password",password,"",8192,1));
    if (r) {
        add(add(form,label(code)),field("code",code,L("开放注册时可留空","Optional for open registration"),256,1));
        add(form,top(agreement(),12));
        add(form,plain(L("查看用户协议和隐私政策","Read the terms and privacy policy"),ACT(web,"terms",0)));
    }
    Node *send=top(primary(r?L("注册并连接","Register and connect"):L("登录并连接","Sign in and connect"),ACT0(submit)),24);
    send->enter=1;
    add(form,send);
    if (!r) add(form,top(button(L("通过浏览器登录","Sign in with browser"),ACT0(browser_sign_in)),10));
    Node *other=plain(r?L("已有账号，返回登录","Already registered? Sign in"):L("注册新账号","Create an account"),ACT0(other_form));
    other->min_h=48;
    add(form,margin(other,0,5,0,28));
    return login_layout(login_bar(),form);
}
static void sign_in_page(const char *note,int registering) {
    put("password",""); put("code","");
    stop_editing();
    A.agreed=0; A.registering=registering;
    show("login",login_form);
    say(note);
}
void login_note(const char *note) {
    char *kept=_strdup(note);
    sign_in_page(kept,0);
    put("user",A.account);
    free(kept);
}
DO(login) { login_note(s?s:""); }

static void open_device_page(void) {
    if (A.demo || !win_browse(DEVICE_PAGE)) say(L("请复制网址到浏览器打开。","Copy the URL into a browser."));
}
static DO(copy_code) {
    say(win_copy(A.loginCode)?L("登录码已复制。","Code copied."):L("请手动输入登录码。","Enter the code manually."));
    if (n) open_device_page();
}
static DO(cancel_browser) {
    core_cancel_login();
    A.frozen=1;
    say(L("正在取消…","Canceling…"));
}
static Node *browser_form(void) {
    Node *form=COL(centered(bold(text(L("通过浏览器登录","Sign in with browser"),24,T_INK))));
    if (!*A.loginCode) add(form,top(centered(text(L("正在获取登录码…","Requesting a sign-in code…"),15,T_MUTED)),18));
    else {
        Node *code=margin(on(centered(bold(text(A.loginCode,30,T_VIOLET))),ACT0(copy_code)),0,18,0,16);
        code->name=L("复制登录码","Copy code"); code->tip=1;
        Node *page=margin(on(centered(bold(text(DEVICE_PAGE,15,T_INK))),ACT(copy_act,DEVICE_PAGE,0)),0,12,0,18);
        page->name=L("复制网址","Copy URL"); page->tip=1;
        add(form,code);
        add(form,centered(text(L("请在下面的网址输入登录码并确认登录，然后返回应用。登录码 5 分钟内有效，请勿发给他人。",
                                 "Enter this code on the page below, approve sign-in, then return to the app. The code expires in 5 minutes. Keep it private."),15,T_MUTED)));
        add(form,page);
        add(form,primary(L("复制登录码并打开浏览器","Copy code and open browser"),ACT(copy_code,NULL,1)));
    }
    add(form,top(button(L("取消","Cancel"),ACT0(cancel_browser)),12));
    return login_layout(NULL,form);
}
void browser_page(const char *code) {
    if (A.closing) return;
    lstrcpynA(A.loginCode,code,sizeof(A.loginCode));
    show("browser-login",browser_form);
    if (*code) open_device_page();
}

/* ---- the way to a device ---- */

const char *path_label(Path p) {
    if (p.changed) return L("密钥已变化","Key changed");
    if (p.direct) return p.way==WAY_V6?L("IPv6 直连","IPv6 direct"):p.way==WAY_LAN?L("局域网直连","LAN direct"):L("P2P 直连","P2P direct");
    if (p.way==WAY_FALLBACK || p.sent==0) return L("VPS 中继","VPS relay");
    if (p.way==WAY_LOCAL && p.udp==0) return L("UDP 不可用","No UDP");
    if (p.way==WAY_LOCAL && p.udp==1) return L("等待对端","Waiting for peer");
    if (p.way==WAY_PROBE) return L("探测中","Probing");
    if (p.way==WAY_NONE) return L("无可用地址","No address");
    return L("路径未确认","Unconfirmed");
}
static const char *path_reason(Path p) {
    if (p.changed) return L("此设备的加密密钥已变化，互访已停止。请打开设备详情核对。",
                            "The encryption key of this device changed, so the connection is stopped. Check it in the device details.");
    if (p.verified && !p.direct) return L("直连已验证，最近一次发送使用了中继。","A direct path is verified but the latest send used the relay.");
    if (p.direct) return p.way==WAY_V6?L("已验证到此设备的 IPv6 直连。","A direct IPv6 path is verified."):
                         p.way==WAY_LAN?L("已验证到此设备的局域网直连。","A direct LAN path to this device is verified."):
                         L("已验证到此设备的直连路径。","A direct path to this device is verified.");
    if (p.way==WAY_LOCAL && p.udp==0) return L("本机 UDP 不可用，请检查网络和应用防火墙权限。",
                                               "UDP is unavailable. Check the network and app firewall permissions on this PC.");
    if (p.way==WAY_LOCAL && p.udp==1) return L("尚未收到对端信息。请检查两端版本是否为 2.0.0 或更新版本，以及账号直连策略。",
                                               "No peer information yet. Check that both devices run 2.0.0 or later and that account policy permits direct connections.");
    if (p.way==WAY_PROBE) return L("正在向对端发送直连探测。","Probing a direct path to this device.");
    if (p.way==WAY_FALLBACK) return L("正在使用 VPS 中继。检测到直连可用后会自动切换。",
                                      "Using the VPS relay. The connection switches back automatically when a direct path is verified.");
    if (p.way==WAY_NONE) return L("对端没有提供可用的直连地址。","The peer has no usable direct address.");
    return L("组网组件尚未报告路径详情。","The network component hasn't reported path details yet.");
}
int path_relayed(Path p) { return !p.direct && (p.sent==0 || p.way==WAY_FALLBACK); }
char *path_hint(Path p) {
    if (p.sent<0) return fmt("%s",path_reason(p));
    return fmt("%s\n%s%s",path_reason(p),L("近 15 秒内最后一次发送 · ","Last send within 15 seconds · "),
               p.sent?L("直连发送","Direct send"):L("VPS 中继","VPS relay"));
}

/* ---- latency tests ---- */

Device *own_device(const char *ip) {
    for (int i=0;i<A.deviceCount;i++) if (!strcmp(A.devices[i].ip,ip)) return &A.devices[i];
    return NULL;
}
Device *shared_device(const char *ip) {
    for (int i=0;i<A.sharedCount;i++) if (!strcmp(A.shared[i].ip,ip)) return &A.shared[i];
    return NULL;
}
int may_ping(const char *ip) {
    Device *d=own_device(ip);
    return A.session && !A.stale && !A.paused && strcmp(ip,A.myIp) && d && d->online && !d->blocked;
}
/* The same share with the same rights, if it is still there. */
Device *current_share(const Device *d) {
    if (A.paused || A.stale || !*d->id || !strcmp(d->ip,A.myIp) || own_device(d->ip)) return NULL;
    Device *v=shared_device(d->ip);
    return v && !strcmp(v->id,d->id) && !strcmp(v->owner,d->owner) && !strcmp(v->access,d->access) && v->exitNode==d->exitNode?v:NULL;
}
int shared_probe(const Device *d) {
    const Device *v=current_share(d);
    if (!v || !A.session || !v->online) return -1;
    if (v->exitNode) return may_use_exit(v->slot)?0:-1;
    return *v->access && strcmp(v->access,"none") && A.directShare!=SHARE_OFF && core_path(v->ip).direct?1:-1;
}
const char *shared_ping_hint(const Device *d) {
    const Device *v=current_share(d);
    if (!v) return L("分享已变更或列表待刷新。请返回设备列表。","The share changed or the list needs refreshing. Return to the device list.");
    if (!v->online) return L("设备离线，上线后可重新测试。","Device offline. Try again when it reconnects.");
    int how=shared_probe(d);
    if (how==0) return L("通过 VPS 中继测量出口发现请求的往返时间。对方需开启出口。","Measures an exit discovery round trip via the VPS relay. The peer must be sharing its exit.");
    if (how==1) return L("测量已验证的 UDP 直连探测往返时间。","Measures the round trip of a UDP probe on the verified direct path.");
    if (v->exitNode) return L("未确认出口授权，暂时无法测试。","Exit access is unconfirmed. Ping is unavailable.");
    return L("仅共享服务时，Ping 需要已验证的跨账号直连。","Service-only shares require a verified direct connection for Ping.");
}
static int can_run(void) { return A.ping.shared?shared_probe(&A.ping.share)>=0:may_ping(A.ping.ip); }
static void start_ping(void) {
    if (A.ping.running || !can_run()) return;
    A.ping.path=-1; A.ping.recentCount=0; A.ping.got=0;
    A.ping.id++;
    say("");
    A.ping.running=1;
    core_ping(A.ping.ip,A.ping.shared?&A.ping.share:NULL,A.ping.count,A.ping.id);
}
static void show_ping(const Device *d) {
    lstrcpynA(A.ping.name,d->name,sizeof(A.ping.name));
    lstrcpynA(A.ping.ip,d->ip,sizeof(A.ping.ip));
    sheet("ping",L("Ping 这台设备","Ping device"),NULL,NULL,ping_page);
    A.ping.able=1;
    start_ping();
}
DO(ping_device) {
    Device *d=own_device(s);
    if (A.ping.running || A.working || !d || !may_ping(s)) return;
    A.ping.shared=0;
    show_ping(d);
}
DO(ping_shared) {
    Device *d=shared_device(s);
    if (A.ping.running || A.working || !d || shared_probe(d)<0) return;
    A.ping.share=*d; A.ping.share.meta=NULL; A.ping.shared=1;
    show_ping(d);
}
/* Leaving the page ends the test. */
void stop_test(void) {
    if (A.ping.running) core_stop_ping();
    A.ping.running=0; A.dirty=1;
}
/* After every refresh: a device that went away ends the test. */
void check_ping(void) {
    int able=can_run();
    if (!page_is("ping") || able==A.ping.able) { A.ping.able=able; return; }
    A.ping.able=able;
    if (able) { say(L("可以重新测试。","You can test again.")); return; }
    stop_test();
    say(L("当前不可 Ping，设备上线后可重新测试。","Ping is unavailable. Try again when the device is online."));
}
void ping_update(unsigned id,Ping p) {
    if (console_pinged(id,&p)) return;
    if (!page_is("ping") || id!=A.ping.id || !A.ping.running || p.received>p.count) return;
    if (A.ping.shared && p.count>0) A.ping.path=p.direct;
    if (p.count>0 && (!A.ping.recentCount || A.ping.recent[A.ping.recentCount-1].n!=p.count)) {
        if (A.ping.recentCount==3) memmove(A.ping.recent,A.ping.recent+1,2*sizeof(A.ping.recent[0])),A.ping.recentCount--;
        A.ping.recent[A.ping.recentCount].n=p.count;
        A.ping.recent[A.ping.recentCount++].ms=p.last;
    }
    A.ping.running=!p.end;
    A.ping.last=p; A.ping.got=1;
    A.dirty=1;
}
static DO(choose_count) {
    if (n==A.ping.count || !can_run()) return;
    stop_test();
    A.ping.count=n;
    save_ping_count(n);
    start_ping();
}
static DO(ping_toggle) {
    /* The tunnel answers with the final result. */
    if (A.ping.running) core_stop_ping();
    else start_ping();
}
Node *ping_page(void) {
    static const int counts[4]={10,30,100,0};
    int may=may_ping(A.ping.ip),done=A.ping.got?A.ping.last.count:0;
    Node *body=COL(margin(single(bold(text(A.ping.name,19,T_INK))),0,8,0,4));
    const char *note;
    if (A.ping.shared) {
        const char *how=A.ping.path==1?L("P2P 直连","P2P direct"):A.ping.path==0?L("VPS 中继","VPS relay"):L("路径未确认","Unconfirmed");
        add(body,hint(fmt("%s   /   %s   /   %s",A.ping.ip,L("应用内 Ping","In-app Ping"),how)));
        note=shared_ping_hint(&A.ping.share);
    } else {
        Path p=core_path(A.ping.ip);
        Device *d=own_device(A.ping.ip);
        const char *line=may?fmt("%s%s",L("当前路径 · ","Current path · "),path_label(p)):d?availability(d):L("状态待刷新","Status unavailable");
        add(body,hint(fmt("%s  ·  ICMP",A.ping.ip)));
        add(body,top(bold(text(line,15,p.direct && may?T_GREEN:path_relayed(p)?T_VIOLET:T_MUTED)),8));
        note=may?path_hint(p):"";
    }
    if (*note) add(body,top(hint(note),4));
    const char *ended=!A.ping.got || A.ping.running?"":done>0 && done==A.ping.count?L("已完成  ","Complete  "):L("已停止  ","Stopped  ");
    const char *progress=A.ping.count?fmt("%s%d / %d",ended,done,A.ping.count):fmt("%s%d / ∞",ended,done);
    add(body,margin(ROW(grow(hint(L("测试次数","Ping count"))),bold(text(progress,13,T_VIOLET))),0,14,0,6));
    Node *chips[4],*cells[3];
    for (int i=0;i<4;i++) {
        int now=A.ping.count==counts[i];
        const char *title=counts[i]?fmt("%d",counts[i]):L("持续","Loop");
        Node *c=centered(text(title,14,now?T_VIOLET:T_MUTED));
        c->font.bold=now;
        look(pad(c,2,6),now?T_SOFT:T_SURFACE,now?T_NONE:T_STROKE,22);
        c->min_h=48; c->name=title;
        chips[i]=on(c,ACT(choose_count,NULL,counts[i]));
    }
    add(body,bottom(even(4,chips,6),12));
    int first=A.ping.recentCount?A.ping.recent[0].n:1;
    for (int i=0;i<3;i++) {
        const char *value="—";
        Tone t=T_VIOLET;
        if (i<A.ping.recentCount) {
            int ms=A.ping.recent[i].ms;
            value=ms<0?L("超时","Timeout"):fmt("%d ms",ms);
            t=ms<0?T_AMBER:T_GREEN;
        }
        cells[i]=pad(look(COL(centered(hint(fmt(L("第 %d 次","Ping %d"),first+i))),top(centered(bold(text(value,16,t))),4)),T_SOFT,T_NONE,12),3,10);
    }
    add(body,bottom(even(3,cells,7),14));
    const char *stats=A.ping.running?L("等待设备回应…","Waiting for the device…"):L("没有测试结果","No samples"),*range="";
    Tone t=T_INK;
    if (done>0) {
        Ping p=A.ping.last;
        int lost=p.count-p.received,rate=(lost*200+p.count)/(2*p.count);
        stats=english?fmt("%d received · %d lost (%d%%)",p.received,lost,rate):fmt("成功 %d · 丢包 %d（%d%%）",p.received,lost,rate);
        range=!p.received?L("尚未收到回复","No reply yet"):
            fmt("%s%d ms · %s%d ms · %s%d ms",L("平均 ","Avg "),p.average,L("最短 ","Min "),p.min,L("最长 ","Max "),p.max);
        if (!lost) t=T_GREEN;
    }
    add(body,bold(text(stats,16,t)));
    add(body,margin(hint(range),0,5,0,14));
    add(body,off(primary(A.ping.running?L("停止 Ping","Stop ping"):L("再次 Ping","Ping again"),ACT0(ping_toggle)),!A.ping.running && !can_run()));
    if (A.ping.shared) add(body,top(hint(L("仅测试对端响应，不会切换出口或开放系统 Ping。每次最多等待 2 秒。",
                                           "Tests peer replies only. This does not switch exits or enable system Ping. Each probe waits up to 2 seconds.")),8));
    return body;
}

/* ---- exit node ---- */

int keeping_exit(void) { return A.alwaysExit && (A.exitPeer>0 || A.providing); }
int providing(void) { return A.exit==EXIT_SHARE || (A.alwaysExit && A.providing); }
const char *exit_path_label(const char *ip) {
    int how=core_exit_path(ip);
    return how==1?L("P2P 直连","P2P direct"):how==0?L("VPS 中继","VPS relay"):L("路径未确认","Unconfirmed");
}
static const char *slot_ip(int slot) { return fmt("10.203.%d.%d",slot>>8,slot&255); }
const char *exit_label(void) {
    switch (A.exit) {
    case EXIT_RECOVER:
        if (A.alwaysExit && A.providing) return L("等待恢复本机出口","Waiting to resume sharing");
        if (A.exitPeer<=0) break;
        return fmt("%s%s",A.exitName,A.full?L(" · 等待恢复，出口流量已暂停"," · Waiting, exit traffic paused"):L(" · 等待恢复，当前使用本机网络"," · Waiting, using local network"));
    case EXIT_CHANGED: return L("出口授权或设备已变更 · 请重新选择","Exit changed · Select again");
    case EXIT_ADAPTER: return L("出口未恢复 · 检查虚拟网卡","Exit unavailable · Check adapter");
    case EXIT_SHARE: return L("本机正在提供出口","Sharing this PC");
    case EXIT_PAUSED: return L("出口失联 · 等待重连","Exit offline · Waiting");
    case EXIT_REVOKED: return L("出口已停止 · 选择「无」恢复原网络","Exit stopped · Select None to restore local routing");
    case EXIT_PENDING: return L("正在确认…","Confirming…");
    case EXIT_PEER: {
        const char *ip=slot_ip(A.exitPeer);
        Device *d=own_device(ip);
        return fmt("%s%s · %s",d?fmt("%s   ·   ",d->name):L("共享出口  ","Shared exit  "),ip,exit_path_label(ip));
    }
    default: break;
    }
    return L("无","None");
}
static DO(forget_exit) {
    if (!A.paused) return;
    A.alwaysExit=0; A.exitPeer=-1; A.providing=0; A.exit=EXIT_NONE;
    go_home(NULL,0);
    core_exit(-1,0);
}
static void searched(void) { A.searching=0; A.dirty=1; }
DO(choose_exit) {
    if (A.working || A.changing) return;
    if (A.paused) {
        if (keeping_exit()) approve(L("取消始终开启并忘记已选择的出口？","Turn off Always On and forget the selected exit?"),ACT0(forget_exit));
        return;
    }
    A.offerCount=0; A.searching=1;
    sheet("exit",L("出口节点","Exit node"),NULL,NULL,exit_page);
    core_search_exits();
    after(AT_SEARCH,3500,searched);
}
static int chosen;
static Node *always_hint(void) {
    return hint(L("始终开启会记住所选出口或本机提供模式，重连或恢复登录后重新核验。等待期间可能使用本机网络。选「无」停止并忘记。",
                  "Always on remembers your exit or sharing mode and checks it again when you reconnect. Local routing may resume while waiting. Select None to stop and forget."));
}
static DO(confirm_exit) {
    if (A.paused || A.working || A.changing || A.exit==EXIT_PENDING) return;
    if (chosen>0 && (!A.adapter || !may_use_exit(chosen))) {
        choose_exit(NULL,0);
        say(L("出口或授权已更改，请重新选择。","The exit or grant changed. Select again."));
        return;
    }
    go_home(NULL,0);
    core_exit(chosen,n);
}
static Node *exit_confirm(void) {
    const char *note=chosen?
        L("使用所选设备转发公网流量并设置虚拟网卡 DNS？局域网和更具体的路由仍可能直连，其他网卡可能参与 DNS 解析。仅选择可信设备。",
          "Route public traffic through this exit and set DNS on the adapter? LAN and more specific routes may stay local. Other adapters may resolve DNS. Choose a trusted device."):
        L("允许同账号设备和获得此出口授权的其他账号使用这台电脑的公网地址？会消耗本机流量，并对外显示本机的公网 IP。",
          "Let your devices and other accounts authorized for this exit use this PC’s public IP? This uses your data and exposes your public IP to sites.");
    Node *body=COL(margin(text(note,15,T_MUTED),0,8,0,16));
    if (A.persistent) {
        add(body,margin(always_hint(),0,10,0,10));
        add(body,primary(L("始终开启","Always on"),ACT(confirm_exit,NULL,1)));
    }
    return add(body,top(choice(L("仅本次连接","This connection only"),!A.persistent,ACT(confirm_exit,NULL,0)),9));
}
static const char *exit_name(int slot) {
    Device *d=own_device(slot_ip(slot));
    if (d) return d->name;
    d=shared_device(slot_ip(slot));
    return d?fmt("%s · %s",d->name,d->owner):L("其他账号共享","Shared by another account");
}
/* n: -1 none, 0 share, otherwise a device. */
static DO(choose) {
    if (A.changing || A.working || A.paused || (A.exit==EXIT_PENDING && n>=0)) return;
    if (n<0) { go_home(NULL,0); core_exit(-1,0); return; }
    if (!n && A.full) { say(L("请先选择「无」，停止使用其他出口。","Select None before sharing.")); return; }
    if (n && !A.adapter) {
        vpn_settings(NULL,0);
        say(L("使用其他设备的出口前，请先启用虚拟网卡。","Enable the adapter before using another device as your exit."));
        return;
    }
    if (n && !may_use_exit(n)) return;
    chosen=n;
    sheet("exit-confirm",n?fmt("%s  ·  %s",exit_name(n),slot_ip(n)):L("将此设备用作出口节点","Run as exit node"),NULL,NULL,exit_confirm);
}
static Item *exit_menu(const char *ip) { return device_actions(ip,shared_device(ip)); }
Node *exit_page(void) {
    Node *body=node(K_COL);
    if (A.exit!=EXIT_NONE || keeping_exit()) {
        const char *title=L("出口始终开启","Always On");
        Node *line=pad(ROW(grow(bold(text(title,15,T_INK))),bold(text(A.alwaysExit?L("开启","On"):L("关闭","Off"),14,A.alwaysExit?T_GREEN:T_MUTED))),12,11);
        line->min_h=48;
        add(body,margin(off(press(line,title,ACT0(toggle_always_exit)),A.exit==EXIT_PENDING),0,10,0,4));
        add(body,bottom(always_hint(),10));
    }
    add(body,top(choice(L("无 · 使用原网络","None · Use original network"),A.exit==EXIT_NONE,ACT(choose,NULL,-1)),10));
    int now=providing();
    add(body,margin(choice(now?L("停止提供出口","Stop sharing"):L("将此设备用作出口节点","Run as exit node"),now,ACT(choose,NULL,now?-1:0)),0,9,0,10));
    add(body,bottom(direct_option(),12));
    add(body,bold(text(A.offerCount?L("可用的出口节点","Available exit nodes"):A.searching?L("正在检查本账号和已授权的共享出口…","Checking your devices and shared exits…"):
                       L("没有发现可用的出口节点","No exit nodes found"),15,T_INK)));
    for (int i=0;i<A.offerCount;i++) {
        int p=A.offers[i],current=A.exit==EXIT_PEER && A.exitPeer==p;
        if (!may_use_exit(p)) continue;
        const char *ip=slot_ip(p),*name=exit_name(p);
        Device *s=own_device(ip)?NULL:shared_device(ip);
        Node *words=pad(COL(bold(text(name,15,current?T_WHITE:T_INK)),
                            top(text(fmt("%s · %s",ip,exit_path_label(ip)),13,current?T_WHITE:T_MUTED),3)),12,11);
        words->back=current?T_ACCENT:T_SOFT;
        grow(press(words,fmt("%s %s",name,ip),ACT(choose,NULL,p)));
        if (s) words->menu=(Menu){exit_menu,s->ip};
        add(body,margin(ROW(words,s?off(icon_button("ping",L("Ping 共享出口","Ping shared exit"),T_MUTED,ACT(ping_shared,s->ip,0)),shared_probe(s)<0):NULL),0,3,0,4));
    }
    add(body,margin(hint(L("使用其他设备的出口需要先启用虚拟网卡。本机作为出口无需网卡。先走 VPS 中继，直连验证通过后自动切换。",
                           "Enable the adapter to use a remote exit. Providing one needs no adapter. Traffic starts on the VPS relay and switches to a verified direct path automatically.")),0,10,0,13));
    return add(body,button(L("重新查找","Check again"),ACT0(choose_exit)));
}

/* ---- sharing ---- */

static const char *services(const char *access) {
    return !strcmp(access,"all")?L("不限服务","All services"):!strcmp(access,"none")?L("仅出口节点","Exit node only"):access;
}
static DO(shares_refresh) { share_list(NULL,A.incoming); }
static void draw_shares(void) {
    view_unscroll("shares");
    preference("shares",L("分享","Sharing"),shares_refresh,shares_page);
}
static void shares_came(cJSON *rows) {
    cJSON_Delete(A.shares);
    A.shares=rows; A.sharesStart=0;
    draw_shares();
}
DO(share_list) {
    A.incoming=n;
    cJSON_Delete(A.shares);
    A.shares=NULL; A.sharesStart=0;
    draw_shares();
    api_read(n?"received":"shares",shares_came,NULL);
}
DO(open_shares) {
    if (!A.session) open_web("shares");
    else share_list(NULL,0);
}
static cJSON *share_of(const char *id) {
    cJSON *v;
    cJSON_ArrayForEach(v,A.shares) if (!strcmp(jstr(v,"id"),id)) return v;
    return NULL;
}
static void add_field(cJSON *body,const char *name,const char *value) { cJSON_AddStringToObject(body,name,value); }
static int by_number(const void *a,const void *b) { return *(const int*)a-*(const int*)b; }
/* "tcp:443,8443;udp:19132" in one form, see ports() in api.rs. NULL with *why when invalid. */
const char *share_ports(const char *typed,const char **why) {
    char text[301],*out=fmt("%s",""),*group=text,*next;
    int length=0,seen=0;
    /* Spaces only around the separators. */
    for (const char *c=typed;*c;c++) {
        if (*c==' ') {
            const char *d=c;
            while (*d==' ') d++;
            if (!*d || strchr(",:;",*d) || !length || strchr(",:;",text[length-1])) { c=d-1; continue; }
        }
        if (length==300) { length=0; break; }
        text[length++]=*c>='A' && *c<='Z'?*c+32:*c;
    }
    text[length]=0;
    if (!length) { *why=L("请指定协议和具体端口。","Set a protocol and specific ports."); return NULL; }
    for (;group;group=next) {
        int numbers[160],count=0,kept=0,bit=!strncmp(group,"tcp:",4)?1:!strncmp(group,"udp:",4)?2:0;
        next=strchr(group,';');
        if (next) *next++=0;
        char *p=group+4;
        int good=bit && !(seen&bit);
        seen|=bit;
        while (good) {
            int digits=strspn(p,"0123456789");
            if (!digits || digits>5 || *p=='0' || (p[digits] && p[digits]!=',') || count==160) { good=0; break; }
            numbers[count++]=atoi(p);
            p+=digits;
            if (!*p) break;
            p++;
        }
        if (!good) {
            *why=L("请用 tcp:443,8443;udp:19132 格式，同一协议的端口用逗号分隔。","Use tcp:443,8443;udp:19132. Separate ports for each protocol with commas.");
            return NULL;
        }
        qsort(numbers,count,sizeof(int),by_number);
        for (int i=0;i<count;i++) if (!i || numbers[i]!=numbers[i-1]) numbers[kept++]=numbers[i];
        if (kept>24 || numbers[kept-1]>65535) {
            *why=L("每种协议最多 24 个端口，范围是 1 到 65535。","Use up to 24 ports per protocol in the range 1–65535.");
            return NULL;
        }
        out=fmt("%s%s%s",out,*out?";":"",bit==1?"tcp:":"udp:");
        for (int i=0;i<kept;i++) out=fmt("%s%s%d",out,i?",":"",numbers[i]);
    }
    return out;
}
static DO(send_ports) {
    cJSON *body=cJSON_CreateObject();
    add_field(body,"access",s);
    api_save(fmt("shares/%s/edit",jstr(A.target,"id")),body,ACT(share_list,NULL,0));
}
static DO(save_ports) {
    const char *access=trimmed(typed_text("ports"));
    if (!strcmp(access,"none") && !jyes(A.target,"exitNode")) {
        say(L("仅出口节点可关闭全部服务。","Only an exit node can disable all services."));
        return;
    }
    const char *why;
    if (strcmp(access,"all") && strcmp(access,"none") && !(access=share_ports(access,&why))) { say(why); return; }
    if (!strcmp(access,"all") && strcmp(jstr(A.target,"access"),"all"))
        approve(L("允许访问此设备的所有服务？","Allow access to all services on this device?"),ACT(send_ports,access,0));
    else send_ports(access,0);
}
static Node *ports_page(void) {
    Node *save=top(primary(L("保存","Save"),ACT0(save_ports)),20);
    save->enter=1;
    return COL(hint(fmt("%s → %s",jstr(A.target,"deviceName"),jstr(A.target,"recipient"))),
               margin(field("ports",L("允许的服务","Allowed services"),"",300,0),0,12,0,8),
               hint(L("例如 tcp:443 或 all（不限服务）。","Use tcp:443 or all for all services.")),save);
}
static DO(edit_ports) {
    cJSON *v=share_of(s);
    if (!v) return;
    cJSON_Delete(A.target);
    A.target=cJSON_Duplicate(v,1);
    put("ports",jstr(v,"access"));
    preference("account-share",L("修改端口","Edit ports"),NULL,ports_page);
}
static DO(end_share_now) {
    if (!page_is("shares")) return;
    api_save(fmt("shares/%s/%s",s,A.incoming?"leave":"revoke"),cJSON_CreateObject(),ACT(share_list,NULL,A.incoming));
}
static const char *end_verb(void) { return A.incoming?L("退出分享","Leave share"):L("撤销分享","Revoke share"); }
static DO(end_share) {
    cJSON *v=share_of(s);
    if (v) approve(fmt("%s · %s?",end_verb(),jstr(v,"deviceName")),ACT(end_share_now,s,0));
}
static DO(accept_invite) {
    cJSON *body=cJSON_CreateObject();
    add_field(body,"token",A.link);
    api_save("invitations/accept",body,ACT(share_list,NULL,1));
}
static Node *review_page(void) {
    const cJSON *v=A.target;
    Node *body=COL(data_row(L("设备","Device"),jstr(v,"deviceName")),data_row(L("来自","From"),jstr(v,"owner")),
                   data_row(L("接收账号","Recipient"),A.account),data_row(L("允许的服务","Allowed services"),services(jstr(v,"access"))));
    if (jyes(v,"exitNode")) add(body,text(L("可使用出口节点，接受邀请不会自动切换出口。","Exit node allowed. Accepting will not change your current exit."),13,T_VIOLET));
    add(body,data_row(L("领取截止","Claim by"),event_time(jstr(v,"expiresAt"))));
    return add(body,top(primary(L("接受分享","Accept share"),ACT0(accept_invite)),14));
}
static void invite_came(Reply *r,int here,const char *s UNUSED,int n UNUSED) {
    if (!here) return;
    if (!r->ok) { say(L("暂时无法读取账号数据，请刷新重试。","Could not load account data. Refresh to retry.")); return; }
    cJSON_Delete(A.target);
    A.target=cJSON_Duplicate(r->data,1);
    put("invite","");
    preference("account-share",L("确认接收","Review invite"),NULL,review_page);
}
static DO(review_invite) {
    const char *url=trimmed(typed_text("invite"));
    size_t skip=strlen(SITE "/"),length;
    int good=!strncmp(url,SITE "/",skip);
    if (good && !strncmp(url+skip,"user/",5)) skip+=5;
    else if (good && !strncmp(url+skip,"user",4)) skip+=4;
    good=good && !strncmp(url+skip,"#/invite/",9);
    if (good) skip+=9;
    length=good?strlen(url+skip):0;
    if (length!=43 || strspn(url+skip,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")!=length) {
        say(L("暂时无法读取账号数据，请刷新重试。","Could not load account data. Refresh to retry."));
        return;
    }
    lstrcpynA(A.link,url+skip,sizeof(A.link));
    cJSON *body=cJSON_CreateObject();
    add_field(body,"token",A.link);
    api_call("invitations/preview",body,invite_came,NULL,0);
}
static Node *redeem_page(void) {
    const char *title=L("分享链接","Share link");
    Node *go=primary(L("查看邀请","Review invite"),ACT0(review_invite));
    go->enter=1;
    return COL(bold(text(title,15,T_INK)),margin(field("invite",title,"",512,0),0,8,0,16),go);
}
static DO(redeem) {
    put("invite","");
    preference("account-share",L("接收邀请","Redeem invite"),NULL,redeem_page);
}
static Node *share_card(const cJSON *s) {
    const char *state=jstr(s,"state"),*other=jstr(s,A.incoming?"owner":"recipient"),*id=jstr(s,"id");
    int active=!strcmp(state,"accepted"),pending=!strcmp(state,"pending");
    const char *status=active?jyes(s,"suspended")?L("已暂停","Suspended"):L("已接受","Accepted"):pending?L("待领取","Unclaimed"):
                       !strcmp(state,"expired")?L("已过期","Expired"):L("已撤销","Revoked");
    Tone t=active?jyes(s,"suspended")?T_AMBER:T_GREEN:pending?T_VIOLET:T_MUTED;
    Node *body=COL(bottom(ROW(grow(bold(text(jstr(s,"deviceName"),17,T_INK))),left(bold(text(status,13,t)),8)),6),
                   data_row(A.incoming?L("来自","From"):L("分享给","Shared with"),*other?other:L("链接领取人","Link recipient")),
                   data_row(L("允许的服务","Allowed services"),services(jstr(s,"access"))));
    if (jyes(s,"exitNode")) add(body,data_row(L("出口节点","Exit node"),L("已授权","Allowed")));
    if (pending) add(body,data_row(L("领取截止","Claim by"),event_time(jstr(s,"expiresAt"))));
    else if (active && *jstr(s,"accessUntil")) add(body,data_row(L("到期时间","Expires"),event_time(jstr(s,"accessUntil"))));
    if (active || pending) {
        Node *two[2];
        int count=0;
        if (!A.incoming) two[count++]=button(L("修改端口","Edit ports"),ACT(edit_ports,id,0));
        two[count++]=tone(button(end_verb(),ACT(end_share,id,0)),T_DANGER);
        add(body,top(even(count,two,8),6));
    }
    return group(body);
}
static DO(shares_stay) { }
static Node *tab(const char *title,int side) {
    int now=side==A.incoming;
    Node *n=button(title,ACT(now?NULL:share_list,NULL,side));
    n->min_h=44; n->radius=22;
    if (!now) { look(n,T_SURFACE,T_STROKE,22); n->tone=T_INK; }
    else n->on.f=shares_stay;
    return n;
}
static DO(shares_turn) { A.sharesStart+=n; draw_shares(); }
Node *shares_page(void) {
    Node *tabs[2]={tab(L("我发出的","Sent"),0),tab(L("我收到的","Received"),1)};
    Node *body=COL(bottom(button(L("设备互传 · 文字与文件","Transfer text and files"),ACT0(open_transfer)),12),even(2,tabs,8),
        margin(primary(L("接收邀请","Redeem invite"),ACT0(redeem)),0,12,0,10),
        bottom(hint(A.incoming?L("接受邀请后，可在设备列表中查看分享给我的设备。","See accepted shares on the Devices screen."):
            L("同账号设备可直接互传。跨账号分享 VPN 服务或出口节点，请在网页控制台创建邀请。",
              "Transfer directly between your devices. Use the web console to share VPN services or an exit node with another account.")),14));
    int count=cJSON_GetArraySize(A.shares);
    if (!A.shares) add(body,text(L("正在同步…","Syncing…"),14,T_MUTED));
    else if (!count) add(body,group(COL(text(A.incoming?L("暂时还没有收到分享","No shares received yet"):L("暂时还没有发出分享","No shares sent yet"),15,T_MUTED))));
    else {
        if (count>20) add(body,bottom(even(2,previous_next(A.sharesStart,count,shares_turn),8),10));
        for (int i=A.sharesStart;i<count && i<A.sharesStart+20;i++) add(body,share_card(cJSON_GetArrayItem(A.shares,i)));
    }
    if (!A.incoming) add(body,button(L("网页控制台","Web console"),ACT(web,"shares",0)));
    return body;
}
