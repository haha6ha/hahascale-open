/* The device list, the sheet of one device and its menu. See home.rs. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app.h"
#include "core.h"

int wide_window(void) { return A.width>=760 && A.height>=440; }
static const char *filter_name(int n) {
    switch (n) {
    case 1: return L("在线","Online");
    case 2: return L("收藏","Favorites");
    case 3: return L("我的","Mine");
    case 4: return L("共享","Shared");
    case 5: return L("离线","Offline");
    default: return L("全部","All");
    }
}
static const char *host_name(const cJSON *meta) {
    const char *h=jstr(meta,"hostname");
    if (strlen(h)>768) return "";
    for (const char *c=h;*c;c++) if ((unsigned char)*c<32 || *c==127) return "";
    return h;
}
static WCHAR *lowered(const char *s,int *units) {
    int n=MultiByteToWideChar(CP_UTF8,0,s,-1,NULL,0);
    WCHAR *w=mem(max(n,1)*sizeof(WCHAR));
    MultiByteToWideChar(CP_UTF8,0,s,-1,w,n);
    *units=max(n-1,0);
    CharLowerBuffW(w,*units);
    return w;
}
/* Where a term starts, ignoring case, in UTF-16 units. */
static int find(const char *text,const char *term,int *at,int *count) {
    int n;
    WCHAR *t=lowered(text,&n),*w=lowered(term,count),*p=wcsstr(t,w);
    if (!p) return 0;
    *at=p-t;
    return 1;
}
typedef struct { const char *items[32]; int count; } Terms;
static Terms terms_of(const char *query) {
    Terms t={{0},0};
    char *copy=fmt("%s",query);
    for (char *p=strtok(copy," \t");p && t.count<32;p=strtok(NULL," \t")) t.items[t.count++]=p;
    return t;
}
static Node *found(Node *n,const Terms *t) {
    for (int i=0;i<t->count;i++) if (find(n->text,t->items[i],&n->mark,&n->marked)) return n;
    n->marked=0;
    return n;
}
static Tone path_tone(Path p) { return p.direct?T_GREEN:path_relayed(p)?T_VIOLET:T_MUTED; }
static const char *access_name(const Device *d) {
    if (d->exitNode && !strcmp(d->access,"none")) return L("仅出口节点","Exit node only");
    return fmt("%s%s",strcmp(d->access,"all")?d->access:L("不限服务","All services"),d->exitNode?L("  ·  出口节点","  ·  Exit node"):"");
}
const char *availability(const Device *d) {
    if (A.stale) return L("状态待刷新","Status unavailable");
    if (d->blocked) return L("已暂停","Paused");
    if (!d->online) return L("离线","Offline");
    if (!strcmp(d->ip,A.myIp)) return L("在线","Online");
    return path_label(core_path(d->ip));
}
DO(go_home) {
    stop_test();
    A.ping.shared=0;
    show("home",home_page);
}
static DO(choose_filter) {
    if (!page_is("home")) return;
    A.filter=n;
    view_unscroll("home");
    A.dirty=1;
}
/* The left column of a wide or a very low window. */
static float rail(void) { return wide_window()?96:A.width>=540 && A.height<440?86:0; }
static int split(void) { return wide_window() && !A.paused; }

/* ---- menu ---- */

static DO(copy_act) { copy_text(s); }
Item *device_actions(const char *ip,const Device *shared) {
    const Device *own=own_device(ip),*d=shared?shared:own;
    Item *menu=NULL;
    if (strcmp(ip,A.myIp)) {
        int may=shared?shared_probe(shared)>=0:may_ping(ip);
        item(&menu,!shared && may?fmt("Ping  ·  %s",path_label(core_path(ip))):"Ping","ping",may,ACT(shared?ping_shared:ping_device,ip,0));
    }
    const char *host=d?host_name(d->meta):"";
    if (*ip) item(&menu,L("复制 IPv4 地址","Copy IPv4 address"),"copy",1,ACT(copy_act,ip,0));
    if (d && *d->ipv6) item(&menu,L("复制 IPv6 地址","Copy IPv6 address"),"copy",1,ACT(copy_act,d->ipv6,0));
    if (*host) item(&menu,L("复制主机名","Copy host name"),"copy",1,ACT(copy_act,host,0));
    return menu;
}
static Item *own_menu(const char *ip) {
    Item *menu=device_actions(ip,NULL);
    Device *d=own_device(ip);
    if (d) item(&menu,d->favorite?L("取消置顶","Unpin"):L("置顶","Pin to top"),"pin",1,ACT(pin,ip,0));
    return menu;
}
static Item *shared_menu(const char *ip) { return device_actions(ip,shared_device(ip)); }
static Item *filter_menu(const char *s UNUSED) {
    Item *menu=NULL;
    for (int n=0;n<6;n++) item(&menu,filter_name(n),NULL,1,ACT(choose_filter,NULL,n))->current=n==A.filter;
    return menu;
}

/* ---- parts ---- */

Node *avatar(void) {
    WCHAR w[3]={0};
    char letter[8]="H";
    if (*A.account) {
        WCHAR all[100]={0};
        MultiByteToWideChar(CP_UTF8,0,A.account,-1,all,99);
        w[0]=all[0];
        if (w[0]>=0xd800 && w[0]<0xdc00) w[1]=all[1];
        CharUpperW(w);
        WideCharToMultiByte(CP_UTF8,0,w,-1,letter,sizeof(letter),NULL,NULL);
    }
    Node *face=look(sized(LAYERS(centered(bold(text(fmt("%s",letter),16,T_VIOLET)))),40,40),T_SOFT,T_NONE,20);
    Node *n=sized(LAYERS(face),40,40);
    n->name=L("账户设置","Account settings"); n->tip=1; n->radius=20;
    return left(on(n,ACT0(open_account)),4);
}
static DO(web) { open_web(s); }
static Node *middle(Node *n) { n->h=CENTER; return n; }
static Node *header(int railed) {
    Node *toggle=sized(press(LAYERS(switcher(!A.paused)),A.paused?L("重新连接","Reconnect"):L("断开连接","Disconnect"),ACT0(toggle_connection)),46,48);
    toggle->tip=1;
    right(toggle,10);
    const char *state=!A.paused?L("已连接","Connected"):retrying()?L("等待重连","Reconnecting"):L("已断开","Disconnected");
    Node *status=LAYERS(COL(single(bold(text(state,16,A.paused?T_INK:T_GREEN))),single(text(A.paused?A.account:A.myIp,13,T_MUTED))));
    status->min_h=48;
    grow(press(status,L("私人网络","Private network"),ACT0(network_settings)))->tip=1;
    Node *tools[3];
    int count=0;
    tools[count++]=off(icon_button("refresh",L("刷新","Refresh"),T_MUTED,ACT0(refresh_devices)),A.paused);
    tools[count++]=icon_button("web",L("网页控制台","Web console"),T_ACCENT,ACT(web,"",0));
    if (!railed) tools[count++]=icon_button("share",L("分享","Sharing"),T_INK,ACT0(open_shares));
    /* The state keeps at least 108 units. */
    if (A.width-32<50+10+44+3*48+108) {
        for (int i=0;i<count;i++) tools[i]=LAYERS(middle(tools[i]));
        return margin(COL(ROW(toggle,status,avatar()),top(even(count,tools,0),7)),16,7,16,0);
    }
    Node *n=ROW(toggle,status,many(K_ROW,count,tools),avatar());
    n->min_h=48;
    return margin(n,16,7,16,7);
}
static Node *exit_card(void) {
    Tone t=A.exit==EXIT_NONE?T_INK:A.exit==EXIT_SHARE || A.exit==EXIT_PEER?T_VIOLET:T_AMBER;
    Node *words=COL(bold(text(L("出口节点","EXIT NODE"),12,T_MUTED)),top(bold(text(exit_label(),16,t)),3));
    Node *n=pad(look(ROW(grow(words),margin(icon("drop",T_VIOLET,20),10,0,-2,0)),T_SURFACE,T_STROKE,15),15,9);
    press(n,L("出口节点","Exit node"),ACT0(choose_exit))->radius=15;
    return margin(off(n,A.paused && !keeping_exit()),16,2,16,10);
}
static DO(clear_search) { view_unscroll("home"); put("search",""); }
static DO(open_filter) { drop_menu((Menu){filter_menu,NULL}); }
static Node *search_bar(void) {
    const char *prompt=L("搜索设备、IP 或标签","Search devices, IPs or tags");
    Node *input=grow(pad(field("search",prompt,prompt,120,0),10,0));
    input->min_h=48; input->back=input->line=T_NONE;
    Node *pick=icon_button("filter",L("筛选设备","Filter devices"),T_VIOLET,ACT0(open_filter));
    if (A.filter) pick->back=T_SOFT;
    Node *bar=ROW(icon("search",T_MUTED,20),input,
                  *typed_text("search")?icon_button("close",L("清空搜索","Clear search"),T_MUTED,ACT0(clear_search)):NULL,pick);
    return pads(look(bar,T_SURFACE,is_editing("search")?T_ACCENT:T_STROKE,26),15,0,2,0);
}
static DO(to_top) { view_unscroll("home"); A.dirty=1; }
static Node *entry(const char *glyph,const char *title,int now,Act act) {
    Tone t=now?T_VIOLET:T_MUTED;
    Node *words=top(centered(text(title,13,t)),3);
    words->font.bold=now;
    Node *n=bottom(press(pad(COL(middle(icon(glyph,t,21)),words),4,6),title,act),6);
    if (now) n->back=T_SOFT;
    return n;
}
static Node *navigation(float width) {
    Node *list=COL(entry("device",L("设备","Devices"),1,ACT0(to_top)),
                   entry("share",L("分享","Sharing"),0,ACT0(open_shares)),
                   entry("settings",L("设置","Settings"),0,ACT0(open_account)));
    pad(look(list,T_SURFACE,T_STROKE,20),8,8);
    Node *n=margin(scroll("rail",list),width>90?-2:-10,0,16,0);
    n->width=width; n->grow=0;
    return n;
}

/* ---- the list ---- */

static int matches(const Terms *t,const Device *d,int shared,int online) {
    int shown=1,at,count;
    switch (A.filter) {
    case 1: shown=online; break;
    case 2: shown=!shared && d->favorite; break;
    case 3: shown=!shared; break;
    case 4: shown=shared; break;
    case 5: shown=!online; break;
    }
    if (!shown) return 0;
    if (!t->count) return 1;
    char *all=fmt("%s %s %s %s %s %s %s %s %s",d->name,d->ip,d->ipv6,shared?d->owner:d->os,shared?d->access:A.account,
                  jstr(d->meta,"hostname"),jstr(d->meta,"version"),jstr(d->meta,"note"),jstr(d->meta,"os"));
    const cJSON *v;
    cJSON_ArrayForEach(v,cJSON_GetObjectItem(d->meta,"labels")) if (cJSON_IsString(v)) all=fmt("%s %s",all,v->valuestring);
    for (int i=0;i<t->count;i++) if (!find(all,t->items[i],&at,&count)) return 0;
    return 1;
}
static float list_width(void) {
    float w=rail(),room=A.width-32-(w>90?w+14:w>0?w+6:0);
    return split()?(room-16)/2:room;
}
typedef struct { const char *text; Tone tone; } Badge;
/* One row: the dot, name and address, and the state on the right. */
static Node *device_row(const Terms *t,int online,int favorite,const char *name,const char *address,const char *access,int count,const Badge *badges) {
    Node *title=found(single(bold(text(name,16,T_INK))),t);
    Node *words=COL(favorite?ROW(grow(title),icon("star",T_VIOLET,14)):title,
                    top(found(mono(text(address,14,T_MUTED)),t),4),
                    access?top(bold(text(access,13,T_VIOLET)),3):NULL);
    int below=list_width()<330,any=0; /* Narrow lists put the state underneath. */
    Node *side=node(K_COL);
    for (int i=0;i<count;i++) if (*badges[i].text) {
        Node *b=text(badges[i].text,12,badges[i].tone);
        any=1;
        if (below) add(words,b);
        else { b->h=END; add(side,b); }
    }
    side->max_w=96;
    Node *n=ROW(dot(online),grow(words),!below && any?left(side,4):NULL);
    n->min_h=67;
    return pads(n,6,8,5,8);
}
static Node *tile(const Device *d,Node *body,Menu menu,int selected) {
    Node *copy=icon_button("copy",fmt("%s%s",L("复制 ","Copy "),d->ip),T_MUTED,ACT(copy_act,d->ip,0));
    copy->menu=body->menu=menu;
    Node *n=pads(ROW(grow(body),copy),0,0,2,0),*line=look(space(),T_STROKE,T_NONE,0);
    n->radius=12;
    if (selected) n->back=T_SOFT;
    line->height=1;
    return COL(n,line);
}
static Node *own_row(const Device *d,const Terms *t,int selected) {
    int live=d->online && !d->blocked,gone=!d->online && !A.stale,mine=!strcmp(d->ip,A.myIp);
    const char *status=availability(d);
    Badge b={d->blocked || gone || (d->online && !A.stale && !mine)?status:"",
             d->blocked?T_AMBER:gone?T_MUTED:path_tone(core_path(d->ip))};
    Node *body=device_row(t,live && !A.stale,d->favorite,d->name,fmt("%s%s",d->ip,mine?L("  ·  本机","  ·  This device"):""),NULL,1,&b);
    press(body,fmt("%s  %s  %s",d->name,d->ip,status),ACT(open_details,d->ip,0));
    return tile(d,body,(Menu){own_menu,d->ip},selected);
}
static Node *shared_row(const Device *d,const Terms *t,int selected) {
    Path path=core_path(d->ip);
    const char *exit=exit_path_label(d->ip);
    Tone direct=path.direct?T_GREEN:T_MUTED,other=core_exit_path(d->ip)==1?T_GREEN:T_MUTED;
    Badge b[2]={{path_label(path),direct},{"",other}};
    if (!d->online) b[0]=(Badge){L("离线","Offline"),T_MUTED};
    else if (d->exitNode && !strcmp(d->access,"none")) b[0]=(Badge){exit,other};
    else if (d->exitNode) {
        b[0].text=fmt("%s%s",L("服务 · ","Services · "),path_label(path));
        b[1].text=fmt("%s%s",L("出口 · ","Exit · "),exit);
    }
    Node *body=device_row(t,d->online,0,d->name,fmt("%s  ·  %s",d->ip,d->owner),access_name(d),2,b);
    press(body,fmt("%s  %s  %s",d->name,d->ip,L("查看分享详情","View share details")),ACT(open_details,d->ip,0));
    return tile(d,body,(Menu){shared_menu,d->ip},selected);
}

/* ---- one device ---- */

static Node *details(const char *ip);
static Node *details_page(void) {
    Node *n=details(A.selected);
    return n?n:text(L("状态待刷新","Status unavailable"),14,T_MUTED);
}
DO(open_details) {
    lstrcpynA(A.selected,s,sizeof(A.selected));
    A.dirty=1;
    if (!split()) sheet("details",L("设备详情","Device details"),NULL,NULL,details_page);
}
static Node *address_field(const char *title,const char *value) {
    Node *words=COL(text(title,12,T_MUTED),top(mono(bold(text(value,16,T_VIOLET))),4));
    Node *n=look(pad(ROW(grow(words),icon("copy",T_VIOLET,20)),14,11),T_SOFT,T_NONE,13);
    n->min_h=57;
    return bottom(press(n,fmt("%s%s",L("复制 ","Copy "),value),ACT(copy_act,value,0)),11);
}
static Node *heading(const char *os,const char *name,Node *state,Node *pin_button) {
    int at,count;
#define HAS(v) find(os,v,&at,&count)
    const char *glyph=HAS("android") || HAS("ios") || HAS("ipad")?"mobile":HAS("linux")?"server":"device";
#undef HAS
    Node *sign=right(look(sized(LAYERS(middle(icon(glyph,T_VIOLET,24))),48,48),T_SOFT,T_NONE,14),13);
    return margin(ROW(sign,grow(COL(bold(text(name,20,T_INK)),top(state,5))),pin_button),0,8,0,10);
}
/* The action was meant for exactly this state of the device. */
static const char *stamp(const cJSON *d) {
    return fmt("%s\n%s\n%s\n%s\n%d%d%d%d%d",jstr(d,"ip"),jstr(d,"id"),jstr(d,"owner"),jstr(d,"ownerId"),jyes(d,"shared"),jyes(d,"blocked"),
               jyes(d,"pendingApproval"),jyes(d,"accountDisabled"),jyes(d,"adminBlocked"));
}
static Device *unchanged(const char *was) {
    char ip[16]={0};
    for (int i=0;i<15 && was[i] && was[i]!='\n';i++) ip[i]=was[i];
    Device *d=own_device(ip);
    if (d && !A.paused && !A.stale && !jyes(d->meta,"shared") && !strcmp(jstr(d->meta,"owner"),A.account) && !strcmp(stamp(d->meta),was)) return d;
    say(L("设备已变更，请刷新列表后重新选择。","Device changed. Refresh and select it again."));
    return NULL;
}
static DO(back_to_list) { go_home(NULL,0); refresh_devices(NULL,0); }
static DO(trust_now) { core_trust(s); A.dirty=1; }
static DO(trust) {
    approve(L("已核对安全码，确认信任这台设备的新密钥？","Trust the new key of this device? Compare the safety code first."),ACT(trust_now,s,0));
}
/* The state of the encryption, and what to do after a key changed. */
static void security(Node *body,const char *ip,const cJSON *data) {
    char code[64];
    int state=core_safety(ip,code);
    if (state<0) {
        if (strcmp(ip,A.myIp) && jyes(data,"online") && cJSON_IsFalse(cJSON_GetObjectItem(data,"e2ee")))
            add(body,bottom(text(L("此设备的版本还不支持端到端加密，更新到 2.0.0 或更高版本后才能互访。",
                                   "This device does not support end-to-end encryption yet. Update it to 2.0.0 or later to connect."),13,T_AMBER),8));
        return;
    }
    add(body,margin(COL(
        bold(state?text(L("密钥已变化，互访已停止","Key changed. Connection stopped"),15,T_AMBER):text(L("端到端加密已开启","End-to-end encrypted"),15,T_GREEN)),
        top(text(L("安全码","Safety code"),12,T_MUTED),8),
        top(mono(text(fmt("%s",code),15,T_INK)),4),
        top(hint(state?L("对方可能重装过系统或应用，也可能有人冒充。请通过电话等方式与对方核对安全码，一致后再信任。",
                         "The device may have been reinstalled, or someone may be impersonating it. Compare the code with the other device, for example by phone, before you trust it."):
                       L("服务器不能读取你们之间传输的内容。两台设备显示相同的安全码，就说明没有人冒充。",
                         "The server cannot read what these devices exchange. If both show the same code, nobody is impersonating them.")),8),
        state?top(button(L("信任新密钥","Trust the new key"),ACT(trust,ip,0)),10):NULL),0,6,0,12));
}
static const char *tags(const cJSON *d,const char *between) {
    const char *all="";
    const cJSON *v;
    cJSON_ArrayForEach(v,cJSON_GetObjectItem(d,"labels")) if (cJSON_IsString(v)) all=fmt("%s%s%s",all,*all?between:"",v->valuestring);
    return all;
}
static void keep_target(const Device *d) {
    cJSON_Delete(A.target);
    A.target=cJSON_Duplicate(d->meta,1);
}
static const char *block_title(const cJSON *d) {
    return jyes(d,"pendingApproval")?L("批准设备","Approve device"):jyes(d,"blocked")?L("恢复设备","Resume device"):L("暂停设备","Pause device");
}
static int stopped(const cJSON *d) { return jyes(d,"blocked") || jyes(d,"pendingApproval"); }
static DO(block_now) {
    Device *d=unchanged(s);
    if (!d) return;
    cJSON *body=cJSON_CreateObject();
    cJSON_AddBoolToObject(body,"blocked",!n);
    api_save(fmt("devices/%s/block",d->id),body,ACT0(back_to_list));
}
static Node *confirm_page(void) {
    const cJSON *d=A.target;
    int blocked=stopped(d);
    return COL(margin(bold(text(jstr(d,"name"),18,T_INK)),0,8,0,10),
               bottom(text(blocked?L("确认恢复这台设备的网络访问权限？","Restore network access for this device?"):
                                   L("确认暂停这台设备的网络访问权限？","Suspend network access for this device?"),15,T_MUTED),20),
               primary(block_title(d),ACT(block_now,stamp(d),blocked)));
}
static DO(confirm_block) {
    Device *d=unchanged(s);
    if (!d) return;
    keep_target(d);
    sheet("device-confirm",block_title(A.target),NULL,NULL,confirm_page);
}
static int units_of(const char *s) { return MultiByteToWideChar(CP_UTF8,0,s,-1,NULL,0)-1; }
static char *trimmed(const char *s) {
    char *t=fmt("%s",s),*end;
    while (*t==' ' || *t=='\t') t++;
    end=t+strlen(t);
    while (end>t && (end[-1]==' ' || end[-1]=='\t')) *--end=0;
    return t;
}
static DO(save_device) {
    Device *d=unchanged(s);
    if (!d) return;
    cJSON *labels=cJSON_CreateArray();
    char *p=trimmed(typed_text("tags"));
    int bad=0;
    while (*p) {
        /* Both commas. */
        char *one=strchr(p,','),*two=strstr(p,"，"),*end=!one || (two && two<one)?two:one;
        char *next=end?end+(end==two?3:1):NULL;
        if (end) *end=0;
        const char *tag=trimmed(p);
        if (!*tag || units_of(tag)>24) bad=1;
        cJSON_AddItemToArray(labels,cJSON_CreateString(tag));
        if (!next) break;
        if (!*next) bad=1;
        p=next;
    }
    if (bad || cJSON_GetArraySize(labels)>8) {
        cJSON_Delete(labels);
        say(L("最多填写 8 个标签，每个 1–24 个字符。","Use up to 8 tags of 1–24 characters each."));
        return;
    }
    cJSON *body=cJSON_CreateObject();
    cJSON_AddStringToObject(body,"alias",trimmed(typed_text("alias")));
    cJSON_AddStringToObject(body,"note",trimmed(typed_text("note")));
    cJSON_AddItemToObject(body,"labels",labels);
    api_save(fmt("devices/%s/edit",d->id),body,ACT0(back_to_list));
}
static Node *edit_page(void) {
    const char *one=L("设备别名","Device alias"),*two=L("我的备注","My notes"),*three=L("设备标签","Device tags");
    Node *save=top(primary(L("保存资料","Save details"),ACT(save_device,stamp(A.target),0)),18);
    save->enter=1;
    return COL(label(one),field("alias",one,L("留空使用主机名","Leave blank to use the host name"),48,0),
               label(two),field("note",two,L("仅自己可见","Private notes"),240,0),
               label(three),field("tags",three,L("逗号分隔，最多 8 个","Up to 8 tags, separated by commas"),199,0),save);
}
static DO(edit_device) {
    Device *d=unchanged(s);
    if (!d) return;
    keep_target(d);
    put("alias",jstr(A.target,"alias"));
    put("note",jstr(A.target,"note"));
    put("tags",tags(A.target,","));
    sheet("device-edit",L("编辑资料","Edit details"),NULL,NULL,edit_page);
}
static DO(favorite) { if (unchanged(s)) pin(jstr(own_device(fmt("%.*s",(int)strcspn(s,"\n"),s))->meta,"ip"),0); }
static void metadata(Node *body,const cJSON *d) {
    const char *names[]={"version","lastSeen","expiresAt"};
    const char *titles[]={L("版本","Version"),L("最近活动","Recent activity"),L("过期时间","Expires")};
    const char *host=host_name(d),*labels=tags(d,", ");
    if (*host) add(body,top(address_field(L("主机名","Host name"),host),10));
    for (int i=0;i<3;i++) if (*jstr(d,names[i])) add(body,data_row(titles[i],jstr(d,names[i])));
    if (*labels) add(body,data_row(L("标签","Tags"),labels));
    if (*jstr(d,"note")) add(body,data_row(L("备注","Notes"),jstr(d,"note")));
    if (jyes(d,"shared")) return;
    const char *was=stamp(d);
    Node *two[2]={button(jyes(d,"favorite")?L("取消收藏","Unfavorite"):L("收藏设备","Favorite"),ACT(favorite,was,0)),
                  button(L("编辑资料","Edit details"),ACT(edit_device,was,0))};
    add(body,top(even(2,two,8),14));
    if (jyes(d,"adminBlocked") || jyes(d,"accountDisabled")) return;
    Node *block=button(block_title(d),ACT(confirm_block,was,0));
    if (!stopped(d)) tone(block,T_PAUSE);
    add(body,top(block,10));
}
static Node *own_details(const Device *d) {
    int live=!A.stale && d->online && !d->blocked;
    const char *state=A.stale?L("状态待刷新","Status unavailable"):d->blocked?L("已暂停","Paused"):d->online?L("在线","Online"):L("离线","Offline");
    Node *pin_button=icon_button("pin",d->favorite?L("取消置顶","Unpin"):L("置顶设备","Pin device"),d->favorite?T_VIOLET:T_MUTED,ACT(pin,d->ip,0));
    Node *body=COL(heading(d->os,d->name,bold(text(fmt("●  %s%s%s",state,*d->os?" · ":"",d->os),13,d->blocked?T_AMBER:live?T_GREEN:T_MUTED)),pin_button));
    if (may_ping(d->ip)) {
        Path path=core_path(d->ip);
        add(body,bold(text(fmt("%s%s",L("当前路径 · ","Current path · "),path_label(path)),15,path_tone(path))));
    }
    add(body,top(address_field(L("IPv4 地址","IPv4 address"),d->ip),19));
    if (*d->ipv6) add(body,address_field(L("IPv6 地址","IPv6 address"),d->ipv6));
    add(body,data_row(L("所有者","Owner"),A.account));
    add(body,data_row(L("网络","Network"),"haha VPN"));
    add(body,bottom(hint(L("同账号设备连接后，可直接用这个 IP 访问对方已开启的服务。",
                           "Once both devices connect with the same account, use this IP to access services on the other device.")),6));
    security(body,d->ip,d->meta);
    metadata(body,d->meta);
    return body;
}
static Node *shared_details(const Device *d) {
    const Device *live=current_share(d);
    const char *state=!live?L("状态待刷新","Status unavailable"):!live->online?L("离线","Offline"):live->exitNode?exit_path_label(d->ip):path_label(core_path(d->ip));
    Node *body=COL(heading("",d->name,text(state,14,T_MUTED),NULL),bottom(bold(text(access_name(d),14,T_VIOLET)),6),hint(shared_ping_hint(d)));
    if (d->exitNode) add(body,top(off(button(L("查看出口节点","View exit nodes"),ACT0(choose_exit)),!live || !live->online),8));
    add(body,top(address_field(L("IPv4 地址","IPv4 address"),d->ip),19));
    if (*d->ipv6) add(body,address_field(L("IPv6 地址","IPv6 address"),d->ipv6));
    add(body,data_row(L("所有者","Owner"),d->owner));
    add(body,data_row(L("网络","Network"),"haha VPN"));
    add(body,top(off(button("Ping",ACT(ping_shared,d->ip,0)),shared_probe(d)<0),10));
    security(body,d->ip,d->meta);
    metadata(body,d->meta);
    return body;
}
static Node *details(const char *ip) {
    Device *d=own_device(ip);
    if (d) return own_details(d);
    d=shared_device(ip);
    return d?shared_details(d):NULL;
}

static DO(clear_filters) { put("search",""); choose_filter(NULL,0); }
Node *home_page(void) {
    float railed=rail();
    const char *name=A.prefs?jstr(A.prefs,"networkName"):"";
    if (!*trimmed(name)) name=L("我的设备","My devices");
    Node *title=ROW(grow(single(bold(text(name,18,T_INK))))),*list=node(K_COL),*detail=NULL;
    if (A.paused) {
        add(list,top(text(L("网络已断开，重连后刷新设备。","Reconnect to see your devices."),14,T_MUTED),20));
        add(list,top(primary(L("重新连接","Reconnect"),ACT0(toggle_connection)),16));
        if (retrying()) add(list,top(button(L("停止自动重连","Stop retrying"),ACT0(stop_retry)),10));
    } else {
        Terms t=terms_of(typed_text("search"));
        const Device **own=mem((A.deviceCount+1)*sizeof(*own)),**shared=mem((A.sharedCount+1)*sizeof(*shared)),*selected=NULL;
        int owned=0,others=0,online=0;
        for (int i=0;i<A.deviceCount;i++) {
            const Device *d=&A.devices[i];
            int live=d->online && !d->blocked;
            if (matches(&t,d,0,live)) { own[owned++]=d; online+=live; }
        }
        if (!A.stale && A.filter!=2) for (int i=0;i<A.sharedCount;i++) if (matches(&t,&A.shared[i],1,A.shared[i].online)) shared[others++]=&A.shared[i];
        const char *count=A.stale?L("等待刷新","Unavailable"):fmt("%d%s%d%s",online,L(" 在线  /  "," / "),owned,L(" 台"," online"));
        if (others) count=fmt("%s  ·  %d%s",count,others,L(" 台分享"," shared"));
        add(title,single(text(count,12,T_MUTED)));
        if (A.filter) add(title,left(button(fmt("%s  ×",filter_name(A.filter)),ACT(choose_filter,NULL,0)),8));
        if (split()) {
            selected=owned?own[0]:others?shared[0]:NULL;
            for (int i=0;i<owned;i++) if (!strcmp(own[i]->ip,A.selected)) selected=own[i];
            for (int i=0;i<others;i++) if (!strcmp(shared[i]->ip,A.selected)) selected=shared[i];
        }
        for (int i=0;i<owned;i++) add(list,own_row(own[i],&t,own[i]==selected));
        if (others) {
            add(list,margin(bold(text(L("分享给我的设备","Shared with me"),17,T_INK)),3,20,0,6));
            add(list,margin(hint(L("点击查看详情，长按或右键可测试延迟。","Select a device for details or right-click to test latency.")),3,0,0,8));
            for (int i=0;i<others;i++) add(list,shared_row(shared[i],&t,shared[i]==selected));
        }
        if (!owned && !others) {
            int filtered=t.count || A.filter;
            const char *note=filtered?L("没有找到匹配的设备","No matching devices"):
                L("暂无设备。设备加入网络后，点击刷新即可查看。","No devices yet. Refresh after a device joins the network.");
            add(list,margin(COL(middle(icon(filtered?"search":"device",T_MUTED,28)),top(centered(hint(note)),10),
                                filtered?top(button(L("清除筛选","Clear filters"),ACT0(clear_filters)),12):NULL),14,20,14,20));
        }
        if (split()) {
            Node *body=selected?details(selected->ip):NULL;
            if (!body) body=hint(L("选择一台设备查看详情","Select a device to view details"));
            detail=COL(scroll(fmt("detail %s",selected?selected->ip:""),body));
            margin(pad(look(detail,T_SURFACE,T_STROKE,18),17,15),16,0,0,4);
            grow(detail)->v=STRETCH;
        }
    }
    title->min_h=52;
    Node *content=bottom(COL(margin(title,3,0,3,0),list),4);
    Node *browser=grow(COL(A.paused?NULL:search_bar(),scroll("home",content)));
    browser->v=STRETCH;
    Node *directory=ROW(railed>0?navigation(railed):NULL,browser,detail);
    margin(grow(directory),16,4,16,0)->v=STRETCH;
    Node *page=COL(header(railed>0),exit_card(),directory);
    page->v=STRETCH;
    return page;
}
