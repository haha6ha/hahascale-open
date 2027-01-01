/* Pages, overlays, pointer and keyboard. See Windows/client/src/app.rs. */
#include <windows.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app.h"
#include "release.h"

App A;
int english;
static Node *tree;
static struct { char *text; ULONGLONG from; } bubble; /* from 0: not shown yet */
static struct { char *text; Act yes,no; } ask;
static struct { int on; Menu menu; float x,y; } popup;
static struct { int on; char name[300]; Box at; } tip,nextTip;
static struct { int on,dragging,bar,has,pressed; float x,y,last; char key[48],name[700]; float height,content; Box box; } grab;
static float pointerX=-1,pointerY=-1;
static char focus[700];
static int focused,byKeyboard;
static const char *editing;
static struct { const char *key; char *text; } texts[24];

static char *twin(const char *s) { return s?_strdup(s):NULL; }
static Act own(Act a) { a.s=twin(a.s); return a; }
void fire(Act act) {
    char *s=twin(act.s);
    if (act.f) act.f(s,act.n);
    free(s);
}

/* ---- shared looks ---- */

static Node *action(const char *title,Tone back,Tone ink,Act act) {
    Node *n=centered(bold(text(title,15,ink)));
    look(n,back,T_NONE,13);
    n->min_h=48; n->name=title;
    return on(pad(n,12,11),act);
}
Node *button(const char *title,Act act) { return action(title,T_SOFT,T_VIOLET,act); }
Node *primary(const char *title,Act act) { return action(title,T_ACCENT,T_WHITE,act); }
Node *choice(const char *title,int now,Act act) { return now?primary(title,act):button(title,act); }
Node *plain(const char *title,Act act) {
    Node *n=action(title,T_NONE,T_VIOLET,act);
    n->min_h=0;
    return n;
}
Node *press(Node *n,const char *name,Act act) {
    n->name=name; n->radius=13;
    return on(n,act);
}
Node *icon_button(const char *glyph,const char *title,Tone t,Act act) {
    Node *n=sized(LAYERS(icon(glyph,t,21)),48,48);
    n->radius=24; n->name=title; n->tip=1;
    return on(n,act);
}
Node *card(Node *body,float p) { return look(pad(LAYERS(body),p,p),T_SURFACE,T_NONE,12); }
Node *dot(int online) { return right(look(sized(space(),9,9),online?T_GREEN:T_AWAY,T_NONE,5),11); }
Node *data_row(const char *title,const char *value) {
    Node *v=grow(text(value,14,T_INK));
    v->h=END;
    return margin(ROW(margin(text(title,13,T_MUTED),4,0,4,0),left(v,4)),0,9,0,9);
}
Node *label(const char *title) { return margin(bold(text(title,13,T_MUTED)),0,15,0,6); }
Node *switch_row(const char *title,const char *detail,int now,int enabled,Act act) {
    Node *words=COL(bold(text(title,15,T_INK)),*detail?top(text(detail,13,T_MUTED),4):NULL);
    Node *n=ROW(grow(words),left(switcher(now),8));
    n->min_h=48;
    return off(press(pad(n,0,8),title,act),!enabled);
}
Node *even(int n,Node **cells,float gap) {
    Node *line=node(K_ROW);
    for (int i=0;i<n;i++) add(line,right(grow(cells[i]),i+1<n?gap:0));
    line->v=START;
    return line;
}
Node *group(Node *rows) { return bottom(pad(look(rows,T_SURFACE,T_STROKE,16),16,12),12); }
Node *option(const char *title,const char *detail,Act act) {
    Node *words=COL(bold(text(title,15,T_INK)),detail && *detail?top(text(detail,13,T_MUTED),4):NULL);
    Node *n=ROW(grow(words),left(icon("next",T_MUTED,16),8));
    n->min_h=54;
    return press(pad(n,0,9),title,act);
}
Node *hint(const char *note) { return text(note,13,T_MUTED); }
Node *tone(Node *n,Tone to) { n->tone=to; return n; }
Item *item(Item **list,const char *t,const char *glyph,int enabled,Act act) {
    Item *i=mem(sizeof(Item));
    i->text=t; i->icon=glyph; i->enabled=enabled; i->act=act;
    while (*list) list=&(*list)->next;
    return *list=i;
}

/* ---- navigation ---- */

int busy(void) { return A.working && !A.autoAttempt; }
int page_is(const char *name) { return !strcmp(A.screen.name,name); }
static int ends_open(const char *s) {
    size_t n=strlen(s);
    return n>=3 && !strcmp(s+n-3,"\xe2\x80\xa6");
}
static void go(Screen next) {
    cancel(AT_HOLD);
    grab.on=0; popup.on=0; tip.on=0;
    if (!page_is(next.name)) {
        /* Only a list can be a backdrop. Never keep a sign-in form, a
         * confirmation or a sign-in code behind another page. */
        if (page_is("home") || page_is("account") || page_is("shares")) A.backdrop=A.screen;
        if (strcmp(next.name,"home") && strcmp(next.name,"account")) view_unscroll(next.name);
        stop_editing();
        focused=0;
    }
    A.screen=next;
    A.visit++;
    A.frozen=0;
    /* Progress belongs to the page that started it. */
    if (bubble.text && ends_open(bubble.text)) say("");
    A.dirty=1;
    update_polling();
    update_tray();
}
void show(const char *name,Node *(*build)(void)) {
    Screen s={0};
    s.name=name; s.build=build;
    go(s);
}
void sheet(const char *name,const char *title,void (*back)(const char*,int),void (*refresh)(const char*,int),Node *(*build)(void)) {
    Screen s={0};
    s.name=name; s.build=build; s.sheet=1;
    lstrcpynA(s.title,title,sizeof(s.title));
    s.back=back?back:go_home; s.refresh=refresh;
    go(s);
}
/* A notice raised while the window is hidden waits until it is shown. */
static void bubble_over(void) {
    cancel(AT_BUBBLE);
    free(bubble.text);
    memset(&bubble,0,sizeof(bubble));
    A.bubble=NULL; A.dirty=1;
}
static void time_bubble(void) {
    if (!bubble.text || bubble.from || !win_visible()) return;
    bubble.from=1;
    if (ends_open(bubble.text)) return;
    int units=MultiByteToWideChar(CP_UTF8,0,bubble.text,-1,NULL,0)-1;
    after(AT_BUBBLE,min(2000+units*40,8000),bubble_over);
}
void say(const char *note) {
    char *copy=*note?twin(note):NULL;
    bubble_over();
    A.bubble=bubble.text=copy;
    time_bubble();
}
void approve(const char *words,Act yes) {
    if (!win_visible()) app_reveal();
    char *copy=twin(words);
    yes=own(yes);
    popup.on=0;
    stop_editing();
    lstrcpynA(focus,L("确认","Confirm"),sizeof(focus)); focused=1;
    free(ask.text); free((char*)ask.yes.s); free((char*)ask.no.s);
    memset(&ask,0,sizeof(ask));
    ask.text=copy; ask.yes=yes;
    A.dirty=1;
}
/* For a question whose "no" matters as well. */
void ask_either(const char *words,Act yes,Act no) {
    no=own(no);
    approve(words,yes);
    ask.no=no;
}
const char *asking(void) { return ask.text; }
void unask(int yes) {
    Act act=yes?ask.yes:ask.no,other=yes?ask.no:ask.yes;
    char *words=ask.text;
    focused=0; A.dirty=1;
    memset(&ask,0,sizeof(ask));
    if (words) fire(act);
    free(words); free((char*)act.s); free((char*)other.s);
}
/* The question goes without an answer. */
void popup_off(void) {
    Act none={0};
    free((char*)ask.no.s);
    ask.no=none;
    popup.on=0; unask(0);
}
static DO(answer) { unask(n); }
static DO(close_menu) { popup.on=0; focused=0; A.dirty=1; }
static DO(menu_pick) {
    Item *i=popup.menu.f(popup.menu.s);
    while (i && n--) i=i->next;
    close_menu(NULL,0);
    if (i) fire(i->act);
}
static void open_menu(Menu menu,float x,float y) {
    char *s=twin(menu.s);
    stop_editing();
    view_unscroll("menu");
    free((char*)popup.menu.s);
    popup.menu.f=menu.f; popup.menu.s=s; popup.x=x; popup.y=y; popup.on=1;
    focused=0; A.dirty=1;
}
void drop_menu(Menu menu) {
    Node *n=byKeyboard?NULL:view_hit(tree,pointerX,pointerY);
    Box r={pointerX,pointerY,0,0};
    if (n) r=n->box;
    else if (view.focused) r=view.focus;
    open_menu(menu,r.x,r.y+r.h);
}

/* ---- what the window shows ---- */

static DO(sheet_back) { A.screen.back(NULL,0); }
static DO(sheet_refresh) { if (A.screen.refresh) A.screen.refresh(NULL,0); }
static Node *release_notice(const char *page) {
    if (!A.release || (strcmp(page,"login") && strcmp(page,"home") && strcmp(page,"account"))) return NULL;
    const char *words=A.words[english];
    Node *body=COL(bold(text(fmt("%s%d.%d.%d-r%d",L("有新版本  ·  hahascale ","Update available  ·  hahascale "),
                                 A.found.version[0],A.found.version[1],A.found.version[2],A.found.version[3]),15,T_INK)),
                   *words?top(text(words,14,T_MUTED),6):NULL,
                   A.updating?top(text(fmt("%s%d%%",L("正在下载更新… ","Downloading the update… "),A.updating-1),14,T_VIOLET),10):
                   WRAP(top(primary(L("立即更新","Update now"),ACT0(install_update)),8),
                        margin(button(L("稍后","Later"),ACT0(later_release)),6,8,6,0)));
    float x=strcmp(page,"account")?12:0;
    return margin(card(body,12),x,8,x,0);
}
static Node *filler(Tone back) { return look(sides(space(),STRETCH,STRETCH),back,T_NONE,0); }
static Node *page_tree(const Screen *s) {
    Node *body=s->build();
    if (s->sheet) {
        int broad=wide_window();
        Node *head=ROW(grow(bold(text(s->title,22,T_INK))),
                       s->refresh?icon_button("refresh",L("刷新","Refresh"),T_MUTED,ACT0(sheet_refresh)):NULL,
                       icon_button("close",L("关闭","Close"),T_MUTED,ACT0(sheet_back)));
        body->v=START;
        Node *panel=COL(head,scroll(s->name,pads(LAYERS(body),0,0,0,16)));
        look(panel,T_SURFACE,T_NONE,22);
        margin(pads(panel,20,16,20,0),12,12,12,0);
        panel->max_w=490; panel->v=broad?CENTER:END; panel->upper=!broad;
        Node *stack=node(K_LAYERS);
        if (A.backdrop.build) {
            Node *behind=page_tree(&A.backdrop);
            behind->ghost=1;
            add(add(stack,behind),filler(T_SCRIM));
        }
        /* No name: the keyboard uses Esc or the close button. */
        add(add(stack,on(filler(T_NONE),ACT0(sheet_back))),panel);
        stack->v=STRETCH;
        return stack;
    }
    body->v=STRETCH;
    Node *page=COL(grow(body),release_notice(s->name));
    page->v=STRETCH;
    if (!strcmp(s->name,"home") || !strcmp(s->name,"login") || !strcmp(s->name,"browser-login")) return page;
    return margin(page,16,8,16,0);
}
static Node *popup_tree(void) {
    Font font={15,0,0,0,1};
    Item *rows=popup.menu.f(popup.menu.s);
    float widest=0;
    int count=0;
    Node *list=node(K_COL);
    for (Item *i=rows;i;i=i->next,count++) {
        float w=gfx_width(i->text,font)+(i->icon?36:0);
        widest=max(widest,w);
        Node *line=ROW(i->icon?margin(icon(i->icon,T_MUTED,20),2,0,14,0):NULL,
                       grow(single(text(i->text,15,i->current?T_VIOLET:T_INK))));
        line->min_h=42;
        press(pads(line,10,0,15,0),i->text,ACT(menu_pick,NULL,count));
        line->radius=6; line->off=!i->enabled; line->hot=T_SOFT;
        add(list,line);
    }
    float w=min(max(widest+37,202),A.width-8),h=min(count*42+12,A.height-8);
    float x=max(min(popup.x,A.width-w-4),4),y=popup.y+h+4>A.height?max(popup.y-h,4):popup.y;
    Node *n=look(pad(LAYERS(scroll("menu",list)),6,6),T_SURFACE,T_STROKE,10);
    return sides(margin(sized(n,w,h),x,y,0,0),START,START);
}
Node *page_view(void) {
    Node *page=off(page_tree(&A.screen),A.frozen),*all=LAYERS(page);
    page->ghost=ask.text || popup.on;
    if (bubble.text) {
        Node *b=look(centered(text(bubble.text,14,T_WHITE)),T_BUBBLE,T_NONE,22);
        margin(pads(b,20,11,20,12),16,0,16,28);
        b->max_w=380; b->ghost=1;
        add(all,sides(b,CENTER,END));
    }
    if (ask.text) {
        Node *yes=primary(L("确认","Confirm"),ACT(answer,NULL,1));
        yes->min_h=46;
        Node *panel=COL(ROW(grow(bold(text(L("请确认","Confirm"),22,T_INK))),
                            icon_button("close",L("取消","Cancel"),T_MUTED,ACT(answer,NULL,0))),
                        margin(text(ask.text,15,T_MUTED),0,8,0,20),yes);
        margin(pad(look(panel,T_SURFACE,T_NONE,22),20,16),12,12,12,0);
        panel->max_w=490; panel->v=END; panel->upper=1;
        add(add(add(all,filler(T_SCRIM)),on(filler(T_NONE),ACT(answer,NULL,0))),panel);
    }
    if (popup.on) add(add(all,on(filler(T_NONE),ACT0(close_menu))),popup_tree());
    if (tip.on) {
        Font font={12,0,0,0,0};
        Box r=tip.at;
        float w=gfx_width(tip.name,font)+16,below=r.y+r.h+4;
        float y=below+28>A.height?r.y-30:below,x=max(min(r.x+(r.w-w)/2,max(A.width-w-4,4)),4);
        Node *n=pad(look(text(tip.name,12,T_INK),T_SURFACE,T_STROKE,6),8,5);
        n->width=w; n->ghost=1;
        add(all,sides(margin(n,x,y,0,0),START,START));
    }
    all->v=STRETCH;
    return all;
}
static Box window_box(void) { Box b={0,0,A.width,A.height}; return b; }
static int node_name(const Node *n,const void *want) { return !strcmp(n->name,want); }
static int node_enter(const Node *n,const void *want UNUSED) { return n->enter; }
static int node_field(const Node *n,const void *want) { return n->kind==K_FIELD && !strcmp(n->text,want); }
static int node_same(const Node *n,const void *want) { return n==want; }
static void aim(void);
static void rebuild(void) {
    view_reset();
    tree=page_view();
    view_layout(tree,A.width,A.height);
    /* The keyboard focus follows its element by name. */
    view.focused=0;
    if (focused && byKeyboard) {
        Stop stops[200];
        int count=view_stops(tree,stops,200);
        for (int i=0;i<count;i++) if (!strcmp(stops[i].node->name,focus)) {
            view.focused=1; view.focus=stops[i].node->box;
            break;
        }
    }
    aim();
}
static void place_input(void) {
    Found f;
    view.editing=NULL;
    if (!editing || !tree) return;
    if (!ask.text && !popup.on && !A.frozen && view_seek(tree,window_box(),node_field,editing,&f)) {
        Box in={f.box.x+f.node->pad[0],f.box.y+(f.box.h-24)/2,f.box.w-f.node->pad[0]-f.node->pad[2],24};
        if (box_meet(in,f.clip).h>=23.9f) {
            view.editing=editing;
            win_place(&in);
            return;
        }
    }
    win_place(NULL);
}
/* Applies what an event changed. Called after each one. */
void app_settle(void) {
    for (int i=0;A.dirty && i<4;i++) {
        A.dirty=0;
        rebuild();
        place_input();
        win_redraw();
    }
}
void app_paint(HDC to,int width,int height) {
    float scale=win_scale(),w=width/scale,h=height/scale;
    if (!width || !height) return;
    if (!tree || w!=A.width || h!=A.height) {
        A.width=w; A.height=h;
        rebuild();
        place_input();
    }
    if (!gfx_begin(width,height,A.light)) return;
    view_draw(tree,window_box(),A.light,typed_text);
    HDC from=gfx_end();
    if (from && to) BitBlt(to,0,0,width,height,from,0,0,SRCCOPY);
}
void app_retint(void) {
    if (A.theme==THEME_SYSTEM) A.light=1; /* These systems have no dark mode. */
    else A.light=A.theme==THEME_LIGHT;
    win_colors();
    A.dirty=1;
}

/* ---- pointer ---- */

static void show_tip(void) {
    if (view.hovered && same_box(view.hover,nextTip.at)) { tip=nextTip; tip.on=1; A.dirty=1; }
}
static void aim(void) {
    Node *n=view_hit(tree,pointerX,pointerY);
    int live=n && n->on.f;
    A.hand=live;
    if (view.hovered==live && (!live || same_box(view.hover,n->box))) return;
    view.hovered=live;
    if (live) view.hover=n->box;
    win_redraw();
    cancel(AT_TIP);
    if (tip.on) { tip.on=0; A.dirty=1; }
    if (live && n->tip && !grab.on) {
        lstrcpynA(nextTip.name,n->name,sizeof(nextTip.name));
        nextTip.at=n->box;
        after(AT_TIP,600,show_tip);
    }
}
typedef struct { int on; const char *key; float height,content; Box box; } Area;
/* The innermost scrolling area at a point that has more than it shows. */
static void area(Node *n,float x,float y,float dy,Area *out) {
    Box r=n->box;
    r.y-=dy;
    Box broad={r.x,r.y,r.w+10,r.h};
    if (n->ghost || (!box_has(r,x,y) && !(n->kind==K_SCROLL && box_has(broad,x,y)))) return;
    if (n->kind==K_SCROLL) {
        float content=view_content(n);
        dy+=view_offset(n->text,n->box.h,content);
        if (content>r.h+1) { Area a={1,n->text,r.h,content,r}; *out=a; }
    } else if (n->back && n->radius>=22) out->on=0;
    for (Node *k=n->first;k;k=k->next) area(k,x,y,dy,out);
}
static Area area_at(float x,float y) {
    Area a={0};
    if (tree) area(tree,x,y,0,&a);
    return a;
}
static void shift(const char *key,float height,float content,float by) {
    view_scroll(key,view_offset(key,height,content)+by);
    view_scroll(key,view_offset(key,height,content));
    place_input();
    aim();
    win_redraw();
}
void app_moved(float x,float y) {
    pointerX=x; pointerY=y;
    if (grab.on) {
        float dx=x-grab.x,dy=y-grab.y;
        if (grab.bar) {
            if (grab.has) shift(grab.key,grab.height,grab.content,(y-grab.last)*grab.content/grab.height);
            grab.last=y;
        } else {
            if (!grab.dragging && dx*dx+dy*dy>=64) {
                grab.dragging=1; grab.pressed=0;
                cancel(AT_HOLD);
                view.down=0;
                win_redraw();
            }
            if (grab.dragging && grab.has) {
                shift(grab.key,grab.height,grab.content,grab.last-y);
                grab.last=y;
            }
        }
    }
    aim();
}
static void held(void) {
    if (!grab.on || grab.dragging) return;
    app_lost();
    app_context(pointerX,pointerY);
}
void app_down(float x,float y) {
    pointerX=x; pointerY=y;
    cancel(AT_HOLD);
    tip.on=0; byKeyboard=0; A.dirty=1;
    Node *n=view_hit(tree,x,y);
    if (n && n->kind==K_FIELD) { edit_field(n->text); return; }
    stop_editing();
    Area a=area_at(x,y);
    memset(&grab,0,sizeof(grab));
    grab.on=1; grab.x=x; grab.y=grab.last=y;
    grab.has=a.on; grab.height=a.height; grab.content=a.content;
    if (a.on) lstrcpynA(grab.key,a.key,sizeof(grab.key));
    grab.bar=a.on && x>a.box.x+a.box.w;
    if (n && !grab.bar) {
        grab.pressed=1; grab.box=n->box;
        lstrcpynA(grab.name,n->name,sizeof(grab.name));
        if (n->menu.f) after(AT_HOLD,500,held);
    }
    view.down=grab.pressed; view.pressed=grab.box;
}
void app_up(float x,float y) {
    pointerX=x; pointerY=y;
    cancel(AT_HOLD);
    view.down=0; A.dirty=1;
    if (!grab.on) return;
    grab.on=0;
    if (grab.dragging || !grab.pressed) return;
    Node *n=view_hit(tree,x,y);
    if (n && same_box(n->box,grab.box) && !strncmp(n->name,grab.name,sizeof(grab.name)-1)) fire(n->on);
}
/* The press ends without a click. */
void app_lost(void) {
    cancel(AT_HOLD);
    if (!grab.on) return;
    grab.on=0; view.down=0;
    win_redraw();
}
void app_wheel(float x,float y,float by) {
    Area a=area_at(x,y);
    if (a.on) shift(a.key,a.height,a.content,by);
}
void app_context(float x,float y) {
    if (popup.on) { close_menu(NULL,0); app_settle(); }
    Node *n=view_hit(tree,x,y);
    if (n && n->menu.f) open_menu(n->menu,x,y);
}

/* ---- typing ---- */

static char **text_slot(const char *key) {
    int i=0;
    while (i<23 && texts[i].key && strcmp(texts[i].key,key)) i++;
    /* Its own copy: the caller may pass the buffer that names the live field. */
    if (!texts[i].key) texts[i].key=twin(key);
    return &texts[i].text;
}
const char *typed_text(const char *key) {
    for (int i=0;i<24 && texts[i].key;i++) if (!strcmp(texts[i].key,key)) return texts[i].text?texts[i].text:"";
    return "";
}
static void set_text(const char *key,const char *t) {
    char **slot=text_slot(key),*old=*slot;
    *slot=twin(t);
    /* May have been a password. */
    if (old) SecureZeroMemory(old,strlen(old));
    free(old);
    A.dirty=1;
}
int is_editing(const char *key) { return editing && !strcmp(editing,key); }
void edit_field(const char *key) {
    Found f;
    if (is_editing(key) || !tree || !view_seek(tree,window_box(),node_field,key,&f)) return;
    text_slot(key);
    for (int i=0;i<24;i++) if (texts[i].key && !strcmp(texts[i].key,key)) editing=texts[i].key;
    focused=0;
    win_edit(editing,typed_text(key),f.node->limit,f.node->flag);
    A.dirty=1;
}
void stop_editing(void) {
    if (!editing) return;
    editing=NULL;
    win_stop_edit();
    A.dirty=1;
}
static const char *wanted;
static void type_now(void) { app_settle(); edit_field(wanted); }
/* Puts the caret into a field of the page that was just opened. */
void start_typing(const char *key) { wanted=key; after(AT_FOCUS,0,type_now); }
void app_typed(const char *key,const char *t) {
    if (!is_editing(key) || !strcmp(typed_text(key),t)) return;
    set_text(key,t);
    if (!strcmp(key,"search")) view_unscroll("home");
}
void put(const char *key,const char *t) {
    char *copy=twin(t);
    if (is_editing(key)) win_set_text(copy);
    set_text(key,copy);
    free(copy);
}

/* ---- keyboard ---- */

static void step(int back) {
    Stop stops[200];
    Found f;
    app_settle();
    int count=view_stops(tree,stops,200),now=-1;
    if (!count) return;
    for (int i=0;i<count && now<0;i++) {
        Node *n=stops[i].node;
        if (editing?n->kind==K_FIELD && !strcmp(n->text,editing):focused && !strcmp(n->name,focus)) now=i;
    }
    int next=now<0?(back?count-1:0):(now+(back?count-1:1))%count;
    Node *n=stops[next].node;
    /* Bring it into view. */
    if (view_seek(tree,window_box(),node_same,n,&f) && f.key && f.box.h<f.clip.h) {
        float by=f.box.y<f.clip.y?f.box.y-f.clip.y-8:max(f.box.y+f.box.h-f.clip.y-f.clip.h+8,0);
        if (by!=0) shift(f.key,f.height,f.content,by);
    }
    if (n->kind==K_FIELD) edit_field(n->text);
    else {
        stop_editing();
        lstrcpynA(focus,n->name,sizeof(focus));
        focused=1;
    }
    A.dirty=1;
}
/* True when the key was used. */
int app_key(int key,int shifted) {
    int overlay=popup.on || ask.text;
    Found f;
    if (key==VK_ESCAPE) {
        if (popup.on) close_menu(NULL,0);
        else if (ask.text) unask(0);
        else if (!A.session || busy() || page_is("home")) return 0;
        else if (A.screen.sheet) A.screen.back(NULL,0);
        else go_home(NULL,0);
        return 1;
    }
    if (key==VK_TAB) { byKeyboard=1; step(shifted); return 1; }
    if (popup.on && (key==VK_DOWN || key==VK_UP)) { byKeyboard=1; step(key==VK_UP); return 1; }
    if ((key==VK_RETURN || key==VK_SPACE) && focused && !editing) {
        Stop stops[200];
        byKeyboard=1; A.dirty=1;
        app_settle();
        int count=view_stops(tree,stops,200);
        for (int i=0;i<count;i++) if (!strcmp(stops[i].node->name,focus)) { fire(stops[i].node->on); break; }
        return 1;
    }
    if (key==VK_RETURN && !overlay) {
        app_settle();
        if (A.frozen || !view_seek(tree,window_box(),node_enter,NULL,&f) || !f.node->on.f || f.node->off) return 0;
        fire(f.node->on);
        return 1;
    }
    if (key==VK_F5 && !overlay) {
        if (page_is("account")) open_account(NULL,0);
        else if (page_is("home") || page_is("details") || page_is("ping")) refresh_devices(NULL,0);
        else return 0;
        return 1;
    }
    if (key==VK_APPS || (key==VK_F10 && shifted)) {
        if (!focused) return 0;
        if (view_seek(tree,window_box(),node_name,focus,&f) && f.node->menu.f) open_menu(f.node->menu,f.box.x,f.box.y+f.box.h);
        return 1;
    }
    if (key==VK_PRIOR || key==VK_NEXT || key==VK_HOME || key==VK_END || key==VK_UP || key==VK_DOWN) {
        Area a=area_at(A.width/2,A.height-40);
        if (!a.on) return 0;
        float page=a.height*.9f;
        shift(a.key,a.height,a.content,key==VK_PRIOR?-page:key==VK_NEXT?page:key==VK_HOME?-a.content:key==VK_END?a.content:key==VK_UP?-48:48);
        return 1;
    }
    return 0;
}

/* ---- window and tray ---- */

static void hide_to_tray(void) {
    if (!win_tray() || A.closing) return;
    popup_off();
    /* A hidden continuous test must not run unattended. */
    if (A.ping.running) go_home(NULL,0);
    if (page_is("login") && !A.working) login_note("");
    win_hide();
    update_tray();
    if (!A.notified) win_balloon(NATIVE("已转到后台。单击图标打开，右键退出。","Running in the background. Click to open, right-click to quit."));
    A.notified=1;
}
void app_shown(int minimized) {
    if (minimized && win_tray() && !A.closing) { hide_to_tray(); return; }
    A.dirty=1;
    update_polling();
    time_bubble();
    if (win_visible()) check_release(0);
}
void app_reveal(void) {
    if (A.closing) return;
    win_show();
    if (A.session && !A.paused && !A.working && !A.loading) refresh_devices(NULL,0);
}
void app_close(void) {
    if (A.closing) return;
    if (win_tray()) hide_to_tray();
    else quit(NULL,0);
}
static const char *tray_state(void) {
    if (A.working) return L("正在更新连接…","Updating…");
    if (!A.session) return L("未登录","Signed out");
    if (A.paused) return retrying()?L("等待重连","Reconnecting"):L("已断开","Disconnected");
    return fmt("%s  ·  %s",L("已连接","Connected"),A.myIp);
}
const char *tray_tip(void) { return fmt("hahascale  ·  %s",tray_state()); }
/* Windows draws the tip and the menu of the tray icon. Returns what to restore. */
static int native_words(void) {
    int was=english;
    if (!gfx_system_chinese()) english=1;
    return was;
}
void update_tray(void) { int was=native_words(); win_tip(tray_tip()); english=was; }
static DO(tray_open) { app_reveal(); }
static DO(tray_copy) { if (!A.paused && *A.myIp) copy_text(A.myIp); }
static DO(tray_page) {
    if (!A.session || (n?A.paused || A.working:busy())) return;
    app_reveal();
    if (A.ping.running) go_home(NULL,0);
    if (n) choose_exit(NULL,0);
    else open_account(NULL,0);
}
Item *tray_items(void) {
    int ready=!A.working && !A.changing && !A.closing,was=native_words();
    Item *out=NULL;
    item(&out,fmt("hahascale   ·   %s",tray_state()),NULL,0,ACT0(tray_open));
    item(&out,L("打开 hahascale","Open hahascale"),NULL,1,ACT0(tray_open));
    if (A.session) {
        item(&out,NULL,NULL,0,ACT0(NULL));
        item(&out,A.paused?L("重新连接","Reconnect"):L("断开连接","Disconnect"),NULL,ready,ACT0(toggle_connection));
        if (retrying()) item(&out,L("停止自动重连","Stop retrying"),NULL,ready,ACT0(stop_retry));
        if (!A.paused) {
            item(&out,L("复制本机 IP","Copy local IP"),NULL,ready,ACT0(tray_copy));
            item(&out,fmt("%s%s",L("出口节点    ","Exit node    "),exit_label()),NULL,ready,ACT(tray_page,NULL,1));
        }
        item(&out,L("设置","Settings"),NULL,!busy() && !A.changing && !A.closing,ACT(tray_page,NULL,0));
    }
    item(&out,NULL,NULL,0,ACT0(NULL));
    item(&out,L("退出程序","Quit hahascale"),NULL,!A.closing,ACT0(quit));
    english=was;
    return out;
}

/* ---- small things ---- */

void copy_text(const char *t) { say(win_copy(t)?fmt("%s%s",L("已复制  ","Copied  "),t):t); }
void open_web(const char *route) {
    const char *page="/user/#/devices";
    if (!strcmp(route,"site")) page="/";
    else if (!strcmp(route,"terms")) page="/terms.html";
    else if (!strcmp(route,"shares")) page="/user/#/shares";
    else if (!strcmp(route,"admin")) {
        if (!A.admin) return;
        page="/admin/";
    }
    const char *url=fmt("%s%s",SITE,page);
    if (!A.demo && win_browse(url)) return;
    if (!win_visible()) app_reveal();
    say(fmt("%s%s",L("无法打开浏览器，请访问 ","Could not open browser. Visit "),url));
}
void app_init(void) {
    A.width=452; A.height=691;
    A.screen.name="";
    A.screen.build=space;
    A.vpnFrom=A.directFrom=A.transferFrom="account";
    A.exit=EXIT_NONE;
    A.exitPeer=-1;
    load_settings();
    app_retint();
    login_note("");
}
