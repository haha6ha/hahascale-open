#ifndef HAHASCALE_APP_H
#define HAHASCALE_APP_H
#include <windows.h>
#include "cJSON.h"
#include "view.h"
#include "release.h"
/* The state of the application and its pages, all on the window's thread.
 * Same pages as Windows/client/src, without any animation. */
#define SITE "https://haha2.cc.cd"
extern int english;
#define L(zh,en) (english?(en):(zh))
/* For what Windows itself draws. */
#define NATIVE(zh,en) (english || !gfx_system_chinese()?(en):(zh))
#define UNUSED __attribute__((unused))
#define DO(name) void name(const char *s UNUSED,int n UNUSED)
#define PAGE(name) Node *name(void)

typedef struct {
    char id[40],ip[16],ipv6[48],name[400],os[80],owner[100],access[320];
    int slot,online,favorite,blocked,exitNode;
    cJSON *meta;
} Device;
/* What is known about the way to a device, see paths.rs. */
typedef enum { WAY_LOCAL, WAY_LAN, WAY_V6, WAY_V4, WAY_PROBE, WAY_FALLBACK, WAY_NONE } Way;
typedef struct { int direct,verified,udp,sent,changed; Way way; } Path; /* udp, sent: -1 unknown */
typedef enum { EXIT_NONE, EXIT_SHARE, EXIT_PEER, EXIT_PENDING, EXIT_RECOVER, EXIT_PAUSED, EXIT_REVOKED, EXIT_CHANGED, EXIT_ADAPTER } ExitState;
typedef enum { SHARE_OFF, SHARE_ONCE, SHARE_ALWAYS } DirectShare;
typedef enum { THEME_SYSTEM, THEME_LIGHT, THEME_DARK } Theme;
typedef enum { LANG_SYSTEM, LANG_ZH, LANG_EN } Language;
typedef struct { int count,received,average,min,max,last,end,direct; } Ping; /* last, direct: -1 none */
typedef struct {
    const char *name;
    Node *(*build)(void);
    int sheet;
    char title[256];
    void (*back)(const char*,int);
    void (*refresh)(const char*,int);
} Screen;
typedef enum { AT_BUBBLE, AT_TIP, AT_HOLD, AT_RETRY, AT_POLL, AT_ROUTES, AT_SEARCH, AT_PAIR, AT_FOCUS, AT_TUNNEL, AT_COUNT } Alarm;

typedef struct {
    int dirty,hand,light;
    float width,height;
    Screen screen,backdrop;
    unsigned visit,sid;
    int frozen,agreed,registering;
    char *bubble;
    /* settings */
    Language language;
    Theme theme;
    int reconnect,delay,updateCheck,autoUpdate,updateGithub,autostart,shields;
    /* connection */
    int session,working,changing,loading,paused,closing,background,autoAttempt,notified,signingIn;
    int persistent,wantsConnection,admin,signedFirst;
    char account[100],myIp[16],loginCode[16];
    Device *devices,*shared;
    int deviceCount,sharedCount,stale,filter;
    char selected[16];
    /* adapter and exit */
    int adapter,alwaysAdapter;
    ExitState exit;
    int exitPeer,full,alwaysExit,providing,family,searching;
    char exitName[400];
    int offers[63],offerCount;
    /* ping */
    struct {
        unsigned id;
        int running,count,shared,path,able,got;
        char name[400],ip[16];
        Ping last;
        struct { int n,ms; } recent[3];
        int recentCount;
        Device share; /* without meta */
    } ping;
    /* settings kept by the server */
    cJSON *prefs;
    int saving,syncing,delays,networkFromHome;
    const char *vpnFrom,*directFrom;
    cJSON *rows; /* sessions, activity */
    int rowsStart;
    cJSON *shares; /* NULL while loading */
    int incoming,sharesStart;
    cJSON *target; /* the device, share or invitation of the open sheet */
    char link[600];
    DirectShare directShare;
    int directCapable,directPending,directFailed,directCount;
    /* transfer */
    struct Pair *pair;
    const char *transferFrom;
    /* updates */
    int release,checking,askedRelease,updating; /* updating: percent + 1 */
    ClassicRelease found;
    char words[2][600];
    ULONGLONG checked;
    int pollEvery,demo;
} App;
extern App A;

/* shared looks */
Node *button(const char *title,Act act);
Node *primary(const char *title,Act act);
Node *choice(const char *title,int on,Act act);
Node *plain(const char *title,Act act);
Node *press(Node *body,const char *name,Act act);
Node *icon_button(const char *glyph,const char *title,Tone tone,Act act);
Node *card(Node *body,float padding);
Node *dot(int online);
Node *data_row(const char *title,const char *value);
Node *label(const char *title);
Node *switch_row(const char *title,const char *detail,int on,int enabled,Act act);
Node *even(int n,Node **cells,float gap); /* columns of equal width */
Node *group(Node *rows);
Node *option(const char *title,const char *detail,Act act);
Node *hint(const char *note);
Node *tone(Node *text,Tone to);
Item *item(Item **list,const char *text,const char *icon,int enabled,Act act);

/* pages and overlays */
void app_init(void);
int busy(void);
int page_is(const char *name);
void show(const char *name,Node *(*build)(void));
void sheet(const char *name,const char *title,void (*back)(const char*,int),void (*refresh)(const char*,int),Node *(*build)(void));
void say(const char *note); /* ending in "…" stays until replaced */
void approve(const char *text,Act yes);
void ask_either(const char *text,Act yes,Act no);
const char *asking(void); /* the question, or NULL */
void unask(int yes);
void popup_off(void);
void drop_menu(Menu menu);
void fire(Act act);
const char *typed_text(const char *key);
void put(const char *key,const char *text);
void edit_field(const char *key);
void start_typing(const char *key);
void stop_editing(void);
int is_editing(const char *key);
void copy_text(const char *text);
void open_web(const char *route);
void check_release(int manual);
DO(install_update);
DO(later_release);
Node *page_view(void);

/* called by the window */
void app_settle(void);
void app_paint(HDC to,int width,int height);
void app_retint(void);
void app_moved(float x,float y);
void app_down(float x,float y);
void app_up(float x,float y);
void app_lost(void);
void app_wheel(float x,float y,float by);
void app_context(float x,float y);
int app_key(int key,int shift);
void app_typed(const char *key,const char *text);
void app_shown(int minimized);
void app_reveal(void);
void app_close(void);
Item *tray_items(void); /* text NULL is a line */
const char *tray_tip(void);
void update_tray(void);

/* window.c */
void after(Alarm which,DWORD ms,void (*f)(void));
void cancel(Alarm which);
int waiting(Alarm which);
float win_scale(void);
int win_visible(void);
int win_tray(void);
void win_redraw(void);
void win_colors(void);
void win_edit(const char *key,const char *text,int limit,int secret);
void win_place(const Box *at);
void win_stop_edit(void);
void win_set_text(const char *text);
void win_tip(const char *tip);
void win_balloon(const char *text);
void win_hide(void);
void win_show(void);
void win_destroy(void);
int win_copy(const char *text);
int win_browse(const char *url);
int win_run_setup(const WCHAR *path); /* it closes this program and starts the new one */
int win_can_elevate(void);
int win_elevate(void); /* a new copy as administrator, which waits for this one to end */
/* save: the proposed name or NULL. The answer arrives later, NULL when cancelled. */
void win_pick(const char *save,const char *title,void (*done)(const WCHAR *path));

/* pages */
DO(go_home);
DO(login);
void login_note(const char *note);
DO(open_account);
DO(settings_back);
DO(network_settings);
DO(vpn_settings);
DO(open_shares);
DO(share_list);
DO(choose_exit);
DO(open_transfer);
DO(open_details);
int settings_open(void);
void draw_settings(void);
void preference(const char *name,const char *title,void (*refresh)(const char*,int),Node *(*build)(void));
void choose_language(Language to);
Node *avatar(void);
Node *direct_option(void);
Node **previous_next(int start,int count,void (*go)(const char*,int));
const char *event_time(const char *iso);
const char *duration_label(int days);
const char *jstr(const cJSON *v,const char *name);
int jyes(const cJSON *v,const char *name);
int jint(const cJSON *v,const char *name);
int wide_window(void);
Node *home_page(void);
Node *shares_page(void);
Node *exit_page(void);
Node *ping_page(void);
Node *transfer_page(void);
void show_sessions(void);
Device *own_device(const char *ip);
Device *shared_device(const char *ip);
Device *current_share(const Device *d);
int may_ping(const char *ip);
int shared_probe(const Device *d); /* -1 no, 0 relay, 1 direct */
const char *shared_ping_hint(const Device *d);
DO(ping_device);
DO(ping_shared);
void stop_test(void);
void check_ping(void);
void ping_update(unsigned id,Ping p);
const char *availability(const Device *d);
const char *path_label(Path p);
char *path_hint(Path p);
int path_relayed(Path p);
const char *exit_label(void);
const char *exit_path_label(const char *ip);
int may_use_exit(int slot);
int keeping_exit(void);
int providing(void);
Item *device_actions(const char *ip,const Device *shared);
/* connection */
DO(toggle_connection);
DO(refresh_devices);
DO(stop_retry);
DO(sign_out);
DO(quit);
DO(pin);
void session_over(void);
void update_polling(void);
int retrying(void);
DO(set_direct);
DO(toggle_adapter);
DO(toggle_always_adapter);
DO(toggle_always_exit);

/* settings of this PC */
void reconnect_changed(void); /* auto-reconnect was turned on */
void browser_page(const char *code);
void save_language(Language v);
int save_theme(Theme v);
int save_reconnect(void);
int save_update_check(int on);
int save_auto_update(int on);
int save_shields(int on);
int save_update_source(int github);
int save_ping_count(int n);
int set_autostart(int on);
void load_settings(void);

/* What the pages need to know about the tunnel. */
Path core_path(const char *ip);
int core_exit_path(const char *ip); /* -1 unknown, 0 relay, 1 direct */
int core_safety(const char *ip,char code[64]); /* -1 none, 0 fine, 1 key changed */
#endif
