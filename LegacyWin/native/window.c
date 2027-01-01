/* The window, its input control, the icon in the notification area and the
 * start of the program. See Windows/client/src/win.rs and main.rs. */
#include <winsock2.h>
#include <windows.h>
#include <windowsx.h>
#include <commdlg.h>
#include <imm.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app.h"
#include "classic.h"
#include "core.h"
#include "console.h"
#include "serve.h"
#include "wire.h"

enum { WM_JOB=WM_APP+1, WM_TRAY, WM_SHOWN, WM_REVEAL };
#define CLASS L"hahascale"
#define EDIT_ID 100
#ifdef CLASSIC_LOOPBACK_TEST /* several at once, apart from an installed one */
#define ONLY NULL
#define SHOW NULL
int test_choice(WCHAR *path);
#else
#define ONLY L"Local\\P2PLink-Desktop-731bfa89"
#define SHOW L"Local\\P2PLink-Show-731bfa89"
#endif

static HWND window,edit;
static HBRUSH brush;
static HICON app_icon;
static float scale=1;
static UINT taskbar;
static int tray,placed;
static RECT place;
static char edit_key[40];
static int quiet; /* the program itself changes the edit */
static WNDPROC edit_proc;

/* ---- text ---- */

static WCHAR *wide(const char *s) {
    int n=MultiByteToWideChar(CP_UTF8,0,s,-1,NULL,0);
    WCHAR *w=malloc((n+1)*sizeof(WCHAR));
    if (!w) abort();
    MultiByteToWideChar(CP_UTF8,0,s,-1,w,n);
    w[n]=0;
    return w;
}
static void wide_to(WCHAR *out,int size,const char *s) {
    WCHAR *w=wide(s);
    lstrcpynW(out,w,size);
    free(w);
}

/* ---- timers ---- */

static struct { DWORD due; void (*f)(void); } alarms[AT_COUNT];
static void arm(void) {
    DWORD now=GetTickCount();
    int next=-1;
    for (int i=0;i<AT_COUNT;i++) if (alarms[i].f) {
        int left=max((LONG)(alarms[i].due-now),0);
        if (next<0 || left<next) next=left;
    }
    if (!window) return;
    if (next<0) KillTimer(window,1);
    else SetTimer(window,1,max(next,10),NULL);
}
void after(Alarm which,DWORD ms,void (*f)(void)) {
    alarms[which].due=GetTickCount()+ms;
    alarms[which].f=f;
    arm();
}
void cancel(Alarm which) { alarms[which].f=NULL; arm(); }
int waiting(Alarm which) { return alarms[which].f!=NULL; }
static void ring(void) {
    DWORD now=GetTickCount();
    for (int i=0;i<AT_COUNT;i++) if (alarms[i].f && (LONG)(alarms[i].due-now)<=0) {
        void (*f)(void)=alarms[i].f;
        alarms[i].f=NULL;
        f();
    }
    arm();
}

/* ---- jobs of other threads ---- */

typedef struct { void (*f)(void*); void *p; } Job;
void win_post(void (*f)(void*),void *p) {
    Job *job=malloc(sizeof(*job));
    if (!job) abort();
    job->f=f; job->p=p;
    if (!PostMessageW(window,WM_JOB,0,(LPARAM)job)) free(job);
}

/* ---- the window ---- */

float win_scale(void) { return scale; }
int win_visible(void) { return window && IsWindowVisible(window) && !IsIconic(window); }
int win_tray(void) { return tray; }
void win_redraw(void) { if (window) InvalidateRect(window,NULL,FALSE); }
void win_colors(void) {
    if (brush) DeleteObject(brush);
    brush=CreateSolidBrush(gfx_color(T_SURFACE,A.light));
    if (edit) InvalidateRect(edit,NULL,TRUE);
    if (window) win_redraw();
}
void win_hide(void) { ShowWindow(window,SW_HIDE); }
void win_show(void) {
    ShowWindow(window,IsIconic(window)?SW_RESTORE:SW_SHOW);
    SetForegroundWindow(window);
}
void win_destroy(void) { DestroyWindow(window); }

/* ---- the input control ---- */

static LRESULT CALLBACK edit_message(HWND wnd,UINT msg,WPARAM wp,LPARAM lp) {
    if (msg==WM_CHAR && wp==1) { SendMessageW(wnd,EM_SETSEL,0,-1); return 0; } /* Ctrl+A */
    return CallWindowProcW(edit_proc,wnd,msg,wp,lp);
}
/* One control has one font: the Chinese one as soon as there is Chinese. */
static void fit_font(const WCHAR *text,int secret) {
    static int now=-1;
    int han=gfx_has_han(text) || (secret && !gfx_system_chinese());
    if (han==now) return;
    now=han;
    Font f={16,0,0,0,0};
    SendMessageW(edit,WM_SETFONT,(WPARAM)gfx_font(&f,han),TRUE);
}
void win_set_text(const char *text) {
    WCHAR *w=wide(text);
    quiet++;
    fit_font(w,SendMessageW(edit,EM_GETPASSWORDCHAR,0,0)!=0);
    SetWindowTextW(edit,w);
    quiet--;
    int n=lstrlenW(w);
    SendMessageW(edit,EM_SETSEL,n,n);
    SecureZeroMemory(w,n*sizeof(WCHAR));
    free(w);
}
void win_edit(const char *key,const char *text,int limit,int secret) {
    lstrcpynA(edit_key,key,sizeof(edit_key));
    SendMessageW(edit,EM_LIMITTEXT,limit,0);
    SendMessageW(edit,EM_SETPASSWORDCHAR,secret?0x25cf:0,0);
    ImmAssociateContextEx(edit,NULL,secret?0:IACE_DEFAULT);
    win_set_text(text);
    placed=0;
}
void win_place(const Box *at) {
    if (!at) {
        if (!placed) return;
        placed=0;
        ShowWindow(edit,SW_HIDE);
        SetFocus(window);
        return;
    }
    RECT r={(int)(at->x*scale+.5f),(int)(at->y*scale+.5f),(int)((at->x+at->w)*scale+.5f),(int)((at->y+at->h)*scale+.5f)};
    if (placed && EqualRect(&r,&place)) return;
    int first=!placed;
    placed=1; place=r;
    SetWindowPos(edit,HWND_TOP,r.left,r.top,r.right-r.left,r.bottom-r.top,SWP_NOACTIVATE|SWP_SHOWWINDOW);
    if (first) SetFocus(edit);
}
void win_stop_edit(void) {
    edit_key[0]=0;
    win_place(NULL);
    win_set_text("");
}
static void typed(void) {
    if (quiet || !edit_key[0]) return;
    int n=GetWindowTextLengthW(edit),size=3*n+1;
    WCHAR *w=calloc(n+1,sizeof(WCHAR));
    char *s=calloc(size,1);
    if (!w || !s) abort();
    GetWindowTextW(edit,w,n+1);
    fit_font(w,SendMessageW(edit,EM_GETPASSWORDCHAR,0,0)!=0);
    WideCharToMultiByte(CP_UTF8,0,w,-1,s,size,NULL,NULL);
    app_typed(edit_key,s);
    SecureZeroMemory(w,n*sizeof(WCHAR)); SecureZeroMemory(s,size);
    free(w); free(s);
}

/* ---- the icon in the notification area ---- */

static WCHAR tip_text[128];
static NOTIFYICONDATAW tray_data(void) {
    NOTIFYICONDATAW d={0};
    d.cbSize=NOTIFYICONDATAW_V2_SIZE;
    d.hWnd=window;
    d.uID=1;
    return d;
}
static void add_tray(void) {
    NOTIFYICONDATAW d=tray_data();
    d.uFlags=NIF_MESSAGE|NIF_ICON|NIF_TIP;
    d.uCallbackMessage=WM_TRAY;
    d.hIcon=app_icon;
    lstrcpynW(d.szTip,tip_text,128);
    tray=Shell_NotifyIconW(NIM_ADD,&d) || Shell_NotifyIconW(NIM_MODIFY,&d);
    SetWindowTextW(window,A.demo?L(L"hahascale · 离线预览",L"hahascale · Offline preview"):
                   tray?L"hahascale":L(L"hahascale   ·   托盘不可用",L"hahascale   ·   Tray unavailable"));
}
static void remove_tray(void) {
    NOTIFYICONDATAW d=tray_data();
    if (tray) Shell_NotifyIconW(NIM_DELETE,&d);
    tray=0;
}
void win_tip(const char *tip) {
    wide_to(tip_text,128,tip);
    if (!tray) return;
    NOTIFYICONDATAW d=tray_data();
    d.uFlags=NIF_TIP;
    lstrcpyW(d.szTip,tip_text);
    Shell_NotifyIconW(NIM_MODIFY,&d);
}
void win_balloon(const char *text) {
    if (!tray) return;
    NOTIFYICONDATAW d=tray_data();
    d.uFlags=NIF_INFO;
    d.dwInfoFlags=NIIF_INFO;
    wide_to(d.szInfo,256,text);
    lstrcpyW(d.szInfoTitle,L"hahascale");
    Shell_NotifyIconW(NIM_MODIFY,&d);
}
static void tray_menu(void) {
    /* The tree they live in may be rebuilt while the menu is open. */
    struct { void (*f)(const char*,int); char s[64]; int n; } acts[24]={{0}};
    HMENU menu=CreatePopupMenu();
    int count=0;
    for (Item *i=tray_items();i && count<24;i=i->next) {
        if (!i->text) { AppendMenuW(menu,MF_SEPARATOR,0,NULL); continue; }
        WCHAR *w=wide(i->text),label[300];
        int n=0;
        for (WCHAR *p=w;*p && n<297;p++) { if (*p=='&') label[n++]='&'; label[n++]=*p; }
        label[n]=0;
        free(w);
        acts[count].f=i->act.f; acts[count].n=i->act.n;
        if (i->act.s) lstrcpynA(acts[count].s,i->act.s,sizeof(acts[0].s));
        AppendMenuW(menu,MF_STRING|(i->enabled?0:MF_GRAYED),++count,label);
    }
    POINT at;
    GetCursorPos(&at);
    SetForegroundWindow(window);
    int chosen=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_NONOTIFY|TPM_RIGHTBUTTON,at.x,at.y,0,window,NULL);
    PostMessageW(window,WM_NULL,0,0);
    DestroyMenu(menu);
    if (chosen>0 && chosen<=count && acts[chosen-1].f) acts[chosen-1].f(acts[chosen-1].s,acts[chosen-1].n);
}

/* ---- what Windows offers ---- */

int win_copy(const char *text) {
    int open=0,ok=0;
    for (int i=0;i<10 && !(open=OpenClipboard(window));i++) Sleep(10);
    if (!open) return 0;
    WCHAR *w=wide(text);
    size_t size=(lstrlenW(w)+1)*sizeof(WCHAR);
    HGLOBAL data=GlobalAlloc(GMEM_MOVEABLE,size);
    if (data) {
        memcpy(GlobalLock(data),w,size);
        GlobalUnlock(data);
        ok=EmptyClipboard() && SetClipboardData(CF_UNICODETEXT,data)!=NULL;
        if (!ok) GlobalFree(data);
    }
    CloseClipboard();
    free(w);
    return ok;
}
int win_browse(const char *url) {
    WCHAR *w=wide(url);
    INT_PTR result=(INT_PTR)ShellExecuteW(window,L"open",w,NULL,NULL,SW_SHOWNORMAL);
    free(w);
    return result>32;
}
int win_run_setup(const WCHAR *path) {
    WCHAR command[MAX_PATH+20],folder[MAX_PATH];
    STARTUPINFOW s={0};
    PROCESS_INFORMATION p;
    s.cb=sizeof(s);
    wsprintfW(command,L"\"%s\" --update",path);
    lstrcpynW(folder,path,MAX_PATH);
    *wcsrchr(folder,'\\')=0;
    if (!CreateProcessW(path,command,NULL,NULL,FALSE,0,NULL,folder,&s,&p)) return 0;
    CloseHandle(p.hThread);
    CloseHandle(p.hProcess);
    return 1;
}
/* An administrator whose programs run without these rights: Vista and later. */
int win_can_elevate(void) {
    HANDLE token;
    TOKEN_ELEVATION_TYPE type=TokenElevationTypeDefault;
    DWORD n;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) return 0;
    GetTokenInformation(token,TokenElevationType,&type,sizeof(type),&n);
    CloseHandle(token);
    return type==TokenElevationTypeLimited;
}
int win_elevate(void) {
    WCHAR path[MAX_PATH];
    DWORD n=GetModuleFileNameW(NULL,path,MAX_PATH);
    return n && n<MAX_PATH && (INT_PTR)ShellExecuteW(window,L"runas",path,L"--restart",NULL,SW_SHOWNORMAL)>32;
}
static struct { WCHAR path[1024],title[128]; int save; void (*done)(const WCHAR*); } pick;
static void run_pick(void *p UNUSED) {
    OPENFILENAMEW o={0};
    WCHAR filter[]=L"所有文件\0*.*\0",filter_en[]=L"All files\0*.*\0";
    void (*done)(const WCHAR*)=pick.done;
    o.lStructSize=sizeof(o);
    o.hwndOwner=window;
    o.lpstrFilter=NATIVE(filter,filter_en);
    o.lpstrFile=pick.path;
    o.nMaxFile=1024;
    o.lpstrTitle=pick.title;
    o.Flags=OFN_NOCHANGEDIR|OFN_PATHMUSTEXIST|OFN_DONTADDTORECENT|OFN_HIDEREADONLY|(pick.save?0:OFN_FILEMUSTEXIST);
#ifdef CLASSIC_LOOPBACK_TEST
    int ok=test_choice(pick.path);
#else
    int ok=pick.save?GetSaveFileNameW(&o):GetOpenFileNameW(&o);
#endif
    done(ok?pick.path:NULL);
}
void win_pick(const char *save,const char *title,void (*done)(const WCHAR *path)) {
    wide_to(pick.path,1024,save?save:"");
    wide_to(pick.title,128,title);
    pick.save=save!=NULL;
    pick.done=done;
    win_post(run_pick,NULL);
}

/* ---- messages ---- */

static float units(int v) { return v/scale; }
static LRESULT CALLBACK message(HWND wnd,UINT msg,WPARAM wp,LPARAM lp) {
    float x=units(GET_X_LPARAM(lp)),y=units(GET_Y_LPARAM(lp));
    if (msg==taskbar && taskbar && tray) { tray=0; add_tray(); return 0; }
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT r;
        HDC dc=BeginPaint(wnd,&ps);
        GetClientRect(wnd,&r);
        if (r.right>0 && r.bottom>0) app_paint(dc,r.right,r.bottom);
        EndPaint(wnd,&ps);
        return 0;
    }
    case WM_ERASEBKGND: return 1;
    case WM_GETMINMAXINFO: {
        MINMAXINFO *m=(MINMAXINFO*)lp;
        RECT r={0,0,(int)(396*scale),(int)(480*scale)};
        AdjustWindowRect(&r,WS_OVERLAPPEDWINDOW,FALSE);
        m->ptMinTrackSize.x=r.right-r.left; m->ptMinTrackSize.y=r.bottom-r.top;
        return 0;
    }
    case WM_SIZE:
        win_redraw();
        PostMessageW(wnd,WM_SHOWN,wp,0);
        return 0;
    case WM_SHOWWINDOW: case WM_ACTIVATE:
        PostMessageW(wnd,WM_SHOWN,0,0);
        break;
    case WM_SHOWN: app_shown(wp==SIZE_MINIMIZED); break;
    case WM_SETFOCUS:
        /* The input control takes the focus back when it is laid out. */
        if (placed) SetFocus(edit);
        A.dirty=1;
        break;
    case WM_SETTINGCHANGE: case WM_THEMECHANGED: case WM_SYSCOLORCHANGE: app_retint(); break;
    case WM_MOUSEMOVE: {
        TRACKMOUSEEVENT t={sizeof(t),TME_LEAVE,wnd,0};
        TrackMouseEvent(&t);
        app_moved(x,y);
        break;
    }
    case WM_MOUSELEAVE: app_moved(-1,-1); break;
    case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK: SetCapture(wnd); app_down(x,y); break;
    case WM_LBUTTONUP:
        app_up(x,y);
        if (GetCapture()==wnd) ReleaseCapture();
        break;
    case WM_CAPTURECHANGED: app_lost(); break;
    case WM_RBUTTONUP: app_context(x,y); break;
    case WM_MOUSEWHEEL: {
        POINT p={GET_X_LPARAM(lp),GET_Y_LPARAM(lp)};
        ScreenToClient(wnd,&p);
        app_wheel(units(p.x),units(p.y),-GET_WHEEL_DELTA_WPARAM(wp)*48/120.f);
        break;
    }
    case WM_SETCURSOR:
        if ((HWND)wp!=wnd || LOWORD(lp)!=HTCLIENT) return DefWindowProcW(wnd,msg,wp,lp);
        SetCursor(LoadCursor(NULL,A.hand?IDC_HAND:IDC_ARROW));
        return TRUE;
    case WM_KEYDOWN: case WM_SYSKEYDOWN:
        if (!app_key((int)wp,GetKeyState(VK_SHIFT)<0)) { app_settle(); return DefWindowProcW(wnd,msg,wp,lp); }
        break;
    case WM_COMMAND:
        if (LOWORD(wp)==EDIT_ID && HIWORD(wp)==EN_CHANGE) typed();
        break;
    case WM_CTLCOLOREDIT:
        SetTextColor((HDC)wp,gfx_color(T_INK,A.light));
        SetBkColor((HDC)wp,gfx_color(T_SURFACE,A.light));
        return (LRESULT)brush;
    case WM_TIMER: ring(); break;
    case WM_JOB: {
        Job job=*(Job*)lp;
        free((void*)lp);
        job.f(job.p);
        break;
    }
    case WM_REVEAL: app_reveal(); break;
    case WM_TRAY:
        if (lp==WM_LBUTTONUP || lp==NIN_BALLOONUSERCLICK) app_reveal();
        else if (lp==WM_RBUTTONUP || lp==WM_CONTEXTMENU) tray_menu();
        break;
    case WM_CLOSE: app_close(); break;
    case WM_ENDSESSION:
        if (wp) { remove_tray(); core_stop(); }
        return 0;
    case WM_DESTROY:
        remove_tray();
        PostQuitMessage(0);
        return 0;
    default: return DefWindowProcW(wnd,msg,wp,lp);
    }
    app_settle();
    return 0;
}

static int create(HINSTANCE module) {
    WNDCLASSEXW c={0};
    HDC dc=GetDC(NULL);
    scale=GetDeviceCaps(dc,LOGPIXELSX)/96.f;
    ReleaseDC(NULL,dc);
    gfx_scale(scale);
    app_icon=LoadIconW(module,MAKEINTRESOURCEW(1));
    c.cbSize=sizeof(c);
    c.lpfnWndProc=message;
    c.hInstance=module;
    c.hIcon=app_icon;
    c.lpszClassName=CLASS;
    c.style=CS_DBLCLKS;
    if (!RegisterClassExW(&c)) return 0;
    RECT area={0,0,800,600},r={0,0,(int)(468*scale),(int)(730*scale)};
    SystemParametersInfoW(SPI_GETWORKAREA,0,&area,0);
    AdjustWindowRect(&r,WS_OVERLAPPEDWINDOW,FALSE);
    int w=r.right-r.left,h=min(r.bottom-r.top,area.bottom-area.top);
    window=CreateWindowExW(0,CLASS,L"hahascale",WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,
        area.left+(area.right-area.left-w)/2,area.top+(area.bottom-area.top-h)/2,w,h,NULL,NULL,module,NULL);
    if (!window) return 0;
    edit=CreateWindowExW(0,L"EDIT",L"",WS_CHILD|ES_AUTOHSCROLL,0,0,10,10,window,(HMENU)EDIT_ID,module,NULL);
    if (!edit) return 0;
    edit_proc=(WNDPROC)SetWindowLongPtrW(edit,GWLP_WNDPROC,(LONG_PTR)edit_message);
    win_set_text("");
    return 1;
}
static DWORD WINAPI wait_for_second(void *event) {
    while (WaitForSingleObject(event,INFINITE)==WAIT_OBJECT_0) PostMessageW(window,WM_REVEAL,0,0);
    return 0;
}
static int failed(DWORD code) {
    WCHAR text[300];
    wsprintfW(text,english?L"Could not open hahascale. Repair the installation or extract the full package again.\nError code  0x%08X":
        L"无法打开 hahascale。请修复安装或重新完整解压程序包。\n错误码  0x%08X",code);
    MessageBoxW(NULL,text,L"hahascale",MB_ICONERROR);
    return 1;
}
int WINAPI wWinMain(HINSTANCE module,HINSTANCE before UNUSED,WCHAR *line,int show UNUSED) {
    if (wcsstr(line,L"--self-test")) return classic_selftest() && serve_selftest() && gfx_init()?0:10;
    int background=wcsstr(line,L"--background")!=NULL;
    A.demo=wcsstr(line,L"--preview")!=NULL;
    HANDLE only=NULL,event=NULL;
    if (!A.demo) {
        /* Open to a copy with fewer rights, so that it can show this one. */
        SECURITY_DESCRIPTOR all;
        SECURITY_ATTRIBUTES open={sizeof(open),&all,FALSE};
        InitializeSecurityDescriptor(&all,SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&all,TRUE,NULL,FALSE);
        only=CreateMutexW(&open,FALSE,ONLY);
        int second=GetLastError()==ERROR_ALREADY_EXISTS;
        for (int i=0;i<100 && second && wcsstr(line,L"--restart");i++) {
            CloseHandle(only);
            Sleep(200);
            only=CreateMutexW(&open,FALSE,ONLY);
            second=GetLastError()==ERROR_ALREADY_EXISTS;
        }
        event=CreateEventW(&open,FALSE,FALSE,SHOW);
        if (!only || !event) return failed(GetLastError());
        if (second) {
            if (!background) { AllowSetForegroundWindow(ASFW_ANY); SetEvent(event); }
            return 0;
        }
    }
    A.background=1;
    WSADATA wsa;
    if (!gfx_init()) return failed(E_FAIL);
    if (WSAStartup(MAKEWORD(2,2),&wsa) || !wire_init()) return failed(E_UNEXPECTED);
    app_init();
    wire_language(english);
    if (!create(module)) return failed(GetLastError());
    win_colors();
    taskbar=RegisterWindowMessageW(L"TaskbarCreated");
    if (A.demo) { A.frozen=1; SetWindowTextW(window,L(L"hahascale · 离线预览",L"hahascale · Offline preview")); }
    else {
        CloseHandle(CreateThread(NULL,0,wait_for_second,event,0,NULL));
        update_tray();
        add_tray();
        core_start();
        console_listen();
    }
    arm();
    app_settle();
    if (!background || !tray) win_show();
    MSG m;
    while (GetMessageW(&m,NULL,0,0)>0) {
        if (m.hwnd==edit && m.message==WM_KEYDOWN &&
            (m.wParam==VK_TAB || m.wParam==VK_RETURN || m.wParam==VK_ESCAPE || m.wParam==VK_F5)) {
            app_key((int)m.wParam,GetKeyState(VK_SHIFT)<0);
            app_settle();
            continue;
        }
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    core_stop();
    gfx_free();
    CloseHandle(only);
    ExitProcess(0);
}
