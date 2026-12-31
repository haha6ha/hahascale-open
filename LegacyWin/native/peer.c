/* Text and small files between two devices of one account, see transfer.rs.
 * The content is sealed with a code that the server never gets, see
 * Native/src/pair.rs. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mbedtls/base64.h>
#include <mbedtls/gcm.h>
#include <mbedtls/sha256.h>
#include "app.h"
#include "core.h"
#include "peer.h"
#include "wg.h"

#define MAX_FILE 1048576
#define OVERHEAD 32
#define HISTORY 16384
enum { TEXT=1, NAME=2, FILE_DATA=3 };
static const char letters[]="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

int pair_new(Pair *p,const char *typed,int host) {
    unsigned char hash[32],raw[16];
    char all[64];
    int n=0;
    memset(p,0,sizeof(*p));
    p->host=host;
    if (host) {
        if (!wg_random(raw,16)) return 0;
        for (;n<16;n++) p->code[n]=letters[raw[n]&31];
    } else for (const char *c=typed;*c;c++) {
        char u=*c>='a' && *c<='z'?*c-32:*c;
        if (u==' ' || u=='-') continue;
        if (n==16 || !strchr(letters,u)) return 0;
        p->code[n++]=u;
    }
    if (n!=16) return 0;
    snprintf(all,sizeof(all),"hahascale pair room v1\n%s",p->code);
    mbedtls_sha256((unsigned char*)all,strlen(all),hash,0);
    for (int i=0;i<6;i++) sprintf(p->room+2*i,"%02x",hash[i]);
    snprintf(all,sizeof(all),"hahascale pair key v1\n%s",p->code);
    mbedtls_sha256((unsigned char*)all,strlen(all),p->secret,0);
    SecureZeroMemory(all,sizeof(all));
    return 1;
}
/* nonce, then number and data encrypted. `out` has size+OVERHEAD bytes. */
int pair_seal(const Pair *p,int kind,unsigned number,const unsigned char nonce[12],const void *data,int size,unsigned char *out) {
    unsigned char about[2]={p->host,kind},*plain=malloc(size+4);
    mbedtls_gcm_context gcm;
    if (!plain) return 0;
    plain[0]=number>>24; plain[1]=number>>16; plain[2]=number>>8; plain[3]=number;
    memcpy(plain+4,data,size);
    memcpy(out,nonce,12);
    mbedtls_gcm_init(&gcm);
    int ok=!mbedtls_gcm_setkey(&gcm,MBEDTLS_CIPHER_ID_AES,p->secret,256) &&
           !mbedtls_gcm_crypt_and_tag(&gcm,MBEDTLS_GCM_ENCRYPT,size+4,out,12,about,2,plain,out+12,16,out+16+size);
    mbedtls_gcm_free(&gcm);
    free(plain);
    return ok;
}
/* The content, with a zero after it, or NULL. */
char *pair_open(const Pair *p,int kind,const unsigned char *sealed,int size,unsigned *number,int *length) {
    unsigned char about[2]={!p->host,kind},*plain;
    mbedtls_gcm_context gcm;
    int n=size-OVERHEAD;
    if (n<0 || !(plain=malloc(n+5))) return NULL;
    mbedtls_gcm_init(&gcm);
    int ok=!mbedtls_gcm_setkey(&gcm,MBEDTLS_CIPHER_ID_AES,p->secret,256) &&
           !mbedtls_gcm_auth_decrypt(&gcm,n+4,sealed,12,about,2,sealed+size-16,16,sealed+12,plain);
    mbedtls_gcm_free(&gcm);
    if (!ok) { free(plain); return NULL; }
    *number=(unsigned)plain[0]<<24|plain[1]<<16|plain[2]<<8|plain[3];
    *length=n;
    memmove(plain,plain+4,n);
    plain[n]=0;
    return (char*)plain;
}
static cJSON *sealed_json(const Pair *p,int kind,unsigned number,const void *data,int size) {
    unsigned char nonce[12],*raw=malloc(size+OVERHEAD);
    size_t room=(size+OVERHEAD+2)/3*4+1,n;
    char *text=malloc(room);
    cJSON *v=NULL;
    if (raw && text && wg_random(nonce,12) && pair_seal(p,kind,number,nonce,data,size,raw) &&
        !mbedtls_base64_encode((unsigned char*)text,room,&n,raw,size+OVERHEAD)) v=cJSON_CreateString(text);
    free(raw); free(text);
    return v;
}
static char *opened(const Pair *p,int kind,const char *text,unsigned *number,int *length) {
    size_t n=0,size=strlen(text);
    unsigned char *raw=malloc(size+1);
    char *out=NULL;
    if (raw && size && !mbedtls_base64_decode(raw,size,&n,(const unsigned char*)text,size)) out=pair_open(p,kind,raw,n,number,length);
    free(raw);
    return out;
}

/* ---- checks ---- */

static WCHAR *wide_text(const char *s,int *units) {
    int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s,-1,NULL,0);
    WCHAR *w=mem(max(n,1)*sizeof(WCHAR));
    if (n) MultiByteToWideChar(CP_UTF8,0,s,-1,w,n);
    *units=n-1;
    return w;
}
/* No control and no invisible characters. */
static int printable(const WCHAR *w) {
    for (;*w;w++) {
        WCHAR c=*w;
        if (c<32 || (c>=127 && c<160) || c==0xad || (c>=0x600 && c<=0x605) || c==0x61c || c==0x6dd || c==0x70f || c==0x890 || c==0x891 ||
            c==0x8e2 || c==0x180e || (c>=0x200b && c<=0x200f) || (c>=0x2028 && c<=0x202e) || (c>=0x2060 && c<=0x2064) ||
            (c>=0x2066 && c<=0x206f) || c==0xfeff || (c>=0xfff9 && c<=0xfffb)) return 0;
        if (c>=0xd800 && c<0xdc00) {
            unsigned long u=0x10000+((c&0x3ff)<<10)+(w[1]&0x3ff);
            if (u==0x110bd || u==0x110cd || (u>=0x1bca0 && u<=0x1bca3) || (u>=0x1d173 && u<=0x1d17a) || (u>=0xe0001 && u<=0xe007f)) return 0;
        }
    }
    return 1;
}
static int valid_text(const char *s) {
    int n,seen=0;
    WCHAR *w=wide_text(s,&n);
    for (int i=0;i<n;i++) seen|=!iswspace(w[i]);
    return n>0 && n<=512 && seen && printable(w);
}
static int valid_name(const char *s) {
    static const WCHAR *reserved[]={L"con",L"prn",L"aux",L"nul"};
    int n,stem;
    WCHAR *w=wide_text(s,&n);
    if (!valid_text(s) || n>100 || iswspace(w[0]) || iswspace(w[n-1]) || w[0]=='.' || w[n-1]=='.' || wcspbrk(w,L"\"<>|:*?\\/")) return 0;
    stem=wcscspn(w,L".");
    while (stem && w[stem-1]==' ') stem--;
    for (int i=0;i<4;i++) if (stem==3 && !_wcsnicmp(w,reserved[i],3)) return 0;
    return !(stem==4 && (!_wcsnicmp(w,L"com",3) || !_wcsnicmp(w,L"lpt",3)) && wcschr(L"123456789\xb9\xb2\xb3",w[3]));
}
static int is_hex(const char *s,size_t n) { return strlen(s)==n && strspn(s,"0123456789abcdef")==n; }

/* ---- the pairing ---- */

static unsigned serial; /* late answers belong to an older one */
static cJSON *body_of(const char *action) {
    cJSON *b=cJSON_CreateObject();
    cJSON_AddStringToObject(b,"action",action);
    cJSON_AddStringToObject(b,"code",A.pair->room);
    cJSON_AddStringToObject(b,"key",A.pair->key);
    return b;
}
static void clear_pair(void) {
    if (A.pair) { SecureZeroMemory(A.pair,sizeof(Pair)); free(A.pair); A.pair=NULL; }
    serial++;
    cancel(AT_PAIR);
    stop_editing();
    put("pair-code",""); put("pair-text",""); put("pair-history","");
    A.dirty=1;
}
static void closed(Reply *r,int here UNUSED,const char *s UNUSED,int n) {
    if (n && !r->ok && !r->expired && page_is("transfer") && !A.pair)
        say(L("已在本机断开，服务器未确认清除。配对将在到期后失效。","Disconnected locally. Server cleanup unconfirmed. Pairing will expire."));
}
void end_pair(int tell) {
    if (A.pair) api_call("peer",body_of("close"),closed,NULL,tell);
    clear_pair();
}
static void pair_failed(Reply *r,int polling) {
    int over=r->expired;
    char *why=_strdup(r->error);
    if (polling || over) end_pair(0);
    if (over) session_over(); else say(why);
    free(why);
}
static const char *odd(void) { return L("控制端响应无效，请核对服务地址与版本。","Invalid server response. Check the address and server version."); }
static void pair_line(const char *who,const char *said) {
    char *all=fmt("%s%s%s\n",typed_text("pair-history"),who,said);
    while (MultiByteToWideChar(CP_UTF8,0,all,-1,NULL,0)-1>HISTORY) all=strchr(all,'\n')+1;
    put("pair-history",all);
    view_scroll("pair-history",1e9f); /* limited to the end by the view */
}
static void poll_pair(void);
static void next_poll(void) { after(AT_PAIR,2000,poll_pair); }
/* The checked parts of one poll: messages, the peer's presence, a file. */
static int read_poll(const cJSON *r) {
    Pair *p=A.pair;
    const cJSON *joined=cJSON_GetObjectItemCaseSensitive(r,"joined"),*rows=cJSON_GetObjectItemCaseSensitive(r,"messages"),
                *f=cJSON_GetObjectItemCaseSensitive(r,"file"),*m;
    if (!cJSON_IsBool(joined) || !cJSON_IsArray(rows) || cJSON_GetArraySize(rows)>16) return 0;
    if (!cJSON_IsTrue(joined) && (p->joined || cJSON_GetArraySize(rows) || (f && !cJSON_IsNull(f)))) return 0;
    cJSON_ArrayForEach(m,rows) {
        unsigned number;
        int length;
        char *said=opened(p,TEXT,jstr(m,"message"),&number,&length);
        int good=said && (int)strlen(said)==length && number>p->heard[0] && jint(m,"id")==p->ack+1 && valid_text(said);
        if (good) {
            p->heard[0]=number;
            p->ack++;
            pair_line(L("对方 · ","Peer · "),said);
        }
        free(said);
        if (!good) return 0;
    }
    p->joined=cJSON_IsTrue(joined);
    if (!f || cJSON_IsNull(f)) { p->file.size=0; return 1; }
    if (p->file.size && !strcmp(p->file.id,jstr(f,"id"))) return 1;
    unsigned number;
    int length,size=jint(f,"size")-OVERHEAD;
    char *name=opened(p,NAME,jstr(f,"name"),&number,&length);
    int good=name && (int)strlen(name)==length && number>p->heard[1] && is_hex(jstr(f,"id"),24) && valid_name(name) && size>=1 && size<=MAX_FILE;
    if (good) {
        p->heard[1]=number;
        lstrcpynA(p->file.id,jstr(f,"id"),sizeof(p->file.id));
        lstrcpynA(p->file.name,name,sizeof(p->file.name));
        p->file.size=size; p->file.number=number;
    }
    free(name);
    return good;
}
static void polled(Reply *r,int here UNUSED,const char *s UNUSED,int n) {
    if (!A.pair || n!=(int)serial) return;
    A.dirty=1;
    if (r->ok && !read_poll(r->data)) { r->ok=0; r->error=odd(); }
    if (r->ok) next_poll();
    else pair_failed(r,1);
}
static void poll_pair(void) {
    if (!A.pair) return;
    if (A.frozen) { next_poll(); return; }
    cJSON *b=body_of("poll");
    cJSON_AddNumberToObject(b,"ack",A.pair->ack);
    api_call("peer",b,polled,NULL,serial);
}
static void made(Reply *r,int here,const char *code,int n) {
    Pair p;
    if (here) { A.frozen=0; say(""); }
    if (!r->ok) {
        if (here && r->expired) session_over();
        else if (here) say(r->error);
        return;
    }
    if (!pair_new(&p,code,0)) return;
    p.host=n;
    if (strcmp(jstr(r->data,"code"),p.room) || !is_hex(jstr(r->data,"key"),48)) { if (here) say(odd()); return; }
    lstrcpynA(p.key,jstr(r->data,"key"),sizeof(p.key));
    clear_pair();
    A.pair=malloc(sizeof(Pair));
    if (!A.pair) return;
    *A.pair=p;
    SecureZeroMemory(&p,sizeof(p));
    if (here) next_poll();
    else end_pair(0);
}
/* n: join */
static DO(start_pair) {
    Pair p;
    if (A.pair || A.frozen || !A.session) return;
    if (!pair_new(&p,typed_text("pair-code"),!n)) {
        say(n?L("请输入 16 位配对码。","Enter the 16-character pairing code."):L("未能完成操作，请检查网络、文件和目录权限。","Could not complete the action. Check the network and file permissions."));
        return;
    }
    stop_editing();
    A.frozen=1;
    say(L("正在处理…","Working…"));
    cJSON *b=cJSON_CreateObject();
    cJSON_AddStringToObject(b,"action",n?"join":"create");
    cJSON_AddStringToObject(b,"mode","relay");
    cJSON_AddBoolToObject(b,"sealed",1);
    cJSON_AddStringToObject(b,"code",p.room);
    api_call("peer",b,made,p.code,!n);
    SecureZeroMemory(&p,sizeof(p));
}
static DO(stop_pair) { end_pair(1); }
/* One step of the pairing. */
static void exchange(cJSON *body,Done done,const char *s) {
    if (!A.pair || A.frozen) { cJSON_Delete(body); return; }
    A.frozen=1;
    say(L("正在处理…","Working…"));
    api_call("peer",body,done,s,serial);
}
/* False when the answer belongs to nothing or reports a failure. */
static int answered(Reply *r,int n) {
    if (!A.pair || n!=(int)serial) return 0;
    A.frozen=0;
    say("");
    if (!r->ok) { pair_failed(r,0); return 0; }
    return 1;
}
static void text_sent(Reply *r,int here UNUSED,const char *s,int n) {
    if (!answered(r,n)) return;
    pair_line(L("我 · ","Me · "),s);
    put("pair-text","");
}
static DO(send_text) {
    const char *said=typed_text("pair-text");
    if (!A.pair || A.frozen) return;
    if (!valid_text(said)) { say(L("请输入 1–512 个字符的单行文字。","Enter 1–512 characters on one line.")); return; }
    cJSON *b=body_of("send");
    cJSON_AddItemToObject(b,"message",sealed_json(A.pair,TEXT,++A.pair->sent,said,strlen(said)));
    exchange(b,text_sent,said);
}

/* ---- files ---- */

static struct { unsigned char *data; int size; char name[404]; WCHAR path[MAX_PATH]; unsigned serial; } chosen;
static void uploaded(Reply *r,int here UNUSED,const char *s UNUSED,int n) {
    if (answered(r,n)) say(L("已交给中继，等待对方保存或拒绝。","Sent to relay. Waiting for acceptance or rejection."));
}
static DO(upload_now) {
    if (!A.pair || !chosen.data) return;
    unsigned number=++A.pair->sent;
    cJSON *b=body_of("upload");
    cJSON_AddItemToObject(b,"name",sealed_json(A.pair,NAME,number,chosen.name,strlen(chosen.name)));
    cJSON_AddItemToObject(b,"data",sealed_json(A.pair,FILE_DATA,number,chosen.data,chosen.size));
    free(chosen.data);
    chosen.data=NULL;
    exchange(b,uploaded,NULL);
}
static const char *failed(void) { return L("未能完成操作，请检查网络、文件和目录权限。","Could not complete the action. Check the network and file permissions."); }
static void file_chosen(const WCHAR *path) {
    A.frozen=0; A.dirty=1;
    if (!path || !A.pair || chosen.serial!=serial || A.closing) return;
    const WCHAR *slash=wcsrchr(path,'\\');
    WideCharToMultiByte(CP_UTF8,0,slash?slash+1:path,-1,chosen.name,sizeof(chosen.name),NULL,NULL);
    if (!valid_name(chosen.name)) { say(L("请先将文件改用有效的短文件名。","Give the file a valid shorter name first.")); return; }
    LARGE_INTEGER size;
    DWORD got=0;
    HANDLE f=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    if (f==INVALID_HANDLE_VALUE || !GetFileSizeEx(f,&size)) {
        if (f!=INVALID_HANDLE_VALUE) CloseHandle(f);
        say(failed());
        return;
    }
    free(chosen.data);
    chosen.data=NULL;
    if (size.QuadPart<1 || size.QuadPart>MAX_FILE) {
        CloseHandle(f);
        say(L("请选择 1 字节至 1 MiB 的文件。","Choose a file between 1 byte and 1 MiB."));
        return;
    }
    chosen.size=size.LowPart;
    chosen.data=malloc(chosen.size);
    int ok=chosen.data && ReadFile(f,chosen.data,chosen.size,&got,NULL) && (int)got==chosen.size;
    CloseHandle(f);
    if (!ok) { free(chosen.data); chosen.data=NULL; say(failed()); return; }
    approve(fmt("%s%s%s%d%s",L("通过服务器中继发送 ","Send via server relay: "),chosen.name,L("（"," ("),chosen.size,L(" 字节）？"," bytes)?")),ACT0(upload_now));
}
static void pick(const char *save,const char *title,void (*done)(const WCHAR*)) {
    if (!A.pair || A.frozen) return;
    stop_editing();
    say("");
    A.frozen=1;
    chosen.serial=serial;
    win_pick(save,title,done);
}
static DO(upload) { pick(NULL,NATIVE("选择要通过中继发送的文件","Choose a file to send via relay"),file_chosen); }
static cJSON *file_body(const char *action,const char *id) {
    cJSON *b=body_of(action);
    cJSON_AddStringToObject(b,"id",id);
    return b;
}
static void declined(Reply *r,int here UNUSED,const char *s UNUSED,int n) {
    if (!answered(r,n)) return;
    A.pair->file.size=0;
    say(L("已拒绝文件。","File declined."));
}
static DO(decline) { if (A.pair && A.pair->file.size) exchange(file_body("discard",s),declined,NULL); }
static void discarded(Reply *r,int here UNUSED,const char *s UNUSED,int n) {
    if (!A.pair || n!=(int)serial) return;
    A.frozen=0;
    if (r->ok) A.pair->file.size=0;
    say(r->ok?L("已保存到所选位置。请在打开前核实文件来源和类型。","File saved. Check its source and type before opening."):
        L("文件已保存，服务器未确认清除。请核实本机文件后拒绝重复接收。","File saved. Server cleanup unconfirmed. Verify your copy and decline duplicates."));
}
static void downloaded(Reply *r,int here UNUSED,const char *id,int n) {
    unsigned number;
    int length;
    DWORD put_=0;
    if (!answered(r,n)) return;
    if (strcmp(A.pair->file.id,id) || !A.pair->file.size) { say(L("待接收文件已变化，请重新操作。","Incoming file changed. Try again.")); return; }
    char *data=opened(A.pair,FILE_DATA,jstr(r->data,"data"),&number,&length);
    if (!data || strcmp(jstr(r->data,"id"),id) || number!=A.pair->file.number || length!=A.pair->file.size) { free(data); say(odd()); return; }
    HANDLE f=CreateFileW(chosen.path,GENERIC_WRITE,0,NULL,CREATE_NEW,0,NULL);
    int ok=f!=INVALID_HANDLE_VALUE && WriteFile(f,data,length,&put_,NULL) && (int)put_==length;
    if (f!=INVALID_HANDLE_VALUE) CloseHandle(f);
    free(data);
    if (!ok) { say(failed()); return; }
    exchange(file_body("discard",id),discarded,NULL);
}
static void place_chosen(const WCHAR *path) {
    A.frozen=0; A.dirty=1;
    if (!path || !A.pair || chosen.serial!=serial || A.closing || !A.pair->file.size) return;
    if (wcschr(path+min(2,lstrlenW(path)),':') || lstrlenW(path)>=MAX_PATH || GetFileAttributesW(path)!=INVALID_FILE_ATTRIBUTES) {
        say(L("请使用尚不存在的新文件名。","Choose a filename that does not exist."));
        return;
    }
    lstrcpynW(chosen.path,path,MAX_PATH);
    exchange(file_body("download",A.pair->file.id),downloaded,A.pair->file.id);
}
static DO(save_file) {
    /* The sender must not choose an executable extension or a directory. */
    if (A.pair) pick(fmt("%s.download",A.pair->file.name),NATIVE("保存到新文件，不覆盖已有文件","Save as a new file without overwriting"),place_chosen);
}

/* ---- the page ---- */

static DO(leave_transfer) {
    end_pair(0);
    if (!strcmp(A.transferFrom,"shares")) share_list(NULL,A.incoming);
    else open_account(NULL,0);
}
DO(open_transfer) {
    if (!A.session || A.demo || A.working || A.closing) { say(L("请先登录用户账号。","Sign in to your user account first.")); return; }
    if (!page_is("transfer")) A.transferFrom=page_is("shares")?"shares":"account";
    sheet("transfer",L("设备互传","Transfers"),leave_transfer,NULL,transfer_page);
}
static DO(copy_act) { copy_text(s); }
Node *transfer_page(void) {
    Pair *p=A.pair;
    Node *body=COL(top(group(COL(hint(fmt("%s   ·   %s",A.account,SITE)),
        top(hint(L("文字和文件端到端加密，服务器只负责转发，不能读取。配对码只告诉自己的设备。",
                   "Messages and files are end-to-end encrypted. The server relays them but cannot read them. Keep the pairing code to yourself.")),8))),8));
    const char *code=p?fmt("%.4s-%.4s-%.4s-%.4s",p->code,p->code+4,p->code+8,p->code+12):"";
    Node *card=COL(bold(text(!p?L("登录同一账号的两台设备可以配对","Pair two devices signed in to the same account"):
                             p->joined?L("已配对 · 服务器中继","Paired · Server relay"):fmt("%s%s",L("等待加入 · 配对码 ","Waiting · Code "),code),16,T_INK)));
    if (!p) {
        const char *name=L("或输入另一台设备的配对码","Or enter a code from your other device");
        Node *join=top(button(L("加入配对","Pair"),ACT(start_pair,NULL,1)),12);
        join->enter=1;
        add(card,margin(hint(L("配对码 2 分钟有效，加入后可用 10 分钟。安卓端请勾选中继。",
                               "Codes last 2 minutes. Sessions last 10 minutes. Select the relay on Android.")),0,8,0,12));
        add(card,primary(L("生成配对码","Create code"),ACT(start_pair,NULL,0)));
        add(card,label(name));
        add(card,field("pair-code",name,"",24,0));
        add(card,join);
        return add(body,group(card));
    }
    if (p->joined) {
        const char *name=L("单行文字 · 最多 512 个字符","Single line · Up to 512 characters");
        Node *history=scroll("pair-history",text(typed_text("pair-history"),14,T_INK));
        history->grow=0; history->height=124;
        add(card,top(pad(look(LAYERS(history),T_BG,T_STROKE,12),12,12),12));
        Node *send=top(primary(L("发送文字","Send text"),ACT0(send_text)),12);
        send->enter=1;
        add(card,label(name));
        add(card,field("pair-text",name,"",512,0));
        add(card,send);
        add(card,top(button(L("发送文件 · 最多 1 MiB","Send file · Up to 1 MiB"),ACT0(upload)),8));
    } else add(card,top(button(L("复制配对码","Copy code"),ACT(copy_act,code,0)),12));
    if (p->file.size) {
        Node *two[2]={primary(L("另存为","Save as"),ACT0(save_file)),button(L("拒绝文件","Decline"),ACT(decline,p->file.id,0))};
        add(card,margin(text(fmt("%s%s    %d%s",L("待接收文件    ","Incoming file    "),p->file.name,p->file.size,L(" 字节"," bytes")),14,T_INK),0,14,0,8));
        add(card,even(2,two,8));
    }
    add(card,top(button(L("断开并清除","Disconnect and clear"),ACT0(stop_pair)),12));
    return add(body,group(card));
}
