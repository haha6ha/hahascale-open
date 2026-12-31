/* Same-account relay pairing. One network worker owns the HTTPS session
 * and room secret. Only a bounded copy of displayed data crosses to the UI. */
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <mbedtls/base64.h>
#include "classic.h"
#include "wire.h"
#include "transfer.h"

#define MAX_FILE 1048576
#define FIELD(obj,name) cJSON_GetObjectItemCaseSensitive(obj,name)
typedef struct {
    int action;
    WCHAR arg[513];
    char fileId[25];
    WCHAR fileName[101];
    int size;
} Command;
static struct {
    TransferView view;
    char key[49],code[13];
    int ack;
    DWORD last;
} room;
static volatile LONG gate;
static TransferView visible;
static Command pending;
static int active;
static void lock(void) { while (InterlockedCompareExchange(&gate,1,0)) Sleep(1); }
static void unlock(void) { InterlockedExchange(&gate,0); }
static void wipe(void *p,size_t n) { if (p) { SecureZeroMemory(p,n); free(p); } }
static void release_json(cJSON *json) {
    for (cJSON *item=json?json->child:NULL;item;item=item->next)
        if (cJSON_IsString(item)) SecureZeroMemory(item->valuestring,strlen(item->valuestring));
    cJSON_Delete(json);
}
static void reset(int online,int status) {
    unsigned gen=room.view.generation+1;
    SecureZeroMemory(&room,sizeof(room));
    room.view.generation=gen;
    room.view.online=online;
    room.view.status=status;
}
static void publish(void) {
    lock();
    visible=room.view;
    visible.busy=active || pending.action;
    unlock();
}
void transfer_view(TransferView *out) {
    lock(); *out=visible; unlock();
}
void transfer_offline(void) {
    reset(0,TR_OK);
    lock();
    SecureZeroMemory(&pending,sizeof(pending));
    visible=room.view;
    active=0;
    unlock();
}
void transfer_online(void) { reset(1,TR_OK); publish(); }

static int hex(const char *s,size_t n) {
    return s && strlen(s)==n && strspn(s,"0123456789abcdef")==n;
}
static const char *string_field(cJSON *o,const char *key) {
    const char *v=cJSON_GetStringValue(FIELD(o,key));
    return v?v:"";
}
static int valid_text(const WCHAR *s,int max) {
    int nonblank=0;
    if (!s || !*s || wcslen(s)>(size_t)max) return 0;
    for (;*s;s++) {
        WCHAR c=*s;
        if (c<32 || (c>=127 && c<=159) || c==0xad || (c>=0x200b && c<=0x200f) ||
            (c>=0x2028 && c<=0x202e) || (c>=0x2060 && c<=0x206f) || c==0xfeff) return 0;
        if (c>=0xd800 && c<=0xdbff) {
            if (s[1]<0xdc00 || s[1]>0xdfff) return 0;
            ++s;
        } else if (c>=0xdc00 && c<=0xdfff) return 0;
        if (c!=' ' && c!=0x3000) nonblank=1;
    }
    return nonblank;
}
static int valid_name(const WCHAR *name,int max) {
    if (!valid_text(name,max) || wcspbrk(name,L"\\/:*?\"<>|") || name[0]=='.' || name[0]==' ') return 0;
    size_t n=wcslen(name);
    if (name[n-1]=='.' || name[n-1]==' ') return 0;
    WCHAR stem[9]={0};
    size_t k=wcscspn(name,L".");
    while (k && name[k-1]==' ') --k;
    if (k>=9) return 1;
    memcpy(stem,name,k*sizeof(WCHAR));
    CharUpperBuffW(stem,(DWORD)k);
    if (!wcscmp(stem,L"CON") || !wcscmp(stem,L"NUL") || !wcscmp(stem,L"PRN") ||
        !wcscmp(stem,L"AUX") || !wcscmp(stem,L"CONIN$") || !wcscmp(stem,L"CONOUT$")) return 0;
    return !(k==4 && (!wcsncmp(stem,L"COM",3) || !wcsncmp(stem,L"LPT",3)) &&
             wcschr(L"0123456789¹²³",stem[3]));
}
static const WCHAR *file_path(const WCHAR *path,int upload) {
    if (!path || wcslen(path)<4 || wcslen(path)>=MAX_PATH || path[1]!=':' || path[2]!='\\' ||
        !((path[0]>='A'&&path[0]<='Z')||(path[0]>='a'&&path[0]<='z'))) return NULL;
    WCHAR local[MAX_PATH];
    wcscpy(local,path); local[3]=0;
    UINT drive=GetDriveTypeW(local);
    if (drive!=DRIVE_FIXED && drive!=DRIVE_REMOVABLE && drive!=DRIVE_RAMDISK) return NULL;
    wcscpy(local,path);
    WCHAR *name=local+3,*slash;
    while ((slash=wcschr(name,L'\\'))!=NULL) {
        *slash=0;
        if (!valid_name(name,MAX_PATH)) return NULL;
        DWORD attr=GetFileAttributesW(local);
        if ((attr&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))!=FILE_ATTRIBUTE_DIRECTORY) return NULL;
        *slash=L'\\';
        name=slash+1;
    }
    if (!valid_name(name,upload?100:MAX_PATH)) return NULL;
    if (upload) {
        DWORD attr=GetFileAttributesW(local);
        if (attr&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_DEVICE)) return NULL;
    }
    return path+(name-local);
}
static int from_utf8(const char *value,WCHAR *dst,int size) {
    return MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,value,-1,dst,size)>0 && valid_text(dst,size-1);
}
static int set_text(cJSON *o,const char *field,const WCHAR *s) {
    char utf8[2049];
    return o && WideCharToMultiByte(CP_UTF8,0,s,-1,utf8,sizeof(utf8),NULL,NULL)>0 &&
        cJSON_AddStringToObject(o,field,utf8);
}
static void append(const WCHAR *s,int sent) {
    TransferView *v=&room.view;
    if (v->count==TR_LINES) {
        memmove(v->messages,v->messages+1,(TR_LINES-1)*sizeof(v->messages[0]));
        memmove(v->outgoing,v->outgoing+1,(TR_LINES-1)*sizeof(int));
        v->count--;
    }
    wcscpy(v->messages[v->count],s);
    v->outgoing[v->count++]=sent;
}
int transfer_request(const TransferView *v,int action,const WCHAR *arg) {
    if (!v || action<TR_CREATE || action>TR_CLOSE) return 0;
    int needsFile=action==TR_SAVE || action==TR_DISCARD;
    if ((action==TR_JOIN && (!arg || wcslen(arg)!=12 || wcsspn(arg,L"abcdefABCDEF0123456789")!=12)) ||
        (action==TR_SEND && !valid_text(arg,512)) ||
        ((action==TR_SAVE || action==TR_UPLOAD) && (!arg || !*arg || wcslen(arg)>=MAX_PATH))) return 0;
    lock();
    int ok=visible.online && v->generation==visible.generation &&
        (action==TR_CLOSE || (!active && !pending.action &&
        (action<=TR_JOIN ? !visible.code[0] : visible.joined)));
    if (needsFile && (!visible.fileId[0] || strcmp(visible.fileId,v->fileId) ||
        visible.fileSize!=v->fileSize || wcscmp(visible.fileName,v->fileName))) ok=0;
    if (ok) {
        SecureZeroMemory(&pending,sizeof(pending));
        pending.action=action;
        if (arg && action!=TR_CLOSE && action!=TR_CREATE && action!=TR_DISCARD) wcscpy(pending.arg,arg);
        if (action==TR_JOIN) CharLowerBuffW(pending.arg,12);
        if (needsFile) {
            memcpy(pending.fileId,v->fileId,sizeof(pending.fileId));
            wcscpy(pending.fileName,v->fileName);
            pending.size=v->fileSize;
        }
        visible.busy=1;
    }
    unlock();
    return ok;
}

static cJSON *request(const char *action,int pairing) {
    cJSON *obj=cJSON_CreateObject();
    if (obj && cJSON_AddStringToObject(obj,"action",action) &&
        (pairing ? cJSON_AddStringToObject(obj,"mode","relay")!=NULL :
        (room.code[0] && cJSON_AddStringToObject(obj,"code",room.code) && cJSON_AddStringToObject(obj,"key",room.key)))) return obj;
    release_json(obj);
    return NULL;
}
static int expired;
static cJSON *exchange(cJSON *obj) {
    char *payload=obj ? cJSON_PrintUnformatted(obj) : NULL;
    release_json(obj);
    if (!payload) return NULL;
    cJSON *response=wire_api("peer",payload);
    wipe(payload,strlen(payload));
    if (!response && wire_error()==HS_ERROR_LOGIN) expired=1;
    return response;
}
static int acknowledged(cJSON *obj) {
    cJSON *response=exchange(obj);
    int ok=cJSON_IsTrue(FIELD(response,"ok"));
    release_json(response);
    return ok;
}
static int create_pair(Command *c) {
    int join=c->action==TR_JOIN;
    cJSON *req=request(join?"join":"create",1);
    if (!req || (join && !set_text(req,"code",c->arg))) {release_json(req);return TR_INVALID;}
    cJSON *resp=exchange(req);
    const char *code=string_field(resp,"code"),*key=string_field(resp,"key");
    WCHAR input[13];
    int ok=hex(code,12) && hex(key,48) && from_utf8(code,input,13) && (!join || !wcscmp(c->arg,input));
    if (ok) {
        reset(1,TR_OK);
        memcpy(room.code,code,13); memcpy(room.key,key,49);
        wcscpy(room.view.code,input);
        room.view.joined=join;
    }
    release_json(resp);
    return ok?TR_OK:TR_NETWORK;
}
static void clear_file(void) {
    room.view.fileName[0]=0;
    room.view.fileId[0]=0;
    room.view.fileSize=0;
}
static int poll_room(void) {
    cJSON *req=request("poll",0);
    if (!req || !cJSON_AddNumberToObject(req,"ack",room.ack)) { release_json(req); return 0; }
    cJSON *resp=exchange(req);
    cJSON *joined=FIELD(resp,"joined"),*list=FIELD(resp,"messages"),*file=FIELD(resp,"file"),*m;
    int ok=0;
    WCHAR line[513];
    if (!cJSON_IsBool(joined) || !cJSON_IsArray(list) || cJSON_GetArraySize(list)>16 ||
        (!cJSON_IsTrue(joined) && (room.view.joined || cJSON_GetArraySize(list) || (file&&!cJSON_IsNull(file))))) goto done;
    cJSON_ArrayForEach(m,list) {
        if (room.ack>=1000000 || cJSON_GetNumberValue(FIELD(m,"id"))!=room.ack+1 ||
            !from_utf8(string_field(m,"message"),line,513)) goto done;
        ++room.ack;
        append(line,0);
    }
    clear_file();
    if (file && !cJSON_IsNull(file)) {
        const char *id=string_field(file,"id");
        double size=cJSON_GetNumberValue(FIELD(file,"size"));
        if (!hex(id,24) || !(size>=1 && size<=MAX_FILE) || (int)size!=size ||
            !from_utf8(string_field(file,"name"),room.view.fileName,101) ||
            !valid_name(room.view.fileName,100)) goto done;
        memcpy(room.view.fileId,id,25);
        room.view.fileSize=(int)size;
    }
    room.view.joined=cJSON_IsTrue(joined);
    ok=1;
done:
    SecureZeroMemory(line,sizeof(line));
    release_json(resp);
    return ok;
}
static int upload(const WCHAR *path) {
    const WCHAR *name=file_path(path,1);
    if (!name) return TR_FILE;
    HANDLE f=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if (f==INVALID_HANDLE_VALUE) return TR_FILE;
    BY_HANDLE_FILE_INFORMATION info;
    DWORD n=0;
    BYTE *bytes=NULL;
    if (GetFileType(f)==FILE_TYPE_DISK && GetFileInformationByHandle(f,&info) &&
        !(info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_DEVICE)) &&
        !info.nFileSizeHigh && info.nFileSizeLow && info.nFileSizeLow<=MAX_FILE) {
        n=info.nFileSizeLow;
        bytes=malloc(n);
    }
    DWORD got=0;
    int ok=bytes && ReadFile(f,bytes,n,&got,NULL) && got==n;
    CloseHandle(f);
    if (!ok) { wipe(bytes,n);return TR_FILE; }
    size_t cap=4*((n+2)/3)+1,length=0;
    BYTE *data=malloc(cap);
    cJSON *req=request("upload",0);
    ok=data && !mbedtls_base64_encode(data,cap,&length,bytes,n) && length+1==cap &&
        set_text(req,"name",name) && cJSON_AddStringToObject(req,"data",(char*)data);
    wipe(data,cap); wipe(bytes,n);
    if (!ok) {release_json(req);return TR_FILE;}
    return acknowledged(req)?TR_SENT:TR_NETWORK;
}
static int download(const Command *c) {
    if (!file_path(c->arg,0) || GetFileAttributesW(c->arg)!=INVALID_FILE_ATTRIBUTES) return TR_FILE;
    cJSON *req=request("download",0);
    if (!req || !cJSON_AddStringToObject(req,"id",c->fileId)) {release_json(req);return TR_FILE;}
    cJSON *resp=exchange(req);
    if (!resp) return TR_NETWORK;
    const char *data=string_field(resp,"data");
    size_t length=strlen(data),n=0,bytes=(size_t)c->size,encoded=0;
    WCHAR name[101];
    int status=TR_FILE;
    BYTE *buf=NULL,*copy=NULL;
    if (bytes<1 || bytes>MAX_FILE || length!=4*((bytes+2)/3) ||
        cJSON_GetNumberValue(FIELD(resp,"size"))!=c->size || strcmp(string_field(resp,"id"),c->fileId) ||
        !from_utf8(string_field(resp,"name"),name,101) || wcscmp(name,c->fileName)) goto done;
    buf=malloc(bytes);copy=malloc(length+1);
    if (!buf || !copy || mbedtls_base64_decode(buf,bytes,&n,(const BYTE*)data,length) || n!=bytes ||
        mbedtls_base64_encode(copy,length+1,&encoded,buf,n) || encoded!=length || memcmp(copy,data,length)) goto done;
    lock();
    int cancel=pending.action==TR_CLOSE;
    unlock();
    if (cancel || classic_cancelled() || !file_path(c->arg,0)) goto done;
    HANDLE f=CreateFileW(c->arg,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
    if (f!=INVALID_HANDLE_VALUE) {
        DWORD wrote=0;
        int saved=WriteFile(f,buf,(DWORD)n,&wrote,NULL) && wrote==n && FlushFileBuffers(f);
        if (CloseHandle(f) && saved) status=TR_SAVED;
    }
done:
    wipe(copy,length+1); wipe(buf,bytes);
    release_json(resp);
    return status;
}

static int operate(Command *c) {
    if (c->action==TR_CLOSE) {
        if (*room.code) acknowledged(request("close",0));
        reset(1,TR_OK);
        return TR_OK;
    }
    if (c->action==TR_CREATE || c->action==TR_JOIN) return create_pair(c);
    if (!room.view.joined) return TR_ENDED;
    if (c->action==TR_SEND) {
        cJSON *req=request("send",0);
        if (!set_text(req,"message",c->arg)) {release_json(req);return TR_INVALID;}
        if (!acknowledged(req)) return TR_NETWORK;
        append(c->arg,1);return TR_SENT;
    }
    if (c->action==TR_UPLOAD) return upload(c->arg);
    if ((c->action!=TR_SAVE && c->action!=TR_DISCARD) || !room.view.fileId[0] ||
        strcmp(room.view.fileId,c->fileId) || wcscmp(room.view.fileName,c->fileName) ||
        room.view.fileSize!=c->size) return TR_INVALID;
    int ok=TR_DISCARDED;
    if (c->action==TR_SAVE) {
        ok=download(c);
        if (ok!=TR_SAVED) return ok;
    }
    cJSON *req=request("discard",0);
    if (!req || !cJSON_AddStringToObject(req,"id",c->fileId)) {
        release_json(req);
        return ok==TR_SAVED?TR_SAVED_PENDING:TR_NETWORK;
    }
    if (acknowledged(req)) clear_file();
    else return ok==TR_SAVED?TR_SAVED_PENDING:TR_NETWORK;
    return ok;
}

int transfer_tick(void) {
    Command cmd;
    lock();
    if (!pending.action && (!room.code[0] || GetTickCount()-room.last<1800)) {
        unlock();return HS_OK;
    }
    active=pending.action!=0;
    cmd=pending;
    SecureZeroMemory(&pending,sizeof(pending));
    unlock();
    expired=0;
    if (cmd.action) {
        room.view.status=operate(&cmd);
        SecureZeroMemory(&cmd,sizeof(cmd));
    } else {
        if (!poll_room()) reset(1,TR_ENDED);
        room.last=GetTickCount();
    }
    lock();
    if (!room.code[0] && pending.action && pending.action!=TR_CLOSE)
        SecureZeroMemory(&pending,sizeof(pending));
    active=0;
    visible=room.view;
    visible.busy=pending.action!=0;
    unlock();
    return expired ? HS_ERROR_LOGIN : HS_OK;
}
int transfer_selftest(void) {
    TransferView v;
    if (!valid_name(L"联机 01.zip",100) || valid_name(L"CON.txt",100) ||
        valid_name(L"..\\a",100) || valid_name(L"test:ads",100) || valid_name(L"COM¹",100) ||
        valid_name(L"file. ",100) || valid_name(L"abc\x202e.txt",100) ||
        valid_text(L"one\ntwo",512) || file_path(L"\\\\server\\share\\x",0)) return 0;
    transfer_online();
    transfer_view(&v);
    int ok=!transfer_request(&v,TR_SEND,L"before pairing") &&
        !transfer_request(&v,TR_JOIN,L"invalid") && transfer_request(&v,TR_CREATE,NULL) &&
        !transfer_request(&v,TR_CREATE,NULL) && transfer_request(&v,TR_CLOSE,NULL);
    transfer_offline();
    transfer_online();
    ok=ok && !transfer_request(&v,TR_CREATE,NULL);
    transfer_offline();
    return ok;
}
