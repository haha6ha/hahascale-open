/* See lock.h. The form of a record is described in Native/Serve/src/lock.rs. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lock.h"
#include "sign.h"
#include "store.h"
#include "wire.h"
#include "wg.h"
#include "mbedtls/sha256.h"

typedef unsigned char Byte;
enum { SIGNERS=16, OFFS=10, RECORD=8192, RECORDS=1000, BATCH=64, SECRETS=3, FILE_LIMIT=1<<22 };
typedef struct {
    int number,signer_count,off_count,open;
    char before[65],hash[65],by[65],signature[129],secret[65];
    char signers[SIGNERS][65],off[OFFS][65];
    int body; /* length without the signature */
} Record;
static struct {
    char account[25];
    Byte secret[32];
    char key[65];
    cJSON *texts,*devices; /* of the server; "passed" is ours */
    Record last;
    int known;
} now;

static const char *str(const cJSON *o,const char *k) {
    const char *s=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o,k));
    return s?s:"";
}
static int hex(const char *s,int n) { return (int)strlen(s)==n && (int)strspn(s,"0123456789abcdef")==n; }
static void to_hex(char *out,const Byte *p,int n) { for (int i=0;i<n;i++) sprintf(out+2*i,"%02x",p[i]); }
static void from_hex(Byte *out,const char *s,int n) {
    for (int i=0;i<n;i++) { char two[3]={s[2*i],s[2*i+1],0}; out[i]=(Byte)strtoul(two,NULL,16); }
}
static void sha(char out[65],const void *p,int n) {
    Byte raw[32];
    mbedtls_sha256(p,n,raw,0);
    to_hex(out,raw,32);
}
static int valid(const char *text,int n,const char *by,const char *signature) {
    Byte key[32],sig[64];
    if (!hex(by,64) || !hex(signature,128)) return 0;
    from_hex(key,by,32); from_hex(sig,signature,64);
    return sign_check(sig,text,n,key);
}
static int listed(const char (*list)[65],int count,const char *key) {
    for (int i=0;i<count;i++) if (!strcmp(list[i],key)) return 1;
    return 0;
}
static int device_text(char out[128],const char *id,const char *key) {
    return snprintf(out,128,"hahascale lock device\n%s\n%s\n",id,key);
}

static int record_read(Record *r,const char *text) {
    static const char head[]="hahascale lock 1\n";
    int n=(int)strlen(text),signed_=0;
    char line[256],number[8];
    memset(r,0,sizeof(*r));
    if (n>RECORD || n<(int)sizeof(head) || text[n-1]!='\n' || strncmp(text,head,sizeof(head)-1)) return 0;
    for (const char *p=text;*p;p++) if (*p!='\n' && (*p<' ' || *p>'~')) return 0;
    const char *p=text+sizeof(head)-1;
    for (int i=0;*p;i++) {
        int length=(int)strcspn(p,"\n");
        if (length>=(int)sizeof(line) || signed_) return 0;
        memcpy(line,p,length); line[length]=0;
        if (i==0) {
            r->number=length<4?atoi(line):-1;
            snprintf(number,sizeof(number),"%d",r->number);
            if (r->number<0 || strcmp(number,line)) return 0;
        } else if (i==1) {
            if (length>64) return 0;
            strcpy(r->before,line);
        } else {
            char *value=strchr(line,' ');
            if (!value) return 0;
            *value++=0;
            if (!strcmp(line,"by")) {
                char *signature=strchr(value,' ');
                if (!signature) return 0;
                *signature++=0;
                if (strlen(value)>64 || strlen(signature)>128) return 0;
                strcpy(r->by,value); strcpy(r->signature,signature);
                signed_=1; r->body=(int)(p-text);
            } else if (!hex(value,64)) return 0;
            else if (!strcmp(line,"signer") && r->signer_count<SIGNERS) strcpy(r->signers[r->signer_count++],value);
            else if (!strcmp(line,"off") && r->off_count<OFFS) strcpy(r->off[r->off_count++],value);
            else if (!strcmp(line,"open") && !r->open) { r->open=1; strcpy(r->secret,value); }
            else return 0;
        }
        p+=length+1;
    }
    if (!signed_) r->body=n;
    sha(r->hash,text,r->body);
    return r->before[0] && (r->open || r->signer_count);
}
static int opens(const Record *last,const char *secret) {
    Byte raw[32];
    char hash[65];
    if (!hex(secret,64)) return 0;
    from_hex(raw,secret,32); sha(hash,raw,32);
    return listed((const char(*)[65])last->off,last->off_count,hash);
}
static int follows(const Record *r,const char *text,const Record *last) {
    if (r->number!=(last?last->number+1:0) || strcmp(r->before,last?last->hash:"-")) return 0;
    const Record *locked=last && !last->open?last:NULL;
    if (r->open) return locked && opens(locked,r->secret) && !r->signer_count && !r->off_count;
    if (!locked) locked=r;
    return listed((const char(*)[65])locked->signers,locked->signer_count,r->by) && valid(text,r->body,r->by,r->signature);
}
static int record_write(char out[RECORD],const Record *last,const char (*signers)[65],int signer_count,const char (*off)[65],int off_count) {
    Byte sig[64];
    char text[129];
    int n=snprintf(out,RECORD,"hahascale lock 1\n%d\n%s\n",last?last->number+1:0,last?last->hash:"-");
    for (int i=0;i<signer_count;i++) n+=snprintf(out+n,RECORD-n,"signer %s\n",signers[i]);
    for (int i=0;i<off_count;i++) n+=snprintf(out+n,RECORD-n,"off %s\n",off[i]);
    if (!sign_make(sig,out,n,now.secret)) return 0;
    to_hex(text,sig,64);
    snprintf(out+n,RECORD-n,"by %s %s\n",now.key,text);
    return 1;
}

int lock_on(void) { return now.known && !now.last.open; }
static int signs(void) { return lock_on() && listed((const char(*)[65])now.last.signers,now.last.signer_count,now.key); }
/* All of it or nothing. The saved file has the same form as the answer. */
static int learn(const cJSON *reply) {
    const cJSON *texts=cJSON_GetObjectItemCaseSensitive(reply,"records"),*rows=cJSON_GetObjectItemCaseSensitive(reply,"devices"),*t,*d;
    Record last=now.last,next;
    int i=0,known=now.known,had=cJSON_GetArraySize(now.texts);
    if (!cJSON_IsArray(texts) || cJSON_GetArraySize(texts)>RECORDS || cJSON_GetArraySize(texts)<had) return 0;
    const cJSON *old=now.texts?now.texts->child:NULL;
    cJSON_ArrayForEach(t,texts) {
        const char *text=cJSON_GetStringValue(t);
        if (!text) return 0;
        if (i++<had) {
            if (strcmp(text,old->valuestring)) return 0;
            old=old->next;
            continue;
        }
        if (!record_read(&next,text) || !follows(&next,text,known?&last:NULL)) return 0;
        last=next; known=1;
    }
    cJSON *devices=cJSON_CreateArray(),*copy=cJSON_Duplicate(texts,1);
    if (!devices || !copy) { cJSON_Delete(devices); cJSON_Delete(copy); return 0; }
    int on=known && !last.open;
    i=0;
    cJSON_ArrayForEach(d,rows) {
        const char *id=str(d,"id"),*key=str(d,"key"),*by=str(d,"by");
        char text[128];
        if (!hex(id,24) || (*key && !hex(key,64)) || i++>=LOCK_DEVICES) continue;
        cJSON *row=cJSON_Duplicate(d,1);
        if (!row) continue;
        cJSON_DeleteItemFromObjectCaseSensitive(row,"passed");
        if (on && *key && listed((const char(*)[65])last.signers,last.signer_count,by) &&
            valid(text,device_text(text,id,key),by,str(d,"sig"))) cJSON_AddTrueToObject(row,"passed");
        cJSON_AddItemToArray(devices,row);
    }
    cJSON_Delete(now.texts); cJSON_Delete(now.devices);
    now.texts=copy; now.devices=devices; now.last=last; now.known=known;
    return 1;
}
static void vpn(WCHAR out[40],const char *ending) { wsprintfW(out,L"vpn\\%S.%S",now.account,ending); }
/* A request to the server whose answer is the whole lock. */
static int exchange(cJSON *body) {
    char *text=cJSON_PrintUnformatted(body);
    cJSON *reply=text?wire_api("tunnel/lock",text):NULL;
    int ok=reply && learn(reply);
    WCHAR name[40];
    cJSON_free(text); cJSON_Delete(reply);
    if (!ok) return 0;
    cJSON *all=cJSON_CreateObject();
    cJSON_AddItemReferenceToObject(all,"records",now.texts);
    cJSON_AddItemReferenceToObject(all,"devices",now.devices);
    text=cJSON_PrintUnformatted(all);
    vpn(name,"lock");
    ok=text && store_write(name,NULL,text,(int)strlen(text));
    cJSON_free(text); cJSON_Delete(all);
    return ok;
}
void lock_end(void) {
    cJSON_Delete(now.texts); cJSON_Delete(now.devices);
    SecureZeroMemory(&now,sizeof(now));
}
int lock_begin(const char *account) {
    WCHAR name[40];
    char text[65]={0};
    Byte key[32];
    lock_end();
    strcpy(now.account,account);
    vpn(name,"signer");
    int n=store_read(name,"hahascale|serve|v1",text,64);
    if (n!=64 || !hex(text,64)) {
        if (!wg_random(now.secret,32)) return 0;
        to_hex(text,now.secret,32);
        if (!store_write(name,"hahascale|serve|v1",text,64)) return 0;
    } else from_hex(now.secret,text,32);
    SecureZeroMemory(text,sizeof(text));
    if (!sign_public(key,now.secret)) return 0;
    to_hex(now.key,key,32);
    vpn(name,"lock");
    char *saved=malloc(FILE_LIMIT+1);
    if (!saved) return 0;
    n=store_read(name,NULL,saved,FILE_LIMIT);
    int ok=!n;
    if (n>0) {
        saved[n]=0;
        cJSON *j=cJSON_Parse(saved);
        ok=j && learn(j);
        cJSON_Delete(j);
    }
    free(saved);
    return ok;
}
static cJSON *begin_body(const char *self) {
    cJSON *body=cJSON_CreateObject();
    cJSON_AddStringToObject(body,"deviceId",self);
    return body;
}
int lock_refresh(const char *self) {
    cJSON *body=begin_body(self);
    int ok=exchange(body);
    cJSON_Delete(body);
    return ok;
}
int lock_signed(Byte **out) {
    const cJSON *d;
    int n=0;
    *out=NULL;
    if (!lock_on()) return -1;
    Byte *all=malloc(44*(cJSON_GetArraySize(now.devices)+1));
    if (!all) return 0;
    cJSON_ArrayForEach(d,now.devices) if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(d,"passed"))) {
        from_hex(all+44*n,str(d,"id"),12);
        from_hex(all+44*n+++12,str(d,"key"),32);
    }
    *out=all;
    return n;
}
static void describe(LockDevice *out,const cJSON *d) {
    memset(out,0,sizeof(*out));
    snprintf(out->id,sizeof(out->id),"%s",str(d,"id"));
    snprintf(out->key,sizeof(out->key),"%s",str(d,"key"));
    const char *name=str(d,"name");
    int n=(int)min(strlen(name),sizeof(out->name)-1);
    while (n && ((Byte)name[n]&0xc0)==0x80) n--; /* whole characters only */
    memcpy(out->name,name,n);
    for (char *p=out->name;*p;p++) if ((Byte)*p<32 || *p==127) *p=' ';
    snprintf(out->ip,sizeof(out->ip),"%s",str(d,"ip"));
}
static int passed(const cJSON *d) { return cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(d,"passed")); }
int lock_waiting(LockDevice *out,int limit) {
    const cJSON *d;
    int n=0;
    if (signs()) cJSON_ArrayForEach(d,now.devices)
        if (n<limit && !passed(d) && *str(d,"key")) describe(out+n++,d);
    return n;
}
static cJSON *status(const char *self) {
    cJSON *s=cJSON_CreateObject(),*keys,*rows;
    const cJSON *d;
    cJSON_AddBoolToObject(s,"on",lock_on());
    cJSON_AddBoolToObject(s,"signer",signs());
    cJSON_AddStringToObject(s,"key",now.key);
    keys=cJSON_AddArrayToObject(s,"signers");
    for (int i=0;lock_on() && i<now.last.signer_count;i++) cJSON_AddItemToArray(keys,cJSON_CreateString(now.last.signers[i]));
    rows=cJSON_AddArrayToObject(s,"devices");
    cJSON_ArrayForEach(d,now.devices) {
        LockDevice v;
        cJSON *row=cJSON_CreateObject();
        describe(&v,d);
        cJSON_AddStringToObject(row,"id",v.id); cJSON_AddStringToObject(row,"name",v.name);
        cJSON_AddStringToObject(row,"ip",v.ip); cJSON_AddStringToObject(row,"key",v.key);
        cJSON_AddBoolToObject(row,"shared",cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(d,"shared")));
        cJSON_AddBoolToObject(row,"signed",passed(d));
        cJSON_AddBoolToObject(row,"me",!strcmp(v.id,self));
        cJSON_AddItemToArray(rows,row);
    }
    return s;
}
static cJSON *no(const char *zh,const char *en) {
    cJSON *s=cJSON_CreateObject(),*e=cJSON_AddObjectToObject(s,"error");
    cJSON_AddStringToObject(e,"zh",zh); cJSON_AddStringToObject(e,"en",en);
    return s;
}
static void sign_row(cJSON *list,const cJSON *d) {
    char text[128],hexed[129];
    Byte sig[64];
    if (!*str(d,"key") || !sign_make(sig,text,device_text(text,str(d,"id"),str(d,"key")),now.secret)) return;
    to_hex(hexed,sig,64);
    cJSON *row=cJSON_CreateObject();
    cJSON_AddStringToObject(row,"id",str(d,"id")); cJSON_AddStringToObject(row,"key",str(d,"key"));
    cJSON_AddStringToObject(row,"by",now.key); cJSON_AddStringToObject(row,"sig",hexed);
    cJSON_AddItemToArray(list,row);
}
#define REFUSE(zh,en) do { answer=no(zh,en); goto done; } while (0)
cJSON *lock_act(const cJSON *request,const char *self,const char *key) {
    const char *action=str(request,"do");
    const cJSON *d,*k,*given=cJSON_GetObjectItemCaseSensitive(request,"keys");
    cJSON *answer=NULL,*sign=cJSON_CreateArray(),*secrets=cJSON_CreateArray();
    char record[RECORD]="",signers[SIGNERS+1][65],off[OFFS][65];
    int count=0,trouble=0,given_count=cJSON_GetArraySize(given);
    if (!lock_refresh(self)) REFUSE("服务器没有给出有效的设备锁记录，请稍后重试。","The server sent no valid lock. Try again.");
    if (!strcmp(action,"status")) { answer=status(self); goto done; }
    if (strcmp(action,"init") && !lock_on()) REFUSE("设备锁没有开启。见 hahascale lock init。","There is no lock. See hahascale lock init.");
    cJSON_ArrayForEach(k,given) {
        char *s=cJSON_GetStringValue(k);
        if (s) CharLowerA(s);
        if (!s || !hex(s,64)) REFUSE("密钥无效。应为 64 位十六进制，见 hahascale lock status。","Invalid key. It has 64 hexadecimal digits, see hahascale lock status.");
    }
    /* The server must not hand us another key under the name of this device. */
    cJSON_ArrayForEach(d,now.devices) if (!strcmp(str(d,"id"),self) && strcmp(str(d,"key"),key))
        REFUSE("服务器记录的本机密钥与本机不符，未更改设备锁。","The server names another key for this device. The lock was not changed.");
    if (lock_on()) { count=now.last.signer_count; memcpy(signers,now.last.signers,sizeof(now.last.signers)); }
    if (!strcmp(action,"disable")) {
        char secret[65];
        snprintf(secret,sizeof(secret),"%s",str(request,"secret"));
        CharLowerA(secret);
        if (strlen(str(request,"secret"))!=64 || !opens(&now.last,secret)) REFUSE("解除密钥不正确。","This is not one of the disablement secrets.");
        snprintf(record,sizeof(record),"hahascale lock 1\n%d\n%s\nopen %s\n",now.last.number+1,now.last.hash,secret);
    } else if (!strcmp(action,"init")) {
        if (lock_on()) REFUSE("设备锁已经开启。","There is a lock already.");
        strcpy(signers[0],now.key); count=1;
        cJSON_ArrayForEach(k,given) if (!listed((const char(*)[65])signers,count,k->valuestring)) {
            if (count==SIGNERS) REFUSE("最多 16 台签名设备。","Use up to 16 signing devices.");
            strcpy(signers[count++],k->valuestring);
        }
        for (int i=0;i<SECRETS;i++) {
            Byte raw[32];
            char text[65];
            if (!wg_random(raw,32)) REFUSE("无法生成密钥。","Could not create a key.");
            to_hex(text,raw,32); sha(off[i],raw,32);
            cJSON_AddItemToArray(secrets,cJSON_CreateString(text));
        }
        if (!record_write(record,now.known?&now.last:NULL,(const char(*)[65])signers,count,(const char(*)[65])off,SECRETS)) REFUSE("无法生成密钥。","Could not create a key.");
        cJSON_ArrayForEach(d,now.devices) sign_row(sign,d);
    } else if (!signs()) REFUSE("本机不是签名设备。请在签名设备上操作，或在那里运行 hahascale lock add 加入本机的密钥。",
        "This device does not sign. Use a signing device, or add the key of this device there with hahascale lock add.");
    else if (!strcmp(action,"sign")) {
        const char *target=str(request,"target"),*seen=str(request,"key");
        const cJSON *found=NULL;
        int several=0;
        cJSON_ArrayForEach(d,now.devices) if (*target && (!stricmp(target,str(d,"id")) || !stricmp(target,str(d,"ip")) || !stricmp(target,str(d,"name")))) {
            several=found!=NULL; found=d;
            if (several) break;
        }
        if (!found) REFUSE("没有找到设备。","No such device.");
        if (several) REFUSE("有多台同名设备，请改用 IP。","Several devices have this name. Use the IP address.");
        /* The key that the person saw, if it was asked with one. */
        if (*seen && strcmp(seen,str(found,"key"))) REFUSE("设备的密钥已经变化，请重新核对。","The key of the device has changed. Compare it again.");
        if (!*str(found,"key")) REFUSE("这台设备更新后还没有连接过，密钥未知。","This device has not connected since the update, so its key is unknown.");
        sign_row(sign,found);
    } else if (!strcmp(action,"add") || !strcmp(action,"remove")) {
        int add=*action=='a';
        if (!given_count || given_count>SIGNERS) REFUSE("参数无效。","Invalid arguments.");
        cJSON_ArrayForEach(k,given) {
            int at=0;
            while (at<count && strcmp(signers[at],k->valuestring)) at++;
            if (add && at<count) REFUSE("这个密钥已经属于签名设备。","This key signs already.");
            if (!add && at==count) REFUSE("这个密钥不属于签名设备。","This key does not sign.");
            if (add && count==SIGNERS) REFUSE("最多 16 台签名设备。","Use up to 16 signing devices.");
            if (add) strcpy(signers[count++],k->valuestring);
            else { memmove(signers[at],signers[at+1],(count-at-1)*65); count--; }
        }
        if (!listed((const char(*)[65])signers,count,now.key))
            REFUSE("不能移除本机。请在另一台签名设备上移除，或用解除密钥关闭设备锁。","This device cannot remove itself. Use another signing device, or turn the lock off with a disablement secret.");
        if (!record_write(record,&now.last,(const char(*)[65])signers,count,(const char(*)[65])now.last.off,now.last.off_count)) REFUSE("无法生成密钥。","Could not create a key.");
        /* What a removed device had signed stays valid by our signature. */
        if (!add) cJSON_ArrayForEach(d,now.devices) {
            int gone=0;
            cJSON_ArrayForEach(k,given) gone|=!strcmp(str(d,"by"),k->valuestring);
            if (gone && passed(d)) sign_row(sign,d);
        }
    } else REFUSE("参数无效。","Invalid arguments.");
    for (int first=1;first || cJSON_GetArraySize(sign);first=0) {
        cJSON *body=begin_body(self),*part=cJSON_AddArrayToObject(body,"sign");
        for (int i=0;i<BATCH && cJSON_GetArraySize(sign);i++) cJSON_AddItemToArray(part,cJSON_DetachItemFromArray(sign,0));
        if (first && *record) cJSON_AddStringToObject(body,"add",record);
        int ok=exchange(body);
        cJSON_Delete(body);
        if (ok) continue;
        /* The secrets must reach the user even if the answer was lost. */
        if (first && !(*record && lock_refresh(self) && lock_on()==!!strcmp(action,"disable") &&
                       (strcmp(action,"init") || signs()))) REFUSE("服务器没有接受更改，请稍后重试。","The server did not accept the change. Try again.");
        trouble=1;
        break;
    }
    answer=status(self);
    cJSON_AddItemToObject(answer,"secrets",secrets); secrets=NULL;
    if (trouble) cJSON_AddTrueToObject(answer,"trouble");
done:
    cJSON_Delete(sign); cJSON_Delete(secrets);
    return answer;
}

int lock_selftest(void) {
    static const char id[]="0123456789abcdef01234567";
    char first[RECORD],second[RECORD],off[1][65],text[128],key[65],sig[129];
    Byte raw[64];
    Record a,b;
    memset(&now,0,sizeof(now));
    memset(now.secret,7,32); memset(key,'a',64); key[64]=0;
    if (!sign_public(raw,now.secret)) return 0;
    to_hex(now.key,raw,32);
    memset(raw,9,32); sha(off[0],raw,32);
    char self[1][65];
    strcpy(self[0],now.key);
    int ok=record_write(first,NULL,(const char(*)[65])self,1,(const char(*)[65])off,1) && record_read(&a,first) && follows(&a,first,NULL) &&
        record_write(second,&a,(const char(*)[65])self,1,(const char(*)[65])off,1) && record_read(&b,second) &&
        follows(&b,second,&a) && !follows(&b,second,NULL) && !follows(&a,first,&a);
    sign_make(raw,text,device_text(text,id,key),now.secret); to_hex(sig,raw,64);
    cJSON *reply=cJSON_CreateObject(),*records=cJSON_AddArrayToObject(reply,"records"),*rows=cJSON_AddArrayToObject(reply,"devices"),*row=cJSON_CreateObject();
    cJSON_AddItemToArray(records,cJSON_CreateString(first));
    cJSON_AddStringToObject(row,"id",id); cJSON_AddStringToObject(row,"key",key);
    cJSON_AddStringToObject(row,"by",now.key); cJSON_AddStringToObject(row,"sig",sig);
    cJSON_AddItemToArray(rows,row);
    Byte *all=NULL;
    LockDevice waiting[2];
    ok=ok && learn(reply) && lock_on() && lock_signed(&all)==1 && all[0]==1 && all[12]==0xaa && !lock_waiting(waiting,2);
    free(all); all=NULL;
    key[0]='b'; /* the server names another key */
    cJSON_ReplaceItemInObjectCaseSensitive(row,"key",cJSON_CreateString(key));
    ok=ok && learn(reply) && !lock_signed(&all) && lock_waiting(waiting,2)==1;
    free(all);
    cJSON_DeleteItemFromArray(records,0);
    ok=ok && !learn(reply) && lock_on(); /* a lock cannot vanish */
    first[strlen(first)-2]^=1;
    ok=ok && !(record_read(&a,first) && follows(&a,first,NULL));
    memset(raw,9,32); to_hex(text,raw,32);
    ok=ok && opens(&now.last,text) && !opens(&now.last,key);
    cJSON_Delete(reply);
    lock_end();
    return ok;
}
