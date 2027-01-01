/* Updates of this edition only, from the official site or GitHub. The feed names
 * versions, sizes and hashes. No address in it is ever used. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "wire.h"
#include "release.h"
#include "mbedtls/sha256.h"

#define FIELD(o,k) cJSON_GetObjectItemCaseSensitive((o),(k))
#define GITHUB "/haha6ha/hahascale-open/releases"
enum { FEED=64*1024, PACKAGE=64*1024*1024 };

/* 2.2.0-r1, without leading zeros. */
static int numbers(const char *s,int v[4]) {
    static const char *const after[]={".",".","-r",""};
    if (!s) return 0;
    for (int i=0;i<4;i++) {
        const char *from=s;
        if (*s=='0' && s[1]>='0' && s[1]<='9') return 0;
        for (v[i]=0;*s>='0' && *s<='9' && s-from<5;s++) v[i]=v[i]*10+*s-'0';
        size_t n=strlen(after[i]);
        if (s==from || strncmp(s,after[i],n)) return 0;
        s+=n;
    }
    return !*s && v[3]>0;
}
static int parse(const cJSON *root,ClassicRelease *out) {
    int own[4];
    if (!cJSON_IsObject(root) || cJSON_GetNumberValue(FIELD(root,"schema"))!=1) return REVIEW_FAILED;
    const cJSON *section=FIELD(root,"windowsUltra"),*row;
    if (!section) return REVIEW_ABSENT;
    const char *latest=cJSON_GetStringValue(FIELD(section,"latest"));
    if (!numbers(latest,out->version) || !numbers(CLASSIC_FULL_VERSION,own) || !cJSON_IsArray(FIELD(section,"files"))) return REVIEW_FAILED;
    snprintf(out->filename,sizeof(out->filename),"hahascale-Windows-UltraCompat-%s-Setup.exe",latest);
    cJSON_ArrayForEach(row,FIELD(section,"files")) {
        const char *name=cJSON_GetStringValue(FIELD(row,"name")),*digest=cJSON_GetStringValue(FIELD(row,"sha256"));
        double size=cJSON_GetNumberValue(FIELD(row,"size"));
        if (!name || strcmp(name,out->filename)) continue;
        if (!digest || strlen(digest)!=64 || strspn(digest,"0123456789abcdef")!=64 || !(size>=1 && size<=PACKAGE) || size!=(int)size) break;
        strcpy(out->digest,digest);
        out->size=(int)size;
        for (int i=0;i<4;i++) if (out->version[i]!=own[i]) return out->version[i]>own[i]?REVIEW_NEW:REVIEW_CURRENT;
        return REVIEW_CURRENT;
    }
    return REVIEW_FAILED;
}
void release_fetch(ClassicRelease *release,int github) {
    int size=0;
    char *text=wire_get(github?GITHUB "/latest/download/releases.json":"/releases.json",github,FEED,15000,&size,NULL);
    cJSON *doc=text?cJSON_ParseWithLengthOpts(text,size+1,NULL,1):NULL;
    memset(release,0,sizeof(*release));
    release->github=github;
    release->state=parse(doc,release);
    cJSON_Delete(doc);
    free(text);
}
char *release_download(const ClassicRelease *r,void (*progress)(int),int *damaged) {
    char path[240],text[65];
    unsigned char hash[32]={0};
    int size=0;
    *damaged=0;
    if (r->github) snprintf(path,sizeof(path),GITHUB "/download/v%d.%d.%d/%s",r->version[0],r->version[1],r->version[2],r->filename);
    else snprintf(path,sizeof(path),"/downloads/%s",r->filename);
    char *data=wire_get(path,r->github,r->size,20*60000,&size,progress);
    if (!data) return NULL;
    mbedtls_sha256((const unsigned char*)data,size,hash,0);
    for (int i=0;i<32;i++) snprintf(text+2*i,3,"%02x",hash[i]);
    if (size==r->size && !strcmp(text,r->digest)) return data;
    *damaged=1;
    free(data);
    return NULL;
}
static int judge(const char *latest,const char *file,const char *hash,double size) {
    ClassicRelease r={0};
    char text[600];
    snprintf(text,sizeof(text),"{\"schema\":1,\"windowsUltra\":{\"latest\":\"%s\",\"files\":[{\"name\":\"%s\",\"size\":%.1f,\"sha256\":\"%s\"}]}}",latest,file,size,hash);
    cJSON *doc=cJSON_Parse(text);
    int state=parse(doc,&r);
    cJSON_Delete(doc);
    return state;
}
int release_selftest(void) {
    static const char hash[]="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
#define FILE_OF(v) "hahascale-Windows-UltraCompat-" v "-Setup.exe"
    ClassicRelease r={0};
    cJSON *doc=cJSON_Parse("{\"schema\":1,\"windows\":{\"latest\":\"99.9.9\"},\"windowsCompat\":{\"latest\":\"99.9.9\"}}");
    int ok=parse(doc,&r)==REVIEW_ABSENT && parse(NULL,&r)==REVIEW_FAILED;
    cJSON_Delete(doc);
    static const char *const strange[]={"99.9.9","99.9.9-r0","99.9.9-r01","99.9-r1","99.9.9-r1.1","99.9.9-r1x","99.9.9-r123456",""};
    for (int i=0;i<8;i++) {
        char name[100];
        snprintf(name,sizeof(name),FILE_OF("%s"),strange[i]);
        ok=ok && judge(strange[i],name,hash,5)==REVIEW_FAILED;
    }
    return ok && judge(CLASSIC_FULL_VERSION,FILE_OF(CLASSIC_FULL_VERSION),hash,5)==REVIEW_CURRENT &&
        judge("2.2.0-r1",FILE_OF("2.2.0-r1"),hash,5)==REVIEW_CURRENT && judge(CLASSIC_VERSION "-r99",FILE_OF(CLASSIC_VERSION "-r99"),hash,5)==REVIEW_NEW &&
        judge("99.0.0-r1",FILE_OF("99.0.0-r1"),hash,5)==REVIEW_NEW && judge("99.0.0-r1",FILE_OF("99.0.0-r2"),hash,5)==REVIEW_FAILED &&
        judge("99.0.0-r1","../" FILE_OF("99.0.0-r1"),hash,5)==REVIEW_FAILED && judge("99.0.0-r1",FILE_OF("99.0.0-r1"),"x",5)==REVIEW_FAILED &&
        judge("99.0.0-r1",FILE_OF("99.0.0-r1"),hash,0)==REVIEW_FAILED && judge("99.0.0-r1",FILE_OF("99.0.0-r1"),hash,1e9)==REVIEW_FAILED &&
        judge("99.0.0-r1",FILE_OF("99.0.0-r1"),hash,5.5)==REVIEW_FAILED;
}
