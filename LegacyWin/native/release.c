/* Strictly separate the compatibility feed from the regular x64 product. */
#include <stdio.h>
#include <string.h>
#include "wire.h"
#include "release.h"

#define FIELD(o,k) cJSON_GetObjectItemCaseSensitive((o),(k))
#ifdef _WIN64
#define MATCH "Classic-x64"
#else
#define MATCH "Classic-x86"
#endif

static int number(const char **s,int *value) {
    const char *p=*s;
    if (*p<'0' || *p>'9' || (*p=='0' && p[1]>='0' && p[1]<='9')) return 0;
    int n=0;
    while (*p>='0' && *p<='9') {
        if (p-*s>=6) return 0;
        n=n*10+*p++-'0';
    }
    *value=n; *s=p;
    return 1;
}
static int newer(int a,int b,int c,int r) {
    const char *p=CLASSIC_VERSION;
    int major,minor,patch;
    if(!number(&p,&major)||*p++!='.'||!number(&p,&minor)||*p++!='.'||!number(&p,&patch)||*p)return 0;
    if (a!=major) return a>major;
    if (b!=minor) return b>minor;
    if (c!=patch) return c>patch;
    return r>CLASSIC_REVISION;
}
static int parse(cJSON *root,ClassicRelease *dest) {
    if (!cJSON_IsObject(root) || cJSON_GetNumberValue(FIELD(root,"schema"))!=1) return REVIEW_FAILED;
    cJSON *channel=FIELD(root,"windowsCompat");
    if (!channel) return REVIEW_ABSENT;
    cJSON *files=FIELD(channel,"files"),*row;
    const char *tag=cJSON_GetStringValue(FIELD(channel,"latest")),*p=tag;
    int a,b,c,best=0;
    if (!cJSON_IsArray(files) || cJSON_GetArraySize(files)>16 || !tag || !number(&p,&a) || *p++!='.' ||
        !number(&p,&b) || *p++!='.' || !number(&p,&c) || *p) return REVIEW_FAILED;
    const char *kinds[]={"All",MATCH,"Classic-x86","Classic-x64","Compat-x86","Compat-x64"};
    cJSON_ArrayForEach(row,files) {
        const char *name=cJSON_GetStringValue(FIELD(row,"name"));
        const char *digest=cJSON_GetStringValue(FIELD(row,"sha256"));
        const char *kind=cJSON_GetStringValue(FIELD(row,"kind"));
        double size=cJSON_GetNumberValue(FIELD(row,"size"));
        if (!kind || strcmp(kind,"zip") || !name || strlen(name)>=sizeof(dest->filename) ||
            !digest || strlen(digest)!=64 || strspn(digest,"0123456789abcdef")!=64 ||
            !(size>=1 && size<=2147483647) || size!=(int)size) return REVIEW_FAILED;
        for (cJSON *prev=files->child;prev!=row;prev=prev->next)
            if (!strcmp(name,cJSON_GetStringValue(FIELD(prev,"name")))) return REVIEW_FAILED;
        int priority=0,revision=1,matched=0;
        for (int i=0;i<6;i++) {
            char prefix[80];
            int n=snprintf(prefix,sizeof(prefix),"hahascale-Windows-%s-%s",kinds[i],tag);
            if (n<1 || n>=(int)sizeof(prefix) || strncmp(name,prefix,n)) continue;
            p=name+n;
            if (!strncmp(p,"-r",2)) {
                p+=2;
                if (!number(&p,&revision) || revision<1) return REVIEW_FAILED;
            }
            if (strcmp(p,".zip")) return REVIEW_FAILED;
            priority=i==0?2:i==1?1:0;
            matched=1;
            break;
        }
        if (!matched) return REVIEW_FAILED;
        if (!priority || revision<best || (revision==best && priority<2)) continue;
        best=revision;
        strcpy(dest->filename,name); strcpy(dest->digest,digest);
    }
    return !best?REVIEW_ABSENT:newer(a,b,c,best)?REVIEW_NEW:REVIEW_CURRENT;
}
void release_fetch(ClassicRelease *release) {
    cJSON *doc=wire_releases();
    memset(release,0,sizeof(*release));
    release->state=parse(doc,release);
    cJSON_Delete(doc);
}
int release_selftest(void) {
    ClassicRelease r={0};
    cJSON *doc=cJSON_Parse("{\"schema\":1,\"windows\":{\"latest\":\"99.9.9\"}}");
    int ok=parse(doc,&r)==REVIEW_ABSENT;
    cJSON *section=cJSON_AddObjectToObject(doc,"windowsCompat");
    cJSON *files=cJSON_AddArrayToObject(section,"files"), *file=cJSON_CreateObject();
    if (!section || !files || !file || !cJSON_AddItemToArray(files,file) ||
        !cJSON_AddStringToObject(section,"latest","2.2.0") || !cJSON_AddStringToObject(file,"kind","zip") ||
        !cJSON_AddNumberToObject(file,"size",123) || !cJSON_AddStringToObject(file,"sha256",
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")) {
        cJSON_Delete(doc);return 0;
    }
    cJSON *name=cJSON_AddStringToObject(file,"name","hahascale-Windows-" MATCH "-2.2.0.zip");
    ok=ok && name && parse(doc,&r)==REVIEW_CURRENT &&
        cJSON_SetValuestring(name,"hahascale-Windows-All-" CLASSIC_VERSION ".zip") && parse(doc,&r)==REVIEW_CURRENT &&
        cJSON_SetValuestring(name,"hahascale-Windows-All-2.2.0-r2.zip") && parse(doc,&r)==REVIEW_NEW &&
        cJSON_SetValuestring(name,"hahascale-Windows-Compat-x86-2.2.0-r3.zip") && parse(doc,&r)==REVIEW_ABSENT &&
        cJSON_SetValuestring(name,"hahascale-Windows-x64-2.2.0-r3.zip") && parse(doc,&r)==REVIEW_FAILED &&
        cJSON_SetValuestring(name,"../hahascale-Windows-All-2.2.0-r3.zip") && parse(doc,&r)==REVIEW_FAILED;
    cJSON_SetValuestring(FIELD(section,"latest"),"1.2.1");
    ok=ok && cJSON_SetValuestring(name,"hahascale-Windows-All-1.2.1-r9.zip") && parse(doc,&r)==REVIEW_CURRENT;
    cJSON_Delete(doc);
    return ok;
}
