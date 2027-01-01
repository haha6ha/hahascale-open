#ifndef CLASSIC_RELEASE_H
#define CLASSIC_RELEASE_H
#define CLASSIC_REVISION 1
#define CLASSIC_STRING_INNER(x) #x
#define CLASSIC_STRING(x) CLASSIC_STRING_INNER(x)
#define CLASSIC_VERSION "2.3.0"
#define CLASSIC_FULL_VERSION CLASSIC_VERSION "-r" CLASSIC_STRING(CLASSIC_REVISION)
enum { REVIEW_IDLE, REVIEW_BUSY, REVIEW_FAILED, REVIEW_ABSENT, REVIEW_CURRENT, REVIEW_NEW };
typedef struct { int state, github, version[4], size; char filename[100], digest[65]; } ClassicRelease;
int classic_check_update(void);
void release_fetch(ClassicRelease *release,int github);
/* The verified installer, which the caller frees, or NULL. progress hears the bytes so far. */
char *release_download(const ClassicRelease *release,void (*progress)(int),int *damaged);
int release_selftest(void);
#endif
