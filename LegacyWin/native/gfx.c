/* See gfx.h. GDI+ ships with XP. Direct2D and DirectWrite do not exist there. */
#include <windows.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gdiplus.h>
#include "xp-stdio.h"
#include "gfx.h"

static ULONG_PTR token;
static float unit=1;
static GpGraphics *graphics;
static HDC dc,measure;
static HBITMAP bitmap,before;
static unsigned char *bits;
static int width,height,bright;
static float opacity=1;
static RECT clips[16];
static int depth;

unsigned gfx_argb(Tone t,int light) {
    static const unsigned tones[][2]={ /* dark, light */
        {0,0},{0xff131217,0xfff7f7fa},{0xff201f26,0xffffffff},{0xffa71aff,0xffa71aff},{0xff392449,0xfff4e8ff},
        {0xfff7f5fa,0xff211d28},{0xffb3b0bf,0xff66616f},{0xffdba5ff,0xff8720cd},{0xff37343f,0xffe7e4ec},
        {0xff62d7ad,0xff087754},{0xfffbc670,0xff986103},{0xffff8f9f,0xffb53941},{0xffffffff,0xffffffff},
        {0xff3b3844,0xff3b3844},{0xff4a4754,0xffc9c5d1},{0x80000000,0x52000000},{0xff5e5b68,0xffb5b3be},
        {0xffb9b6c2,0xfff1f0f4},{0xff000000,0xff000000},{0xff686570,0xff686570},{0xffff9297,0xffb53941}};
    return tones[t][light!=0];
}
static COLORREF colorref(unsigned c) { return RGB(c>>16&255,c>>8&255,c&255); }
COLORREF gfx_color(Tone t,int light) { return colorref(gfx_argb(t,light)); }
unsigned gfx_mix(unsigned over,float alpha,unsigned under) {
    unsigned out=0xff;
    float a=alpha*(over>>24)/255;
    for (int s=16;s>=0;s-=8) out=out<<8|(unsigned)((over>>s&255)*a+(under>>s&255)*(1-a)+.5f);
    return out;
}
Box box_meet(Box a,Box b) {
    float x=max(a.x,b.x),y=max(a.y,b.y);
    Box r={x,y,min(a.x+a.w,b.x+b.w)-x,min(a.y+a.h,b.y+b.h)-y};
    if (r.w<0) r.w=0;
    if (r.h<0) r.h=0;
    return r;
}
int box_has(Box r,float x,float y) { return x>=r.x && y>=r.y && x<r.x+r.w && y<r.y+r.h; }

/* ---- fonts and text ---- */

typedef struct { Font key; HFONT font,wide; } Face; /* wide: for Chinese, or NULL */
static Face faces[48];
static int faceCount;
static int CALLBACK seen(const LOGFONTW *f,const TEXTMETRICW *m,DWORD kind,LPARAM out) {
    (void)f; (void)m; (void)kind;
    *(int*)out=1;
    return 0;
}
static int installed(const WCHAR *name) {
    LOGFONTW f={0};
    int found=0;
    f.lfCharSet=DEFAULT_CHARSET;
    wcscpy(f.lfFaceName,name);
    EnumFontFamiliesExW(measure,&f,seen,(LPARAM)&found,0);
    return found;
}
static void drop_fonts(void) {
    SelectObject(measure,GetStockObject(SYSTEM_FONT));
    SelectObject(dc,GetStockObject(SYSTEM_FONT));
    while (faceCount) {
        Face *f=&faces[--faceCount];
        DeleteObject(f->font);
        if (f->wide) DeleteObject(f->wide);
    }
}
static const WCHAR *plain,*strong,*code,*wide;
static int own,chinese; /* own: the Chinese font inside this program is in use */
static void choose_fonts(void) {
    if (!plain) {
        plain=installed(L"Segoe UI")?L"Segoe UI":L"Tahoma";
        strong=installed(L"Segoe UI Semibold")?L"Segoe UI Semibold":plain;
        code=installed(L"Consolas")?L"Consolas":installed(L"Lucida Console")?L"Lucida Console":L"Courier New";
        wide=installed(L"Microsoft YaHei UI")?L"Microsoft YaHei UI":installed(L"Microsoft YaHei")?L"Microsoft YaHei":NULL;
        chinese=wide || installed(L"SimSun");
#ifdef CLASSIC_LOOPBACK_TEST
        if (GetEnvironmentVariableW(L"HAHA_TEST_XP_FONTS",NULL,0)) { plain=strong=L"Tahoma"; code=L"Courier New"; wide=NULL; chinese=0; }
#endif
        if (!wide) {
            HRSRC r=FindResourceW(NULL,MAKEINTRESOURCEW(11),(LPCWSTR)RT_RCDATA);
            DWORD count=0;
            own=r && AddFontMemResourceEx(LockResource(LoadResource(NULL,r)),SizeofResource(NULL,r),NULL,&count) && count;
            wide=own?L"hahascale XP":chinese?L"SimSun":NULL;
        }
    }
}
/* Whether menus, balloons and dialogs of Windows can show Chinese. */
int gfx_system_chinese(void) { choose_fonts(); return chinese; }
static Face *face(const Font *f) {
    choose_fonts();
    for (int i=0;i<faceCount;i++)
        if (faces[i].key.size==f->size && faces[i].key.bold==f->bold && faces[i].key.mono==f->mono) return &faces[i];
    if (faceCount==48) drop_fonts();
    Face *out=&faces[faceCount++];
    const WCHAR *name=f->mono?code:f->bold?strong:plain;
    out->key=*f;
    out->font=CreateFontW(-(int)(f->size*unit+.5f),0,0,0,f->bold?(name==plain || f->mono?FW_BOLD:FW_SEMIBOLD):FW_NORMAL,
        0,0,0,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,name);
    out->wide=wide?CreateFontW(-(int)(f->size*unit+.5f),0,0,0,f->bold?FW_BOLD:FW_NORMAL,
        0,0,0,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,wide):NULL;
    return out;
}
HFONT gfx_font(const Font *f,int han) { Face *a=face(f); return han && a->wide?a->wide:a->font; }
static int wide_script(WCHAR c) { return c>=0x2e80 && c<0xfb00; }
static int full(WCHAR c) { return wide_script(c) || (c>=0xff00 && c<0xffe7); }
/* Heights of Segoe UI, Consolas and YaHei UI on every computer, so that all
 * pages keep their form. Returns the ascent. */
static float line_size(const Font *f,const WCHAR *s,int n,float *height) {
    int han=0,other=!n;
    for (int i=0;i<n;i++) if (full(s[i])) han=1; else other=1;
    float up=other?f->mono?.9199f:1.0791f:0,down=other?.251f:0;
    if (han) { up=max(up,1.0156f); down=max(down,.2544f); }
    *height=f->size*(up+down);
    return f->size*up;
}
/* The own font also has the signs that Tahoma lacks. */
static int from_wide(WCHAR c) { return full(c) || (own && c>=0x2190); }
int gfx_has_han(const WCHAR *s) { while (*s && !from_wide(*s)) s++; return *s!=0; }
/* Selects the font of the first character and returns how far it goes. */
static int run(HDC to,const Face *f,const WCHAR *s,int n) {
    int i=1,first=from_wide(s[0]);
    while (i<n && from_wide(s[i])==first) i++;
    SelectObject(to,first && f->wide?f->wide:f->font);
    return i;
}
static int extent(const Face *f,const WCHAR *s,int n) {
    int all=0;
    while (n>0) {
        SIZE z={0,0};
        int part=run(measure,f,s,n);
        GetTextExtentPoint32W(measure,s,part,&z);
        all+=z.cx; s+=part; n-=part;
    }
    return all;
}
/* How many characters fit. */
static int fitting(const Face *f,const WCHAR *s,int n,int limit) {
    int all=0;
    while (n>0) {
        SIZE z={0,0};
        int part=run(measure,f,s,n),fit=0;
        GetTextExtentExPointW(measure,s,part,limit,&fit,NULL,&z);
        all+=fit;
        if (fit<part) break;
        limit-=z.cx; s+=part; n-=part;
    }
    return all;
}
static int breaks(WCHAR a,WCHAR b) { /* between two characters */
    if (b==' ') return 0;
    if (a==' ' || (a=='-' && b!='-')) return 1;
    if (!full(a) && !full(b)) return 0;
    if (wcschr(L",.;:!?)]}%\u3001\u3002\u300d\u300f\u3011\u300b\u2019\u201d\u2026\uff0c\uff01\uff1f\uff1b\uff1a\uff09",b)) return 0;
    return !wcschr(L"([{\u300c\u300e\u3010\u300a\u2018\u201c\uff08",a);
}
Layout gfx_layout(const char *utf8,Font font,float room,void *(*memory)(size_t)) {
    Layout out={0};
    int n=MultiByteToWideChar(CP_UTF8,0,utf8,-1,NULL,0);
    out.font=font;
    out.text=n>0?memory(n*sizeof(WCHAR)):NULL;
    if (!out.text) return out;
    MultiByteToWideChar(CP_UTF8,0,utf8,-1,out.text,n--);
    int limit=(int)(max(room,1)*unit+.5f),capacity=8,widest=0;
    float down=0;
    const Face *f=face(&font);
    out.lines=memory(capacity*sizeof(TextLine));
    for (int at=0;;) {
        int end=at,wide,fit,next;
        while (end<n && out.text[end]!='\n') end++;
        next=end+1;
        wide=extent(f,out.text+at,end-at);
        if (wide>limit) {
            if (font.single) {
                int sign=extent(f,L"\u2026",1);
                fit=fitting(f,out.text+at,end-at,max(limit-sign,0));
                if (fit && (out.text[at+fit-1]&0xfc00)==0xd800) fit--;
                while (fit && out.text[at+fit-1]==' ') fit--;
                end=at+fit; next=n+1; out.cut=1;
                wide=extent(f,out.text+at,fit)+sign;
            } else {
                fit=fitting(f,out.text+at,end-at,limit);
                int cut=fit;
                /* Spaces may hang over the end of a line. */
                while (cut<end-at && out.text[at+cut]==' ') cut++;
                while (cut>0 && !breaks(out.text[at+cut-1],out.text[at+cut])) cut--;
                if (!cut) cut=max(fit,1);
                if (at+cut<end && (out.text[at+cut-1]&0xfc00)==0xd800) cut+=cut==1?1:-1;
                next=end=at+cut;
                while (end>at && out.text[end-1]==' ') end--;
                wide=extent(f,out.text+at,end-at);
            }
        }
        if (out.count==capacity) {
            TextLine *more=memory(2*capacity*sizeof(TextLine));
            memcpy(more,out.lines,capacity*sizeof(TextLine));
            out.lines=more; capacity*=2;
        }
        float height,up=line_size(&font,out.text+at,end-at,&height);
        TextLine l={at,end-at,wide,down+up};
        down+=height;
        out.lines[out.count++]=l;
        widest=max(widest,wide);
        if (next>n || (next==n && next==end)) break;
        at=next;
    }
    out.w=ceilf(min(widest/unit,room));
    out.h=ceilf(down-.001f);
    return out;
}
float gfx_width(const char *utf8,Font font) {
    WCHAR text[256];
    if (!MultiByteToWideChar(CP_UTF8,0,utf8,-1,text,256)) return 0;
    return ceilf(extent(face(&font),text,(int)wcslen(text))/unit);
}

/* ---- shapes ---- */

static int px(float v) { return (int)floorf(v*unit+.5f); }
static GpBrush *paint(Tone t) {
    static GpSolidFill *brush;
    unsigned c=gfx_argb(t,bright);
    c=(unsigned)((c>>24)*opacity+.5f)<<24|(c&0xffffff);
    if (!brush) GdipCreateSolidFill(c,&brush);
    else GdipSetSolidFillColor(brush,c);
    return (GpBrush*)brush;
}
static GpPath *rounded(Box r,float radius) {
    GpPath *p=NULL;
    GdipCreatePath(FillModeAlternate,&p);
    radius=min(radius,min(r.w,r.h)/2);
    if (radius<=0) { GdipAddPathRectangle(p,r.x,r.y,r.w,r.h); return p; }
    float d=2*radius;
    GdipAddPathArc(p,r.x,r.y,d,d,180,90);
    GdipAddPathArc(p,r.x+r.w-d,r.y,d,d,270,90);
    GdipAddPathArc(p,r.x+r.w-d,r.y+r.h-d,d,d,0,90);
    GdipAddPathArc(p,r.x,r.y+r.h-d,d,d,90,90);
    GdipClosePathFigure(p);
    return p;
}
void gfx_alpha(float alpha) { opacity=alpha; }
void gfx_fill(Box r,float radius,Tone t) {
    if (r.w<=0 || r.h<=0 || opacity<=0) return;
    GpPath *p=rounded(r,radius);
    GdipFillPath(graphics,paint(t),p);
    GdipDeletePath(p);
}
void gfx_border(Box r,float radius,Tone t,float wide) {
    Box in={r.x+wide/2,r.y+wide/2,max(r.w-wide,0),max(r.h-wide,0)};
    GpPen *pen=NULL;
    GpPath *p=rounded(in,radius);
    GdipCreatePen2(paint(t),wide,UnitWorld,&pen);
    GdipDrawPath(graphics,pen,p);
    GdipDeletePen(pen);
    GdipDeletePath(p);
}
static const char *symbol(const char *name) {
    static const char *all[][2]={
        {"device","M4,4 H20 Q22,4 22,6 V15 Q22,17 20,17 H4 Q2,17 2,15 V6 Q2,4 4,4 Z M12,17 V20 M8,20 H16"},
        {"mobile","M8,2 H16 Q18,2 18,4 V20 Q18,22 16,22 H8 Q6,22 6,20 V4 Q6,2 8,2 Z M11,19 H13"},
        {"server","M5,4 H19 Q21,4 21,6 V9 Q21,11 19,11 H5 Q3,11 3,9 V6 Q3,4 5,4 Z M5,13 H19 Q21,13 21,15 V18 Q21,20 19,20 H5 Q3,20 3,18 V15 Q3,13 5,13 Z M6,7.5 H7 M6,16.5 H7"},
        {"settings","M9,12 A3,3 0 1 0 15,12 A3,3 0 1 0 9,12 M4,12 A8,8 0 1 0 20,12 A8,8 0 1 0 4,12 M12,2 V4 M12,20 V22 M2,12 H4 M20,12 H22 M5,5 L6.4,6.4 M17.6,17.6 L19,19 M19,5 L17.6,6.4 M6.4,17.6 L5,19"},
        {"star","M12,2 L14.94,7.95 21.51,8.91 16.76,13.55 17.88,20.09 12,17 6.12,20.09 7.24,13.55 2.49,8.91 9.06,7.95 Z"},
        {"drop","M7.2,8 H16.8 L12,16 Z"},
        {"next","M9,6 L15,12 9,18"},
        {"web","M2.5,12 A9.5,9.5 0 1 0 21.5,12 A9.5,9.5 0 1 0 2.5,12 Z M2.5,12 H21.5 M8,12 A4,9.5 0 1 0 16,12 A4,9.5 0 1 0 8,12"},
        {"refresh","M18,6.65 A8,8 0 1 1 11.3,4 M20,3 V9 H14"},
        {"share","M7.6,10.5 L15.8,5.8 M7.6,13.5 L15.8,18.2 M2,12 A3,3 0 1 1 8,12 A3,3 0 1 1 2,12 M15,5 A3,3 0 1 1 21,5 A3,3 0 1 1 15,5 M15,19 A3,3 0 1 1 21,19 A3,3 0 1 1 15,19"},
        {"filter","M3,5 H21 M6,12 H18 M9,19 H15"},
        {"copy","M10,8 H19 Q21,8 21,10 V19 Q21,21 19,21 H10 Q8,21 8,19 V10 Q8,8 10,8 Z M4,15 L3,14 V4 L4,3 H14 L15,4"},
        {"pin","M7,3 H17 M8,3 V11 L5,15 H19 L16,11 V3 M12,15 V22"},
        {"ping","M4.5,4.7 A10.5,10.5 0 0 0 4.5,19.3 M19.5,4.7 A10.5,10.5 0 0 1 19.5,19.3 M8,8 A6,6 0 0 0 8,16 M16,8 A6,6 0 0 1 16,16 M10.8,12 A1.2,1.2 0 1 0 13.2,12 A1.2,1.2 0 1 0 10.8,12"},
        {"check","M5,12.5 L10,17.5 L19.5,7"},
        {"back","M20,12 H4 M11,5 L4,12 11,19"},
        {"down","M6,9 L12,15 18,9"},
        {"close","M6,6 L18,18 M6,18 L18,6"},
        {"search","M3,10 A7,7 0 1 0 17,10 A7,7 0 1 0 3,10 M15,15 L21,21"},
        {"mark","M8,0 H24 Q32,0 32,8 V24 Q32,32 24,32 H8 Q0,32 0,24 V8 Q0,0 8,0 Z"},
        {"net","M8.5,10 L23,7.5 L23.5,22 L8.5,24.5 V10 M8.5,24.5 L23,7.5"}};
    for (size_t i=0;i<sizeof(all)/sizeof(all[0]);i++) if (!strcmp(all[i][0],name)) return all[i][1];
    return "M11,5 H13 M11,12 H13 M11,19 H13";
}
/* The library's own needs SSE2. */
static float root(float v) {
    long double x=v;
    __asm__("fsqrt" : "+t"(x));
    return (float)x;
}
/* An SVG arc without rotation, from its end points. */
static void arc(GpPath *p,float x0,float y0,const float *v) {
    float rx=v[0],ry=v[1],dx=(x0-v[5])/2,dy=(y0-v[6])/2;
    float a=dx/rx,b=dy/ry,far2=a*a+b*b;
    if (far2>1) { rx*=root(far2); ry*=root(far2); a=dx/rx; b=dy/ry; far2=1; }
    float k=far2>0?root(max(1-far2,0)/far2):0;
    if ((v[3]!=0)==(v[4]!=0)) k=-k;
    float cx=k*b,cy=-k*a; /* on the unit circle */
    float from=atan2f(b-cy,a-cx)*57.2957795f,sweep=atan2f(-b-cy,-a-cx)*57.2957795f-from;
    if (v[4]!=0 && sweep<0) sweep+=360;
    if (v[4]==0 && sweep>0) sweep-=360;
    GdipAddPathArc(p,(x0+v[5])/2+cx*rx-rx,(y0+v[6])/2+cy*ry-ry,2*rx,2*ry,from,sweep);
}
static GpPath *shape(const char *text) {
    static struct { const char *text; GpPath *path; } known[24];
    int i=0;
    while (i<23 && known[i].text) { if (known[i].text==text) return known[i].path; i++; }
    GpPath *p=NULL;
    GdipCreatePath(FillModeAlternate,&p);
    float x=0,y=0;
    for (const char *s=text;*s;) {
        char cmd=*s++;
        int step=cmd=='H' || cmd=='V'?1:cmd=='Q'?4:cmd=='A'?7:2;
        if (cmd=='Z') { GdipClosePathFigure(p); while (*s==' ') s++; continue; }
        for (;;) {
            float v[7];
            char *end;
            int n=0;
            while (*s==' ' || *s==',') s++;
            if (!*s || (*s>='A' && *s<='Z')) break;
            for (;n<step;n++) { v[n]=(float)strtod(s,&end); s=end+(*end==',' || *end==' '); }
            float nx=cmd=='V'?x:v[step>1?step-2:0],ny=cmd=='H'?y:v[step>1?step-1:0];
            if (cmd=='M') GdipStartPathFigure(p);
            else if (cmd=='Q') GdipAddPathBezier(p,x,y,x+(v[0]-x)*2/3,y+(v[1]-y)*2/3,nx+(v[0]-nx)*2/3,ny+(v[1]-ny)*2/3,nx,ny);
            else if (cmd=='A') arc(p,x,y,v);
            else GdipAddPathLine(p,x,y,nx,ny);
            x=nx; y=ny;
        }
    }
    known[i].text=text; known[i].path=p;
    return p;
}
static void stroke(GpPath *p,Tone t,float wide) {
    GpPen *pen=NULL;
    GdipCreatePen2(paint(t),wide,UnitWorld,&pen);
    GdipSetPenLineCap197819(pen,LineCapRound,LineCapRound,DashCapRound);
    GdipSetPenLineJoin(pen,LineJoinRound);
    GdipDrawPath(graphics,pen,p);
    GdipDeletePen(pen);
}
static void inside(Box r,float units) {
    GdipTranslateWorldTransform(graphics,r.x,r.y,MatrixOrderPrepend);
    GdipScaleWorldTransform(graphics,r.w/units,r.w/units,MatrixOrderPrepend);
}
static void outside(void) {
    GdipResetWorldTransform(graphics);
    GdipScaleWorldTransform(graphics,unit,unit,MatrixOrderPrepend);
}
void gfx_icon(Box r,const char *name,Tone t) {
    GpPath *p=shape(symbol(name));
    inside(r,24);
    if (!strcmp(name,"star") || !strcmp(name,"drop")) GdipFillPath(graphics,paint(t),p);
    else stroke(p,t,1.85f);
    outside();
}
void gfx_mark(Box r) {
    static const float at[4][2]={{8.5f,10},{23,7.5f},{23.5f,22},{8.5f,24.5f}};
    inside(r,32);
    GdipFillPath(graphics,paint(T_ACCENT),shape(symbol("mark")));
    stroke(shape(symbol("net")),T_WHITE,2);
    for (int i=0;i<4;i++) GdipFillEllipse(graphics,paint(T_WHITE),at[i][0]-3.2f,at[i][1]-3.2f,6.4f,6.4f);
    outside();
}

/* ---- the picture ---- */

static void apply_clip(void) {
    RECT r=clips[depth];
    HRGN region=CreateRectRgnIndirect(&r);
    GdipResetWorldTransform(graphics);
    GdipSetClipRectI(graphics,r.left,r.top,r.right-r.left,r.bottom-r.top,CombineModeReplace);
    outside();
    GdipFlush(graphics,FlushIntentionSync);
    SelectClipRgn(dc,region);
    DeleteObject(region);
}
void gfx_clip(Box r) {
    RECT in={px(r.x),px(r.y),px(r.x+r.w),px(r.y+r.h)},out;
    if (!IntersectRect(&out,&clips[depth],&in)) SetRectEmpty(&out);
    if (depth<15) depth++;
    clips[depth]=out;
    apply_clip();
}
void gfx_unclip(void) { if (depth) depth--; apply_clip(); }

int gfx_begin(int w,int h,int light) {
    w=max(w,1); h=max(h,1);
    if (!graphics || w!=width || h!=height) {
        BITMAPINFO info={0};
        if (graphics) { GdipDeleteGraphics(graphics); graphics=NULL; }
        if (bitmap) { SelectObject(dc,before); DeleteObject(bitmap); }
        info.bmiHeader.biSize=sizeof(info.bmiHeader);
        info.bmiHeader.biWidth=w; info.bmiHeader.biHeight=-h;
        info.bmiHeader.biPlanes=1; info.bmiHeader.biBitCount=32;
        bitmap=CreateDIBSection(dc,&info,DIB_RGB_COLORS,(void**)&bits,NULL,0);
        if (!bitmap) return 0;
        before=SelectObject(dc,bitmap);
        SelectClipRgn(dc,NULL); /* of the size before */
        if (GdipCreateFromHDC(dc,&graphics)!=Ok) { graphics=NULL; return 0; }
        GdipSetSmoothingMode(graphics,SmoothingModeAntiAlias);
        GdipSetPixelOffsetMode(graphics,PixelOffsetModeHalf);
        width=w; height=h;
    }
    bright=light; opacity=1; depth=0;
    RECT all={0,0,w,h};
    clips[0]=all;
    apply_clip();
    GdipGraphicsClear(graphics,gfx_argb(T_BG,light));
    SetBkMode(dc,TRANSPARENT);
    SetTextAlign(dc,TA_BASELINE|TA_LEFT);
    return 1;
}
HDC gfx_end(void) {
    GdipFlush(graphics,FlushIntentionSync);
    GdiFlush();
    return dc;
}
const unsigned char *gfx_bits(void) { return bits; }

void gfx_text(const Layout *l,float x,float y,float wide,Tone t,unsigned under,int mark,int marked) {
    if (!l->text || opacity<=0) return;
    unsigned ink=gfx_mix(gfx_argb(t,bright),opacity,under),lit=gfx_mix(gfx_argb(T_VIOLET,bright),opacity,under);
    GdipFlush(graphics,FlushIntentionSync);
    const Face *f=face(&l->font);
    for (int i=0;i<l->count;i++) {
        const TextLine *a=&l->lines[i];
        int left=px(x),base=px(y+a->base);
        if (l->font.center) left+=(int)((wide*unit-a->wide)/2);
        int n=a->len,from=min(max(mark-a->start,0),n),to=min(max(mark+marked-a->start,0),n);
        int cuts[4]={0,from,to,n};
        for (int k=0;k<3;k++) {
            const WCHAR *s=l->text+a->start+cuts[k];
            int part=cuts[k+1]-cuts[k];
            SetTextColor(dc,colorref(k==1?lit:ink));
            while (part>0) {
                SIZE z={0,0};
                int some=run(dc,f,s,part);
                ExtTextOutW(dc,left,base,0,NULL,s,some,NULL);
                GetTextExtentPoint32W(dc,s,some,&z);
                left+=z.cx; s+=some; part-=some;
            }
        }
        if (l->cut) { SelectObject(dc,f->font); SetTextColor(dc,colorref(ink)); ExtTextOutW(dc,left,base,0,NULL,L"\u2026",1,NULL); }
    }
}

void gfx_scale(float scale) {
    if (scale==unit) return;
    unit=scale;
    drop_fonts();
    if (graphics) outside();
}
int gfx_init(void) {
    GdiplusStartupInput in={1,NULL,FALSE,FALSE};
    dc=CreateCompatibleDC(NULL); measure=CreateCompatibleDC(NULL);
    return dc && measure && GdiplusStartup(&token,&in,NULL)==Ok;
}
void gfx_free(void) {
    if (graphics) GdipDeleteGraphics(graphics);
    graphics=NULL;
    if (bitmap) { SelectObject(dc,before); DeleteObject(bitmap); bitmap=NULL; }
    drop_fonts();
    DeleteDC(dc); DeleteDC(measure);
    if (token) GdiplusShutdown(token);
}
