#ifndef HAHASCALE_GFX_H
#define HAHASCALE_GFX_H
#include <windows.h>
/* Drawing in units of 1/96 inch into a picture in memory: shapes by GDI+,
 * text by GDI. Same colours, icons and sizes as Windows/client/src/gfx.rs. */
typedef enum {
    T_NONE, T_BG, T_SURFACE, T_ACCENT, T_SOFT, T_INK, T_MUTED, T_VIOLET, T_STROKE, T_GREEN, T_AMBER, T_DANGER,
    T_WHITE, T_BUBBLE, T_HANDLE, T_SCRIM, T_TRACK, T_KNOB, T_SHADE, T_AWAY, T_PAUSE
} Tone;
typedef struct { float x,y,w,h; } Box;
typedef struct { float size; int bold, mono, center, single; } Font;
typedef struct { int start, len, wide; float base; } TextLine; /* pixels, base in units */
typedef struct {
    WCHAR *text;
    TextLine *lines;
    int count, cut; /* cut: the only line ends with an ellipsis */
    Font font;
    float w, h; /* as laid out, rounded up */
} Layout;

int gfx_init(void);
void gfx_free(void);
void gfx_scale(float scale); /* pixels per unit; before any layout */
unsigned gfx_argb(Tone t,int light);
COLORREF gfx_color(Tone t,int light);
unsigned gfx_mix(unsigned over,float alpha,unsigned under);
HFONT gfx_font(const Font *f,int han);
int gfx_has_han(const WCHAR *s);
int gfx_system_chinese(void);
/* The text and lines come from memory(). */
Layout gfx_layout(const char *utf8,Font font,float width,void *(*memory)(size_t));
float gfx_width(const char *utf8,Font font);

int gfx_begin(int width,int height,int light);
HDC gfx_end(void); /* the finished picture */
const unsigned char *gfx_bits(void);
void gfx_alpha(float alpha);
void gfx_clip(Box r); /* nested inside the clip before */
void gfx_unclip(void);
void gfx_fill(Box r,float radius,Tone t);
void gfx_border(Box r,float radius,Tone t,float width);
void gfx_icon(Box r,const char *name,Tone t);
void gfx_mark(Box r);
/* Centred lines use the width. mark, marked: a highlighted part. */
void gfx_text(const Layout *l,float x,float y,float width,Tone t,unsigned under,int mark,int marked);

Box box_meet(Box a,Box b);
int box_has(Box r,float x,float y);
#endif
