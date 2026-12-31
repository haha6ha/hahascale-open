#ifndef HAHASCALE_VIEW_H
#define HAHASCALE_VIEW_H
#include "gfx.h"
/* A small tree of boxes: built from the state, laid out once, drawn and
 * searched for the element under the pointer. See Windows/client/src/ui.rs.
 * A tree and all its text live in one memory that view_reset() empties. */
typedef struct { void (*f)(const char *s,int n); const char *s; int n; } Act;
typedef struct Item {
    const char *text,*icon;
    int enabled,current;
    Act act;
    struct Item *next;
} Item;
typedef struct { Item *(*f)(const char *s); const char *s; } Menu;
typedef enum { START, CENTER, END, STRETCH } Side;
typedef enum { K_COL, K_ROW, K_LAYERS, K_WRAP, K_SCROLL, K_TEXT, K_ICON, K_MARK, K_SWITCH, K_FIELD, K_SPACE } Kind;
typedef struct Node Node;
struct Node {
    Kind kind;
    Node *first,*last,*next;
    const char *text;  /* text, icon, scroll or field key */
    const char *prompt;
    Font font;
    Tone tone;
    Layout layout;
    int mark,marked;   /* highlighted part, UTF-16 units */
    int flag;          /* switch on, field secret */
    int limit;
    float margin[4],pad[4]; /* left, top, right, bottom */
    Tone back,line,hot;
    float radius;
    int upper;         /* round only the upper corners */
    float width,height,min_h,min_w,max_w; /* negative: free */
    int grow;
    Side h,v;
    Act on;
    Menu menu;
    const char *name;  /* tooltips and the keyboard focus */
    int off,tip,enter,ghost;
    float alpha;
    Box box;
    float size_w,size_h;
};

void view_reset(void);
void *mem(size_t n); /* zeroed */
char *fmt(const char *f,...);

Node *node(Kind kind);
Node *add(Node *parent,Node *child); /* returns the parent, skips NULL */
Node *many(Kind kind,int n,Node **items);
#define COUNT(...) ((int)(sizeof((Node*[]){__VA_ARGS__})/sizeof(Node*)))
#define COL(...) many(K_COL,COUNT(__VA_ARGS__),(Node*[]){__VA_ARGS__})
#define ROW(...) many(K_ROW,COUNT(__VA_ARGS__),(Node*[]){__VA_ARGS__})
#define LAYERS(...) many(K_LAYERS,COUNT(__VA_ARGS__),(Node*[]){__VA_ARGS__})
#define WRAP(...) many(K_WRAP,COUNT(__VA_ARGS__),(Node*[]){__VA_ARGS__})
Node *space(void);
Node *scroll(const char *key,Node *body);
Node *text(const char *s,float size,Tone tone);
Node *icon(const char *name,Tone tone,float size);
Node *mark(void);
Node *switcher(int on);
Node *field(const char *key,const char *name,const char *prompt,int limit,int secret);
Node *bold(Node *n);
Node *mono(Node *n);
Node *centered(Node *n);
Node *single(Node *n);
Node *margin(Node *n,float l,float t,float r,float b);
Node *top(Node *n,float v);
Node *bottom(Node *n,float v);
Node *left(Node *n,float v);
Node *right(Node *n,float v);
Node *pad(Node *n,float x,float y);
Node *pads(Node *n,float l,float t,float r,float b);
Node *look(Node *n,Tone back,Tone line,float radius);
Node *sized(Node *n,float w,float h);
Node *grow(Node *n);
Node *sides(Node *n,Side h,Side v);
Node *on(Node *n,Act act);
Node *off(Node *n,int off);
#define ACT0(f) ((Act){(f),NULL,0})
#define ACT(f,s,n) ((Act){(f),(s),(n)})

void view_layout(Node *n,float w,float h);
/* What the pointer and keyboard are doing. */
typedef struct {
    int hovered,down,focused;
    Box hover,pressed,focus;
    const char *editing; /* this field has a live input control */
} View;
extern View view;
float view_offset(const char *key,float height,float content);
void view_scroll(const char *key,float value);
void view_unscroll(const char *key);
float view_content(const Node *n);
void view_draw(Node *n,Box clip,int light,const char *(*typed)(const char *key));
Node *view_hit(Node *n,float x,float y); /* the front element to press */
typedef struct { Node *node; float shift; } Stop;
int view_stops(Node *n,Stop *out,int limit);
typedef struct {
    Node *node;
    Box box,clip;
    const char *key; /* its scrolling area, or NULL */
    float height,content;
} Found;
int view_seek(Node *n,Box clip,int (*test)(const Node *n,const void *want),const void *want,Found *out);
int same_box(Box a,Box b);
#endif
