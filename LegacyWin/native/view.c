/* See view.h. */
#include <windows.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "view.h"

View view;

typedef struct Chunk { struct Chunk *next; size_t size,used; double data[1]; } Chunk;
static Chunk *chunks;
void *mem(size_t n) {
    n=(n+7)&~(size_t)7;
    if (!chunks || chunks->size-chunks->used<n) {
        size_t size=max(n,65536);
        Chunk *c=calloc(1,sizeof(Chunk)+size);
        if (!c) ExitProcess(8);
        c->size=size; c->next=chunks; chunks=c;
    }
    void *p=(char*)chunks->data+chunks->used;
    chunks->used+=n;
    return p;
}
void view_reset(void) {
    while (chunks && chunks->next) { Chunk *c=chunks->next; free(chunks); chunks=c; }
    if (chunks) { memset(chunks->data,0,chunks->used); chunks->used=0; }
}
char *fmt(const char *f,...) {
    char buf[4096];
    va_list a;
    va_start(a,f);
    _vsnprintf(buf,sizeof(buf)-1,f,a);
    va_end(a);
    buf[sizeof(buf)-1]=0;
    char *out=mem(strlen(buf)+1);
    return strcpy(out,buf);
}

Node *node(Kind kind) {
    Node *n=mem(sizeof(Node));
    n->kind=kind;
    n->width=n->height=-1; n->max_w=1e9f; n->alpha=1;
    n->h=STRETCH; n->v=CENTER; n->name="";
    return n;
}
Node *add(Node *p,Node *n) {
    if (!n) return p;
    if (p->last) p->last->next=n;
    else p->first=n;
    p->last=n;
    return p;
}
Node *many(Kind kind,int count,Node **items) {
    Node *n=node(kind);
    for (int i=0;i<count;i++) add(n,items[i]);
    return n;
}
Node *space(void) { return node(K_SPACE); }
Node *scroll(const char *key,Node *body) {
    Node *n=node(K_SCROLL);
    if (body->v==CENTER) body->v=START;
    n->text=key; n->grow=1; n->v=STRETCH;
    return add(n,body);
}
Node *text(const char *s,float size,Tone tone) {
    Node *n=node(K_TEXT);
    n->text=s?s:""; n->font.size=size; n->tone=tone;
    return n;
}
Node *icon(const char *name,Tone tone,float size) {
    Node *n=node(K_ICON);
    n->text=name; n->tone=tone;
    return sized(n,size,size);
}
Node *mark(void) { return sized(node(K_MARK),30,30); }
Node *switcher(int on) { Node *n=sized(node(K_SWITCH),46,28); n->flag=on; return n; }
Node *field(const char *key,const char *name,const char *prompt,int limit,int secret) {
    Node *n=node(K_FIELD);
    n->text=key; n->name=name; n->prompt=prompt; n->limit=limit; n->flag=secret; n->min_h=50;
    return look(pad(n,13,0),T_SURFACE,T_STROKE,12);
}
Node *bold(Node *n) { n->font.bold=1; return n; }
Node *mono(Node *n) { n->font.mono=1; return n; }
Node *centered(Node *n) { n->font.center=1; return n; }
Node *single(Node *n) { n->font.single=1; return n; }
Node *margin(Node *n,float l,float t,float r,float b) { n->margin[0]=l; n->margin[1]=t; n->margin[2]=r; n->margin[3]=b; return n; }
Node *left(Node *n,float v) { n->margin[0]=v; return n; }
Node *top(Node *n,float v) { n->margin[1]=v; return n; }
Node *right(Node *n,float v) { n->margin[2]=v; return n; }
Node *bottom(Node *n,float v) { n->margin[3]=v; return n; }
Node *pads(Node *n,float l,float t,float r,float b) { n->pad[0]=l; n->pad[1]=t; n->pad[2]=r; n->pad[3]=b; return n; }
Node *pad(Node *n,float x,float y) { return pads(n,x,y,x,y); }
Node *look(Node *n,Tone back,Tone line,float radius) { n->back=back; n->line=line; n->radius=radius; return n; }
Node *sized(Node *n,float w,float h) { n->width=w; n->height=h; return n; }
Node *grow(Node *n) { n->grow=1; return n; }
Node *sides(Node *n,Side h,Side v) { n->h=h; n->v=v; return n; }
Node *on(Node *n,Act act) { n->on=act; return n; }
Node *off(Node *n,int v) { n->off=v; return n; }

/* ---- layout ---- */

#define EACH(n,k) for (Node *k=(n)->first;k;k=k->next)
static float outer_w(const Node *n) { return n->size_w+n->margin[0]+n->margin[2]; }
static float outer_h(const Node *n) { return n->size_h+n->margin[1]+n->margin[3]; }
static float frame_w(const Node *n) { return n->pad[0]+n->pad[2]; }
static float frame_h(const Node *n) { return n->pad[1]+n->pad[3]; }
static int growing(const Node *n) {
    int count=0;
    EACH(n,k) count+=k->grow;
    return max(count,1);
}
static void measure(Node *n,float offer) {
    float outer=n->width>=0?n->width:max(min(offer-n->margin[0]-n->margin[2],n->max_w),0);
    float room=max(outer-frame_w(n),0),w=0,h=0;
    if (n->kind==K_COL || n->kind==K_LAYERS || n->kind==K_SCROLL) {
        EACH(n,k) {
            measure(k,room);
            w=max(w,outer_w(k));
            h=n->kind==K_COL?h+outer_h(k):max(h,outer_h(k));
        }
    } else if (n->kind==K_ROW) {
        float rest=room;
        for (int pass=0;pass<2;pass++) {
            float share=rest/growing(n);
            EACH(n,k) {
                if (k->grow!=pass) continue;
                measure(k,pass?share:rest);
                if (!pass) rest=max(rest-outer_w(k),0);
                w+=outer_w(k); h=max(h,outer_h(k));
            }
        }
    } else if (n->kind==K_WRAP) {
        float x=0,y=0,line=0;
        EACH(n,k) {
            measure(k,room);
            if (x>0 && x+outer_w(k)>room) { x=0; y+=line; line=0; }
            x+=outer_w(k); w=max(w,x); line=max(line,outer_h(k));
        }
        h=y+line;
    } else if (n->kind==K_TEXT) {
        n->layout=gfx_layout(n->text,n->font,room,mem);
        w=n->layout.w; h=n->layout.h;
    }
    n->size_w=n->width>=0?n->width:min(max(w+frame_w(n),n->min_w),n->max_w);
    n->size_h=n->height>=0?n->height:max(h+frame_h(n),n->min_h);
}
static void fit(Side side,float from,float room,float own,float most,float *at,float *size) {
    *size=side==STRETCH?min(room,most):min(own,room);
    *at=side==START?from:side==END?from+room-*size:from+(room-*size)/2;
}
static void place(Node *n,Box slot) {
    const float *m=n->margin,*p=n->pad;
    float w=max(slot.w-m[0]-m[2],0),h=max(slot.h-m[1]-m[3],0);
    fit(n->width>=0 && n->h==STRETCH?CENTER:n->h,slot.x+m[0],w,n->size_w,n->max_w,&n->box.x,&n->box.w);
    fit(n->height>=0 && n->v==STRETCH?CENTER:n->v,slot.y+m[1],h,n->size_h,1e9f,&n->box.y,&n->box.h);
    Box in={n->box.x+p[0],n->box.y+p[1],max(n->box.w-frame_w(n),0),max(n->box.h-frame_h(n),0)};
    if (n->kind==K_COL) {
        float total=0,y=in.y;
        EACH(n,k) total+=outer_h(k);
        float share=(in.h-total)/growing(n);
        EACH(n,k) {
            Box b={in.x,y,in.w,max(outer_h(k)+(k->grow?share:0),0)};
            place(k,b);
            y+=b.h;
        }
    } else if (n->kind==K_ROW) {
        float fixed=0,x=in.x;
        EACH(n,k) if (!k->grow) fixed+=outer_w(k);
        float share=max((in.w-fixed)/growing(n),0);
        EACH(n,k) {
            Box b={x,in.y,k->grow?share:outer_w(k),in.h};
            place(k,b);
            x+=b.w;
        }
    } else if (n->kind==K_WRAP) {
        float x=0,y=0,line=0;
        EACH(n,k) {
            float a=outer_w(k),b=outer_h(k);
            if (x>0 && x+a>in.w) { x=0; y+=line; line=0; }
            Box c={in.x+x,in.y+y,a,b};
            place(k,c);
            x+=a; line=max(line,b);
        }
    } else if (n->kind==K_LAYERS) {
        EACH(n,k) place(k,in);
    } else if (n->kind==K_SCROLL) {
        in.h=max(outer_h(n->first),in.h);
        place(n->first,in);
    }
}
void view_layout(Node *n,float w,float h) {
    Box all={0,0,w,h};
    measure(n,w);
    place(n,all);
}

/* ---- scrolling ---- */

static struct { char key[48]; float value; } offsets[24];
static int offsetCount;
static int offset_of(const char *key) {
    for (int i=0;i<offsetCount;i++) if (!strncmp(offsets[i].key,key,47)) return i;
    return -1;
}
float view_offset(const char *key,float height,float content) {
    int i=offset_of(key);
    float most=max(content-height,0);
    return i<0?0:max(min(offsets[i].value,most),0);
}
void view_scroll(const char *key,float value) {
    int i=offset_of(key);
    if (i<0) {
        if (offsetCount==24) memmove(offsets,offsets+1,23*sizeof(offsets[0])),offsetCount--;
        i=offsetCount++;
        lstrcpynA(offsets[i].key,key,48);
    }
    offsets[i].value=value;
}
void view_unscroll(const char *key) {
    int i=offset_of(key);
    if (i>=0) offsets[i]=offsets[--offsetCount];
}
float view_content(const Node *n) { return n->first?outer_h(n->first):0; }
static float shift_of(const Node *n) {
    return n->kind==K_SCROLL?view_offset(n->text,n->box.h,view_content(n)):0;
}
int same_box(Box a,Box b) { return a.x==b.x && a.y==b.y && a.w==b.w && a.h==b.h; }

/* ---- drawing ---- */

typedef struct { int light; const char *(*typed)(const char*); } Pen;
static void draw(const Pen *pen,Node *n,Box clip,float dy,float alpha,unsigned under) {
    Box r=n->box;
    r.y-=dy;
    if (box_meet(r,clip).h<=0) return;
    int live=view.hovered && same_box(view.hover,n->box),focus=view.focused && same_box(view.focus,n->box);
    float state=1;
    if (n->off) state=.48f;
    else if (!n->on.f || n->hot) state=1;
    else if (view.down && same_box(view.pressed,n->box)) state=.68f;
    else if (live) state=.82f;
    alpha*=n->alpha*state;
    gfx_alpha(alpha);
    Tone behind[2]={n->hot && !n->off && (live || focus)?n->hot:T_NONE,n->back};
    for (int i=0;i<2;i++) {
        if (!behind[i]) continue;
        if (n->upper) {
            Box tall=r;
            tall.h+=n->radius;
            gfx_clip(box_meet(r,clip));
            gfx_fill(tall,n->radius,behind[i]);
            gfx_unclip();
        } else gfx_fill(r,n->radius,behind[i]);
        under=gfx_mix(gfx_argb(behind[i],pen->light),alpha,under);
    }
    int editing=n->kind==K_FIELD && view.editing && !strcmp(view.editing,n->text);
    if (n->line) gfx_border(r,n->radius,editing?T_ACCENT:n->line,editing?1.5f:1);
    if (n->on.f && !n->hot && focus) {
        Box ring={r.x-3,r.y-3,r.w+6,r.h+6};
        gfx_border(ring,max(n->radius,8),T_ACCENT,2);
    }
    switch (n->kind) {
    case K_TEXT:
        /* Text in a taller box, such as a button, sits in its middle. */
        gfx_text(&n->layout,r.x+n->pad[0],r.y+n->pad[1]+(r.h-frame_h(n)-n->layout.h)/2,r.w-frame_w(n),
                 n->tone,under,n->mark,n->marked);
        break;
    case K_ICON: gfx_icon(r,n->text,n->tone); break;
    case K_MARK: gfx_mark(r); break;
    case K_SWITCH: {
        float x=n->flag?r.x+22:r.x+2;
        Box track={r.x+5,r.y+7,36,14},shade={x-.5f,r.y+3.5f,23,23},knob={x,r.y+3,22,22};
        gfx_alpha(n->flag?alpha*.5f:alpha);
        gfx_fill(track,7,n->flag?T_ACCENT:T_TRACK);
        gfx_alpha(alpha*.2f);
        gfx_fill(shade,11.5f,T_SHADE);
        gfx_alpha(alpha);
        gfx_fill(knob,11,n->flag?T_WHITE:T_KNOB);
        break;
    }
    case K_FIELD: {
        if (editing) break;
        const char *value=pen->typed(n->text);
        Font font={16,0,0,0,1};
        if (*value && n->flag) {
            char *dots=mem(3*strlen(value)+1);
            for (const char *c=value;*c;c++) if ((*c&0xc0)!=0x80) strcat(dots,"\xe2\x97\x8f");
            value=dots;
        }
        Layout l=gfx_layout(*value?value:n->prompt,font,r.w-frame_w(n),mem);
        gfx_text(&l,r.x+n->pad[0],r.y+(r.h-l.h)/2,r.w,*value?T_INK:T_MUTED,under,0,0);
        break;
    }
    case K_SCROLL: {
        float content=view_content(n),offset=shift_of(n);
        Box area=box_meet(r,clip);
        gfx_clip(area);
        draw(pen,n->first,area,dy+offset,alpha,under);
        gfx_alpha(alpha);
        gfx_unclip();
        /* In the margin, so that it never covers the content. */
        if (content>r.h+1) {
            float h=max(r.h*r.h/content,32);
            Box bar={r.x+r.w+2,r.y+(r.h-h)*offset/(content-r.h),4,h};
            gfx_fill(bar,2,T_HANDLE);
        }
        break;
    }
    default: EACH(n,k) draw(pen,k,clip,dy,alpha,under);
    }
}
void view_draw(Node *n,Box clip,int light,const char *(*typed)(const char *key)) {
    Pen pen={light,typed};
    draw(&pen,n,clip,0,1,gfx_argb(T_BG,light));
}

/* ---- finding ---- */

/* 1: found, 2: covered */
static int hit(Node *n,float x,float y,float dy,Node **out) {
    Box r=n->box;
    r.y-=dy;
    if (n->ghost || !box_has(r,x,y)) return 0;
    if (n->off) return 2;
    Node *items[256];
    int count=0;
    for (Node *k=n->first;k;k=k->next) {
        if (count==256) { memmove(items,items+128,128*sizeof(Node*)); count=128; }
        Box b=k->box;
        b.y-=dy+shift_of(n);
        if (box_has(b,x,y)) items[count++]=k; /* the last is in front */
    }
    while (count--) {
        int found=hit(items[count],x,y,dy+shift_of(n),out);
        if (found) return found;
    }
    if (n->on.f || n->menu.f || n->kind==K_FIELD) { *out=n; return 1; }
    /* A surface hides whatever lies behind it. */
    return n->back && n->radius>=22?2:0;
}
Node *view_hit(Node *n,float x,float y) {
    Node *out=NULL;
    return n && hit(n,x,y,0,&out)==1?out:NULL;
}
static void stops(Node *n,float dy,Stop *out,int limit,int *count) {
    if (n->ghost || n->off) return;
    if (((n->on.f && *n->name) || n->kind==K_FIELD) && *count<limit) {
        out[*count].node=n;
        out[(*count)++].shift=dy;
    }
    EACH(n,k) stops(k,dy+shift_of(n),out,limit,count);
}
int view_stops(Node *n,Stop *out,int limit) {
    int count=0;
    if (n) stops(n,0,out,limit,&count);
    return count;
}
static int seek(Node *n,float dy,Found now,int (*test)(const Node*,const void*),const void *want,Found *out) {
    if (n->ghost) return 0;
    now.box=n->box;
    now.box.y-=dy;
    if (test(n,want)) { now.node=n; *out=now; return 1; }
    if (n->kind==K_SCROLL) {
        now.key=n->text; now.height=now.box.h; now.content=view_content(n);
        now.clip=box_meet(now.box,now.clip);
        dy+=shift_of(n);
    }
    EACH(n,k) if (seek(k,dy,now,test,want,out)) return 1;
    return 0;
}
int view_seek(Node *n,Box clip,int (*test)(const Node*,const void*),const void *want,Found *out) {
    Found now={0};
    now.clip=clip;
    return n && seek(n,0,now,test,want,out);
}
