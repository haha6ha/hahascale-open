package link.haha.p2p;

import static link.haha.p2p.I18n.*;

import android.app.*;
import android.content.*;
import android.content.res.*;
import android.graphics.*;
import android.graphics.drawable.*;
import android.os.*;
import android.text.*;
import android.view.*;
import android.view.inputmethod.InputMethodManager;
import android.widget.*;

import java.util.TimeZone;
import static android.view.ViewGroup.LayoutParams.*;

abstract class Ui extends Activity {
    // D8 converts lambdas to classes. java.util.function itself requires API 24.
    interface Result<T> { void accept(T value); }
    static final int PURPLE=0xFFA71AFF, WHITE=0xFFFFFFFF;
    int bg, card, ink, muted, line, accent, soft, red, green, orange;
    // A read may take a long time to fail offline. It shows progress but must not lock the screen.
    boolean wide, rail, dark, busy, reading;
    boolean blocked(){return busy&&!reading;}
    Dialog modal;

    void metrics() {
        Configuration c=getResources().getConfiguration();
        wide = c.screenWidthDp>=760 && c.screenHeightDp>=440;
        rail = wide || c.screenWidthDp>=540 && c.screenHeightDp<440;
        String theme=themePreference();
        dark = "dark".equals(theme) || !"light".equals(theme)
            && (c.uiMode & Configuration.UI_MODE_NIGHT_MASK)==Configuration.UI_MODE_NIGHT_YES;
        bg=dark?0xFF131217:0xFFF7F7FA;
        card=dark?0xFF201F26:WHITE;
        ink=dark?0xFFF7F5FA:0xFF211D28;
        muted=dark?0xFFB3B0BF:0xFF66616F;
        line=dark?0xFF37343F:0xFFE7E4EC;
        accent=dark?0xFFDBA5FF:0xFF8720CD;
        soft=dark?0xFF392449:0xFFF4E8FF;
        green=dark?0xFF62D7AD:0xFF087754;
        orange=dark?0xFFFBC670:0xFF986103;
        red=dark?0xFFFF9297:0xFFB53941;
    }

    // "" follows the device, "light" or "dark" is the user's choice.
    String themePreference() {
        return getSharedPreferences(I18n.PREFS,MODE_PRIVATE).getString(I18n.THEME_KEY,"");
    }
    int dp(float n){return Math.round(n*getResources().getDisplayMetrics().density);}
    int limitedWidth(int maxDp,int marginDp) {
        return Math.max(1,Math.min(dp(maxDp),getResources().getDisplayMetrics().widthPixels-dp(marginDp)));
    }
    TextWatcher watcher(Result<String> next) {
        return new TextWatcher() {
            public void beforeTextChanged(CharSequence s,int start,int count,int after){}
            public void onTextChanged(CharSequence s,int start,int before,int count){}
            public void afterTextChanged(Editable e){next.accept(e.toString());}
        };
    }
    LinearLayout box(boolean horizontal) {
        LinearLayout v=new LinearLayout(this);
        v.setOrientation(horizontal?LinearLayout.HORIZONTAL:LinearLayout.VERTICAL);
        if (horizontal) v.setGravity(Gravity.CENTER_VERTICAL);
        return v;
    }
    LinearLayout col(){return box(false);}
    LinearLayout row(){return box(true);}
    void pad(View v,int x,int y) {v.setPadding(dp(x),dp(y),dp(x),dp(y));}
    void gap(LinearLayout v,int size) {
        int n=dp(size);
        v.addView(new Space(this),n,n);
    }
    void flex(LinearLayout parent,View child) {
        parent.addView(child,parent.getOrientation()==LinearLayout.HORIZONTAL?
            new LinearLayout.LayoutParams(0,WRAP_CONTENT,1):new LinearLayout.LayoutParams(MATCH_PARENT,0,1));
    }
    GradientDrawable fill(int color,int radius,int border) {
        GradientDrawable d=new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radius));
        if (border!=0) d.setStroke(Math.max(1,dp(.8f)),border);
        return d;
    }
    void tap(View v,int color,int radius,int border,Runnable action) {
        v.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33BB78E8),fill(color,radius,border),fill(WHITE,radius,0)));
        v.setFocusable(true);
        v.setOnClickListener(x->{
            if (!blocked() && !isFinishing() && !isDestroyed() && x.isAttachedToWindow()) action.run();
        });
    }
    TextView txt(String value,int size,int color,boolean bold) {
        TextView t=new TextView(this);
        t.setText(value);
        t.setTextColor(color);
        t.setTextSize(size);
        t.setIncludeFontPadding(false);
        t.setLineSpacing(dp(2),1);
        if (bold) t.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        return t;
    }
    TextView title(String s){return txt(s,22,ink,true);}
    TextView small(String s){return txt(s,13,muted,false);}
    TextView single(String s,int size,int color,boolean bold) {
        TextView t=txt(s,size,color,bold);
        t.setSingleLine(true); t.setEllipsize(TextUtils.TruncateAt.END);
        return t;
    }
    // Returns the hint so a row can refresh its state in place.
    TextView option(LinearLayout group,String name,String hint,Runnable action) {
        LinearLayout r=row();pad(r,0,9);r.setMinimumHeight(dp(54));
        LinearLayout texts=col();texts.addView(txt(name,15,ink,true));
        TextView note=small(hint);
        if (!hint.isEmpty()) {gap(texts,4);texts.addView(note);}
        flex(r,texts);r.addView(glyph("next",muted,16));tap(r,0,8,0,action);
        group.addView(r);
        return note;
    }
    TextView button(String name,boolean primary,Runnable task) {
        TextView v=txt(name,15,primary?WHITE:accent,true);
        v.setGravity(Gravity.CENTER);
        v.setMinHeight(dp(48));
        pad(v,12,11);
        tap(v,primary?PURPLE:soft,13,0,task);
        v.setAccessibilityDelegate(new View.AccessibilityDelegate(){
            @Override public void onInitializeAccessibilityNodeInfo(View view,android.view.accessibility.AccessibilityNodeInfo info){
                super.onInitializeAccessibilityNodeInfo(view,info);
                info.setClassName(Button.class.getName());
            }
        });
        return v;
    }
    TextView chip(String name,boolean active,Runnable task) {
        TextView v=txt(name,14,active?accent:muted,active);
        v.setSelected(active);
        v.setGravity(Gravity.CENTER);
        pad(v,13,9);
        v.setMinHeight(dp(42));
        tap(v,active?soft:card,22,active?0:line,task);
        return v;
    }
    EditText input(String placeholder,String value,int size,boolean secret) {
        EditText t=new EditText(this);
        t.setSingleLine(true);
        t.setInputType(InputType.TYPE_CLASS_TEXT | (secret?InputType.TYPE_TEXT_VARIATION_PASSWORD:InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS));
        if (Build.VERSION.SDK_INT>=26)
            t.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        t.setSaveEnabled(false);
        t.setFilters(new InputFilter[]{new InputFilter.LengthFilter(size)});
        t.setTextSize(16);
        t.setTextColor(ink);
        t.setHintTextColor(muted);
        t.setHint(placeholder);
        t.setText(value);
        t.setMinHeight(dp(50));
        pad(t,14,11);
        t.setBackground(fill(card,12,line));
        t.setOnFocusChangeListener((v,has)->v.setBackground(fill(card,12,has?PURPLE:line)));
        return t;
    }
    EditText field(LinearLayout parent,String description,String hint,String initial,int size,boolean password) {
        gap(parent,15);
        parent.addView(txt(description,13,ink,true));
        gap(parent,6);
        EditText t=input(hint,initial,size,password);
        t.setContentDescription(description);
        parent.addView(t);
        return t;
    }
    String value(EditText t){return t.getText().toString().trim();}
    void hideKeyboard() {
        View view=getCurrentFocus();
        if (view!=null) {
            InputMethodManager input=(InputMethodManager)getSystemService(INPUT_METHOD_SERVICE);
            if (input!=null) input.hideSoftInputFromWindow(view.getWindowToken(),0);
            view.clearFocus();
        }
    }
    ScrollView scroll(View child) {
        ScrollView scroll=new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        scroll.addView(child,new FrameLayout.LayoutParams(MATCH_PARENT,WRAP_CONTENT));
        return scroll;
    }
    void info(LinearLayout group,String label,String detail) {
        if (detail.isEmpty()) return;
        LinearLayout line=row();
        pad(line,0,9);
        line.addView(small(label));
        gap(line,12);
        TextView v=txt(detail,14,ink,false);
        v.setGravity(Gravity.END);
        flex(line,v);
        group.addView(line);
    }
    String date(String time) {
        return Rules.localTime(time,TimeZone.getDefault());
    }
    ImageView logo() {
        ImageView logo=new ImageView(this);
        logo.setImageResource(R.drawable.mark);
        return logo;
    }
    void notifyUser(String text) {Toast.makeText(this,text,Toast.LENGTH_SHORT).show();}
    private static final class Api24 {
        static void sensitive(ClipData clip) {
            PersistableBundle extras=new PersistableBundle();
            extras.putBoolean("android.content.extra.IS_SENSITIVE",true);
            clip.getDescription().setExtras(extras);
        }
    }
    void copy(String content,boolean sensitive) {copy(content,sensitive,false);}
    void copy(String content,boolean sensitive,boolean loginCode) {
        try {
            ClipData clip=ClipData.newPlainText(loginCode?DEVICE_SIGN_IN.t():sensitive?CLIP_INVITE.t():CLIP_IP.t(),content);
            if (sensitive && Build.VERSION.SDK_INT>=24) Api24.sensitive(clip);
            android.content.ClipboardManager clipboard=(android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE);
            if (clipboard==null) {notifyUser(NO_CLIPBOARD.t());return;}
            clipboard.setPrimaryClip(clip);
            if (Build.VERSION.SDK_INT < 33) notifyUser(loginCode?DEVICE_SIGN_IN_COPIED.t():sensitive?INVITE_COPIED.t():IP_COPIED.t());
        } catch (SecurityException restricted) {notifyUser(CLIPBOARD_RESTRICTED.t());}
        catch (IllegalStateException unavailable) {notifyUser(CLIPBOARD_BUSY.t());}
    }

    void close() {if (modal!=null) modal.dismiss();modal=null;}
    void sizeDialog(Window w) {
        if (w==null) return;
        WindowManager.LayoutParams p=w.getAttributes();
        p.width=limitedWidth(490,24);p.height=WRAP_CONTENT;
        p.gravity=wide?Gravity.CENTER:Gravity.BOTTOM|Gravity.CENTER_HORIZONTAL;
        p.y=wide?0:dp(12);w.setAttributes(p);
    }
    void sheet(String name,Result<LinearLayout> create) {
        if (isFinishing() || isDestroyed()) return;
        hideKeyboard();
        close();
        Dialog dialog=new Dialog(this);
        modal=dialog;
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        Window w=dialog.getWindow();
        w.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
        w.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        LinearLayout body=col();
        body.setBackground(fill(card,22,0));
        pad(body,20,16);
        LinearLayout header=row();
        flex(header,title(name));
        header.addView(iconButton("close",CLOSE.t(),muted,this::close));
        body.addView(header);
        create.accept(body);
        dialog.setContentView(scroll(body));
        dialog.setOnDismissListener(x->{if (modal==dialog) modal=null;});
        try {
            dialog.show();
            sizeDialog(w);
        } catch (WindowManager.BadTokenException staleWindow) {
            modal=null;
            if (!isFinishing() && !isDestroyed()) notifyUser(STALE_WINDOW.t());
        }
    }
    void confirm(String heading,String text,String label,Runnable action) {
        sheet(heading,body->{
            gap(body,8);body.addView(txt(text,15,muted,false));gap(body,20);
            body.addView(button(label,true,action));
        });
    }

    View iconButton(String key,String label,int color,Runnable action) {
        View icon=glyph(key,color,21);
        icon.setMinimumHeight(dp(48));icon.setMinimumWidth(dp(48));
        icon.setContentDescription(label);
        tap(icon,0,24,0,action);
        return icon;
    }
    View glyph(String key,int color,int size) {
        return new View(this) {
            final Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
            @Override public void onInitializeAccessibilityNodeInfo(android.view.accessibility.AccessibilityNodeInfo info){
                super.onInitializeAccessibilityNodeInfo(info);
                if(isClickable())info.setClassName(Button.class.getName());
            }
            @Override protected void onMeasure(int width,int height) {
                setMeasuredDimension(resolveSize(Math.max(dp(size),getMinimumWidth()),width),
                    resolveSize(Math.max(dp(size),getMinimumHeight()),height));
            }
            void circle(Canvas c,float x,float y,float r) {c.drawCircle(x,y,r,p);}
            void line(Canvas c,float x,float y,float x1,float y1) {c.drawLine(x,y,x1,y1,p);}
            void rect(Canvas c,float x,float y,float x1,float y1) {c.drawRoundRect(x,y,x1,y1,2,2,p);}
            @Override protected void onDraw(Canvas c) {
                int n=dp(size);
                c.translate((getWidth()-n)/2f,(getHeight()-n)/2f);
                c.scale(n/24f,n/24f);
                p.setColor(color);p.setStyle(Paint.Style.STROKE);p.setStrokeWidth(1.85f);
                p.setStrokeCap(Paint.Cap.ROUND);p.setStrokeJoin(Paint.Join.ROUND);
                switch (key) {
                    case "back":line(c,4,12,20,12);line(c,4,12,11,5);line(c,4,12,11,19);break;
                    case "ping":
                        for(int r:new int[]{6,10}){
                            c.drawArc(12-r,12-r,12+r,12+r,-44,88,false,p);
                            c.drawArc(12-r,12-r,12+r,12+r,136,88,false,p);
                        }
                        p.setStyle(Paint.Style.FILL);circle(c,12,12,2.3f);break;
                    case "pin":
                        line(c,7,3,17,3);line(c,8,3,8,11);line(c,16,3,16,11);
                        line(c,8,11,5,15);line(c,16,11,19,15);line(c,5,15,19,15);
                        line(c,12,15,12,22);break;
                    case "filter":line(c,3,5,21,5);line(c,6,12,18,12);line(c,9,19,15,19);break;
                    case "close":line(c,6,6,18,18);line(c,6,18,18,6);break;
                    case "device":rect(c,2,4,22,17);line(c,12,17,12,20);line(c,8,20,16,20);break;
                    case "mobile":rect(c,6,2,18,22);line(c,11,19,13,19);break;
                    case "server":rect(c,3,4,21,11);rect(c,3,13,21,20);line(c,6,7.5f,7,7.5f);line(c,6,16.5f,7,16.5f);break;
                    case "refresh":c.drawArc(4,4,20,20,-42,307,false,p);line(c,20,3,20,9);line(c,20,9,14,9);break;
                    case "globe":
                        circle(c,12,12,9.5f);
                        c.drawOval(8,2.5f,16,21.5f,p);
                        line(c,2.5f,12,21.5f,12);
                        break;
                    case "search":circle(c,10,10,7);line(c,15,15,21,21);break;
                    case "copy":rect(c,8,8,21,21);line(c,4,15,3,14);line(c,3,14,3,4);line(c,3,4,4,3);line(c,4,3,14,3);line(c,14,3,15,4);break;
                    case "share":circle(c,5,12,3);circle(c,18,5,3);circle(c,18,19,3);line(c,8,10,15,6);line(c,8,14,15,18);break;
                    case "settings":
                        circle(c,12,12,3);circle(c,12,12,8);
                        for(int i=0;i<8;i++){line(c,12,2,12,4);c.rotate(45,12,12);}break;
                    case "star":
                        Path path=new Path();
                        for (int i=0;i<10;i++) {
                            double a=i*Math.PI/5,r=i%2==0?10:5;
                            float x=(float)(12+Math.sin(a)*r),y=(float)(12-Math.cos(a)*r);
                            if (i==0) path.moveTo(x,y);else path.lineTo(x,y);
                        }
                        path.close();p.setStyle(Paint.Style.FILL);c.drawPath(path,p);break;
                    case "next":line(c,9,6,15,12);line(c,15,12,9,18);break;
                }
            }
        };
    }
}
