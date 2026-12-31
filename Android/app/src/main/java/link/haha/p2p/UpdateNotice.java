package link.haha.p2p;

import static link.haha.p2p.I18n.*;
import android.content.SharedPreferences;
import android.os.Handler;
import android.os.Looper;
import android.util.JsonReader;
import android.util.JsonToken;
import android.widget.LinearLayout;
import android.widget.Switch;
import java.io.*;
import java.util.concurrent.*;
import javax.net.ssl.HttpsURLConnection;
import org.json.JSONObject;

/** An optional check has its own worker and never queues behind, cancels or replaces login. */
final class UpdateNotice {
    private final Shell ui;
    private final Handler main=new Handler(Looper.getMainLooper());
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private boolean checking,manual;
    /** The last look of this run. Every start looks once, then every six hours. */
    private long last;
    private String version;
    private final String[] words={"",""};
    private LinearLayout place;

    UpdateNotice(Shell ui){this.ui=ui;}

    private static String fetch(String address) throws IOException {
        return ReleaseCheck.fetch(address,url->(HttpsURLConnection)url.openConnection());
    }
    // The administrator's words about the new version. Without them the version is enough.
    private static String[] notice() {
        try{
            JSONObject own=new JSONObject(fetch(ReleaseCheck.NOTICE)).getJSONObject("android");
            String zh=own.optString("zh"),en=own.optString("en");
            return new String[]{zh.isEmpty()?en:zh,en.isEmpty()?zh:en};
        }catch(Exception unavailable){return new String[]{"",""};}
    }
    // Only the Android version is actionable. In particular, ignore download URLs in files.
    private static String latest() throws IOException {
        String json=fetch(ReleaseCheck.MANIFEST);
        String latest=null;
        boolean schema=false,android=false,files=false;
        try(JsonReader in=new JsonReader(new StringReader(json))){
            in.beginObject();
            while(in.hasNext()){
                String key=in.nextName();
                if("schema".equals(key)){
                    if(schema || in.peek()!=JsonToken.NUMBER || !"1".equals(in.nextString()))throw new IOException();
                    schema=true;
                }else if("android".equals(key)){
                    if(android)throw new IOException();
                    android=true;
                    in.beginObject();
                    while(in.hasNext()){
                        String field=in.nextName();
                        if("latest".equals(field)){
                            if(latest!=null || in.peek()!=JsonToken.STRING)throw new IOException();
                            latest=in.nextString();
                        }else{
                            if("files".equals(field)){
                                if(files || in.peek()!=JsonToken.BEGIN_ARRAY)throw new IOException();
                                files=true;
                            }
                            in.skipValue();
                        }
                    }
                    in.endObject();
                }else in.skipValue();
            }
            in.endObject();
            if(!schema || !files || latest==null || in.peek()!=JsonToken.END_DOCUMENT)throw new IOException();
        }
        return ReleaseCheck.newer(latest,ReleaseCheck.CURRENT)?latest:"";
    }

    private SharedPreferences prefs(){return ui.getSharedPreferences("release-check",Shell.MODE_PRIVATE);}
    private boolean automatic(){return prefs().getBoolean("automatic",true);}
    void resume(){if(BuildFlags.RELEASE)check(false);}
    void destroy(){worker.shutdownNow();}

    void check(boolean requested){
        if(worker.isShutdown() || (ui.api!=null && ui.api.demo))return;
        long now=System.currentTimeMillis();
        if(!requested && !(automatic() && ReleaseCheck.due(now,last)))return;
        if(requested){
            manual=true;
            ui.notifyUser(UPDATE_CHECKING.t());
        }
        if(checking)return;
        last=now;
        checking=true;
        worker.execute(()->{
            try{
                String result=latest();
                String[] text=result.isEmpty()?null:notice();
                main.post(()->complete(result,text));
            }catch(Exception unavailable){
                main.post(()->complete(null,null));
            }
        });
    }
    private void complete(String found,String[] text){
        if(worker.isShutdown())return;
        checking=false;
        if(manual && (found==null || found.isEmpty()) && ui.mesh.inForeground() && ui.tab==Shell.SETTINGS && ui.account!=null)
            ui.notifyUser(found==null?UPDATE_FAILED.t():UPDATE_CURRENT.t());
        manual=false;
        if(found==null)return;
        version=found.isEmpty()?null:found;
        if(text!=null)System.arraycopy(text,0,words,0,2);
        draw();
    }
    private void later(){version=null;last=System.currentTimeMillis();draw();}

    /** The notice sits inside the page. It takes no focus and covers nothing. */
    void place(LinearLayout parent){
        place=ui.col();
        parent.addView(place,LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT);
        draw();
    }
    private void draw(){
        if(place==null)return;
        place.removeAllViews();
        if(version==null || (ui.api!=null && ui.api.demo)){ui.pad(place,0,0);return;}
        ui.pad(place,12,8);
        LinearLayout card=ui.col(),actions=ui.row();
        ui.pad(card,14,14);
        card.setBackground(ui.fill(ui.card,16,ui.line));
        card.addView(ui.txt(UPDATE_AVAILABLE.f(version),15,ui.ink,true));
        String text=words["en".equals(I18n.language())?1:0];
        if(!text.isEmpty()){ui.gap(card,6);card.addView(ui.txt(text,14,ui.muted,false));}
        ui.gap(card,10);
        ui.flex(actions,ui.button(UPDATE_WEB.t(),true,()->{later();ui.openDownloads();}));
        ui.gap(actions,8);
        actions.addView(ui.button(UPDATE_LATER.t(),false,this::later));
        card.addView(actions);
        place.addView(card);
    }

    void option(LinearLayout parent){
        LinearLayout line=ui.row(),labels=ui.col();
        Switch enabled=ui.mesh.toggle();
        enabled.setChecked(automatic());
        enabled.setContentDescription(UPDATE_AUTO.t());
        labels.addView(ui.txt(UPDATE_AUTO.t(),15,ui.ink,true));
        ui.gap(labels,4);labels.addView(ui.small(UPDATE_AUTO_HINT.t()));
        ui.flex(line,labels);ui.gap(line,12);line.addView(enabled);
        ui.pad(line,0,8);ui.tap(labels,0,8,0,enabled::performClick);
        parent.addView(line);
        enabled.setOnCheckedChangeListener((button,on)->{
            prefs().edit().putBoolean("automatic",on).apply();
            if(!on){version=null;draw();}
            else if(BuildFlags.RELEASE)check(false);
        });
    }
}
