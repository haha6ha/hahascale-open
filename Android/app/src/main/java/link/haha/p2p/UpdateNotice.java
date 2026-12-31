package link.haha.p2p;

import static link.haha.p2p.I18n.*;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInstaller;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.widget.LinearLayout;
import android.widget.Switch;
import java.io.*;
import java.util.concurrent.*;
import javax.net.ssl.HttpsURLConnection;
import org.json.JSONArray;
import org.json.JSONObject;

/** An optional check has its own worker and never queues behind, cancels or replaces login. */
final class UpdateNotice {
    private final Shell ui;
    private final Handler main=new Handler(Looper.getMainLooper());
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private boolean checking,manual;
    /** The last look of this run. Every start looks once, then every six hours. */
    private long last;
    private Release release;
    /** Percent of a running download, or -1. */
    private int percent=-1;
    /** A complete download that waits for the app to come back to the front. */
    private int ready=-1;
    private static final long MAX_APK=256L<<20;
    /** Receives the answers of the system installer. */
    private static UpdateNotice active;
    private final String[] words={"",""};
    private LinearLayout place;

    UpdateNotice(Shell ui){this.ui=ui;active=this;}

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
    /** The APK of a newer version. */
    private static final class Release {
        String version,source,sha256;
        long size;
    }
    // Only the Android version is actionable. Empty without a newer one. Ignore download URLs in files.
    private static Release latest(String source) throws Exception {
        JSONObject json=new JSONObject(fetch(ReleaseCheck.manifest(source)));
        if(json.getInt("schema")!=1)throw new IOException();
        JSONObject own=json.getJSONObject("android");
        JSONArray files=own.getJSONArray("files");
        Release r=new Release();
        r.source=source;
        String latest=own.getString("latest");
        if(!ReleaseCheck.newer(latest,ReleaseCheck.CURRENT))return r;
        for(int i=0;i<files.length();i++){
            JSONObject f=files.getJSONObject(i);
            if(!ReleaseCheck.apk(latest).equals(f.getString("name")))continue;
            r.version=latest;
            r.size=f.getLong("size");
            r.sha256=f.getString("sha256");
            if(r.size<=0 || r.size>MAX_APK || !r.sha256.matches("[0-9a-f]{64}"))throw new IOException();
            return r;
        }
        throw new IOException();
    }

    private static SharedPreferences prefs(Context context){return context.getSharedPreferences("release-check",Context.MODE_PRIVATE);}
    static boolean automatic(Context context){return prefs(context).getBoolean("automatic",true);}
    static boolean automatic(Context context,boolean on){return prefs(context).edit().putBoolean("automatic",on).commit();}
    static String source(Context context){return ReleaseCheck.GITHUB.equals(prefs(context).getString("source",""))?ReleaseCheck.GITHUB:ReleaseCheck.SITE;}
    void resume(){
        if(ready>=0)commit();
        if(BuildFlags.RELEASE)check(false);
    }
    void destroy(){worker.shutdownNow();if(active==this)active=null;}

    void check(boolean requested){
        if(worker.isShutdown() || (ui.api!=null && ui.api.demo))return;
        long now=System.currentTimeMillis();
        if(!requested && !(automatic(ui) && ReleaseCheck.due(now,last)))return;
        if(requested){
            manual=true;
            ui.notifyUser(UPDATE_CHECKING.t());
        }
        if(checking || percent>=0)return;
        last=now;
        checking=true;
        String source=source(ui);
        worker.execute(()->{
            try{
                Release result=latest(source);
                String[] text=result.version==null?null:notice();
                main.post(()->complete(source,result,text));
            }catch(Exception unavailable){
                main.post(()->complete(source,null,null));
            }
        });
    }
    private void complete(String source,Release found,String[] text){
        if(worker.isShutdown())return;
        checking=false;
        if(!source.equals(source(ui))){
            // Chosen anew in the meantime.
            last=0;check(manual);return;
        }
        if(manual && (found==null || found.version==null) && ui.mesh.inForeground() && ui.tab==Shell.SETTINGS && ui.account!=null)
            ui.notifyUser(found==null?UPDATE_FAILED.t():UPDATE_CURRENT.t());
        manual=false;
        if(found==null)return;
        release=found.version==null?null:found;
        if(text!=null)System.arraycopy(text,0,words,0,2);
        draw();
    }
    private void install(){
        Release r=release;
        if(r==null || percent>=0)return;
        percent=0;draw();
        PackageInstaller installer=ui.getPackageManager().getPackageInstaller();
        worker.execute(()->{
            int id=-1;
            I18n problem=UPDATE_DOWNLOAD_FAILED;
            try{
                for(PackageInstaller.SessionInfo old:installer.getMySessions())installer.abandonSession(old.getSessionId());
                PackageInstaller.SessionParams params=new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
                params.setAppPackageName(ui.getPackageName());
                params.setSize(r.size);
                id=installer.createSession(params);
                try(PackageInstaller.Session session=installer.openSession(id);OutputStream out=session.openWrite("hahascale",0,r.size)){
                    ReleaseCheck.save(ReleaseCheck.download(r.source,r.version),r.size,r.sha256,out,url->(HttpsURLConnection)url.openConnection(),
                        n->main.post(()->{if(percent>=0 && percent!=n){percent=n;draw();}}));
                    session.fsync(out);
                }
                int done=id;
                main.post(()->{
                    if(worker.isShutdown())return;
                    percent=-1;ready=done;draw();
                    if(ui.mesh.inForeground())commit();
                });
                return;
            }catch(StreamCorruptedException changed){problem=UPDATE_CHECKSUM;}
            catch(Exception failed){/* Reported below. */}
            if(id>=0)try{installer.abandonSession(id);}catch(RuntimeException gone){/* Nothing left. */}
            I18n text=problem;
            main.post(()->{
                if(worker.isShutdown())return;
                percent=-1;draw();ui.notifyUser(text.t());
            });
        });
    }
    /** The system asks the user, and accepts only a package with the same signature. */
    private void commit(){
        int id=ready;
        ready=-1;
        try(PackageInstaller.Session session=ui.getPackageManager().getPackageInstaller().openSession(id)){
            int flags=PendingIntent.FLAG_UPDATE_CURRENT|(Build.VERSION.SDK_INT>=31?PendingIntent.FLAG_MUTABLE:0);
            session.commit(PendingIntent.getBroadcast(ui,id,new Intent(ui,Answer.class),flags).getIntentSender());
        }catch(IOException|RuntimeException failed){ui.notifyUser(UPDATE_INSTALL_FAILED.t());}
    }
    /** Not exported, so only the system installer reaches it. */
    public static final class Answer extends BroadcastReceiver {
        @Override public void onReceive(Context context,Intent answer){
            int status=answer.getIntExtra(PackageInstaller.EXTRA_STATUS,PackageInstaller.STATUS_FAILURE);
            if(status==PackageInstaller.STATUS_PENDING_USER_ACTION){
                Intent ask=answer.getParcelableExtra(Intent.EXTRA_INTENT);
                if(ask!=null)context.startActivity(ask.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            }else if(status!=PackageInstaller.STATUS_SUCCESS && status!=PackageInstaller.STATUS_FAILURE_ABORTED && active!=null)
                active.ui.notifyUser(UPDATE_INSTALL_FAILED.t());
        }
    }
    private void later(){release=null;last=System.currentTimeMillis();draw();}

    /** The notice sits inside the page. It takes no focus and covers nothing. */
    void place(LinearLayout parent){
        place=ui.col();
        parent.addView(place,LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT);
        draw();
    }
    private void draw(){
        if(place==null)return;
        place.removeAllViews();
        if(release==null || (ui.api!=null && ui.api.demo)){ui.pad(place,0,0);return;}
        ui.pad(place,12,8);
        LinearLayout card=ui.col(),actions=ui.row();
        ui.pad(card,14,14);
        card.setBackground(ui.fill(ui.card,16,ui.line));
        card.addView(ui.txt(UPDATE_AVAILABLE.f(release.version),15,ui.ink,true));
        String text=words["en".equals(I18n.language())?1:0];
        if(!text.isEmpty()){ui.gap(card,6);card.addView(ui.txt(text,14,ui.muted,false));}
        ui.gap(card,10);
        if(percent>=0)card.addView(ui.txt(UPDATE_DOWNLOADING.f(percent+"%"),14,ui.accent,false));
        else {
            ui.flex(actions,ui.button(UPDATE_NOW.t(),true,this::install));
            ui.gap(actions,8);
            actions.addView(ui.button(UPDATE_LATER.t(),false,this::later));
            card.addView(actions);
        }
        place.addView(card);
    }

    void option(LinearLayout parent){
        LinearLayout line=ui.row(),labels=ui.col();
        Switch enabled=ui.mesh.toggle();
        enabled.setChecked(automatic(ui));
        enabled.setContentDescription(UPDATE_AUTO.t());
        labels.addView(ui.txt(UPDATE_AUTO.t(),15,ui.ink,true));
        ui.gap(labels,4);labels.addView(ui.small(UPDATE_AUTO_HINT.t()));
        ui.flex(line,labels);ui.gap(line,12);line.addView(enabled);
        ui.pad(line,0,8);ui.tap(labels,0,8,0,enabled::performClick);
        parent.addView(line);
        enabled.setOnCheckedChangeListener((button,on)->{
            prefs(ui).edit().putBoolean("automatic",on).apply();
            if(!on){release=null;draw();}
            else if(BuildFlags.RELEASE)check(false);
        });
        ui.option(parent,UPDATE_SOURCE.t(),sourceName(source(ui)),this::sources);
    }
    private static String sourceName(String source){return ReleaseCheck.GITHUB.equals(source)?"GitHub":UPDATE_SITE.t();}
    private void sources(){
        ui.sheet(UPDATE_SOURCE.t(),body->{
            body.addView(ui.small(UPDATE_SOURCE_HINT.t()));
            for(String source:new String[]{ReleaseCheck.SITE,ReleaseCheck.GITHUB}){
                ui.gap(body,10);
                body.addView(ui.button(sourceName(source),source.equals(source(ui)),()->{
                    ui.close();
                    prefs(ui).edit().putString("source",source).apply();
                    release=null;last=0;
                    ui.render();
                    if(BuildFlags.RELEASE)check(false);
                }));
            }
        });
    }
}
