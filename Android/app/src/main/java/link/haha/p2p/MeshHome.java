package link.haha.p2p;

import static link.haha.p2p.I18n.*;

import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.view.*;
import android.widget.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import static android.view.ViewGroup.LayoutParams.*;

final class MeshHome {
    final Shell ui;
    private final Handler main=new Handler(Looper.getMainLooper());
    private TextView title,hint,background;
    private ExitPanel exit;
    private Switch control;
    private boolean foreground,pendingRefresh,wasActive,asked;
    private String shown="";
    private final Runnable tick=new Runnable(){
        public void run(){
            if(!foreground||ui.isDestroyed()||ui.isFinishing())return;
            if(ui.api!=null && ui.api.expired && !ui.busy && ui.account!=null)ui.reset(SESSION_EXPIRED.t());
            update();
            if(pendingRefresh&&!ui.busy&&ui.tab==Shell.DEVICES&&ui.account!=null&&ui.modal==null){
                pendingRefresh=false;ui.reload();
            }
            ask();
            if(ui instanceof DevicePanel)((DevicePanel)ui).pollPresence();
            main.postDelayed(this,900);
        }
    };
    MeshHome(Shell s){ui=s;}
    void resume(){
        if(background!=null)background.setText(backgroundLabel());
        foreground=true;asked=false;main.removeCallbacks(tick);main.post(tick);
    }
    /** A request of the user center that needs an answer here. A closed question returns with the app. */
    private void ask(){
        Api api=ui.api;
        if(api==null||ui.account==null){asked=false;return;}
        String question=MeshVpn.asked(api);
        if(question==null){asked=false;return;}
        if(asked||ui.modal!=null)return;
        asked=true;
        ui.sheet(DEVICE_SETTINGS.t(),body->{
            ui.gap(body,8);body.addView(ui.txt(question,15,ui.muted,false));ui.gap(body,16);
            body.addView(ui.button(ALLOW.t(),true,()->{ui.close();MeshVpn.answer(api,true);}));
            ui.gap(body,9);
            body.addView(ui.button(REFUSE.t(),false,()->{ui.close();MeshVpn.answer(api,false);}));
        });
    }
    boolean inForeground(){return foreground;}
    void pause(){
        foreground=false;main.removeCallbacks(tick);
        if(ui instanceof DevicePanel)((DevicePanel)ui).pausePresence();
    }
    void reset(){pendingRefresh=wasActive=false;shown="";control=null;title=hint=background=null;exit=null;}
    void exitRow(LinearLayout parent){exit=new ExitPanel(ui,parent);}
    void showExits(){if(exit!=null)exit.open();}
    Switch toggle(){
        Switch s=new Switch(ui);
        s.setMinHeight(ui.dp(48));s.setShowText(false);
        s.setSwitchMinWidth(ui.dp(50));
        if(s.getThumbDrawable()!=null)s.getThumbDrawable().mutate().setTint(Ui.WHITE);
        if(s.getTrackDrawable()!=null)s.getTrackDrawable().mutate().setTintList(new ColorStateList(new int[][]{{android.R.attr.state_checked},{}},
            new int[]{Ui.PURPLE,ui.dark?0xff585562:0xffb5b3be}));
        return s;
    }
    void systemSettings(){
        try{ui.startActivity(new android.content.Intent("android.net.vpn.SETTINGS"));}
        catch(RuntimeException missing){ui.notifyUser(EXIT_SYSTEM_HINT.t());}
    }
    private String backgroundLabel(){return (Api23.unrestricted(ui)?BACKGROUND_RUN_ON:BACKGROUND_RUN_OFF).t();}
    // Ask Android directly while restricted. Once allowed, open the system list to change it back.
    private void backgroundSettings(){
        if(!Api23.unrestricted(ui)&&open("android.settings.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",true))return;
        if(!open("android.settings.IGNORE_BATTERY_OPTIMIZATION_SETTINGS",false)&&
            !open("android.settings.APPLICATION_DETAILS_SETTINGS",true))ui.notifyUser(BACKGROUND_RUN_MISSING.t());
    }
    private boolean open(String action,boolean own){
        Intent intent=new Intent(action);
        if(own)intent.setData(Uri.fromParts("package",ui.getPackageName(),null));
        try{ui.startActivity(intent);return true;}
        catch(RuntimeException missing){return false;}
    }
    private static final class Api23 {
        static boolean unrestricted(Context c){
            PowerManager power=(PowerManager)c.getSystemService(Context.POWER_SERVICE);
            return power!=null&&power.isIgnoringBatteryOptimizations(c.getPackageName());
        }
    }
    void reconnectOptions(LinearLayout parent){
        LinearLayout line=ui.row(),labels=ui.col(),interval=ui.row(),choices=ui.col();
        Switch enabled=toggle();
        enabled.setChecked(AutoReconnect.enabled(ui));
        enabled.setContentDescription(AUTO_RECONNECT.t());
        labels.addView(ui.txt(AUTO_RECONNECT.t(),15,ui.ink,true));
        ui.gap(labels,4);labels.addView(ui.small(AUTO_RECONNECT_HINT.t()));
        ui.flex(line,labels);ui.gap(line,12);line.addView(enabled);
        ui.pad(line,0,8);ui.tap(labels,0,8,0,enabled::performClick);
        parent.addView(line);
        TextView value=ui.txt(RETRY_SECONDS.f(AutoReconnect.seconds(ui)),15,ui.accent,true);
        ui.flex(interval,ui.txt(RETRY_INTERVAL.t(),15,ui.ink,true));
        interval.addView(value);ui.gap(interval,8);interval.addView(ui.glyph("next",ui.muted,16));
        interval.setMinimumHeight(ui.dp(48));interval.setVisibility(enabled.isChecked()?View.VISIBLE:View.GONE);
        choices.setVisibility(View.GONE);
        parent.addView(interval);parent.addView(choices);
        enabled.setOnCheckedChangeListener((button,on)->{
            AutoReconnect.save(ui,on,AutoReconnect.seconds(ui));
            choices.setVisibility(View.GONE);
            interval.setVisibility(on?View.VISIBLE:View.GONE);
            update();
        });
        ui.tap(interval,0,8,0,()->{
            if(choices.getVisibility()==View.VISIBLE){choices.setVisibility(View.GONE);return;}
            choices.removeAllViews();
            int selected=AutoReconnect.seconds(ui);
            for(int seconds:AutoReconnect.intervals()){
                ui.gap(choices,4);
                choices.addView(ui.button(RETRY_SECONDS.f(seconds)+(seconds==selected?CURRENT.t():""),seconds==selected,()->{
                    AutoReconnect.save(ui,enabled.isChecked(),seconds);
                    value.setText(RETRY_SECONDS.f(seconds));
                    choices.setVisibility(View.GONE);
                    update();
                }));
            }
            choices.setVisibility(View.VISIBLE);
        });
        if(Build.VERSION.SDK_INT>=24&&ui.api!=null&&ui.api.saved())
            ui.option(parent,EXIT_SYSTEM_SETTINGS.t(),EXIT_SYSTEM_HINT.t(),this::systemSettings);
        if(Build.VERSION.SDK_INT>=23)
            background=ui.option(parent,BACKGROUND_RUN.t(),backgroundLabel(),this::backgroundSettings);
    }
    void header(LinearLayout parent){
        LinearLayout words=ui.col();
        control=toggle();
        control.setOnClickListener(v->{
            control.setChecked(MeshVpn.active(ui.api));
            if(!ui.busy||MeshVpn.active(ui.api))ui.vpnToggle();
        });
        parent.addView(control);ui.gap(parent,10);
        words.setGravity(Gravity.CENTER_VERTICAL);
        words.setMinimumHeight(ui.dp(48));
        title=ui.single("",16,ui.ink,true);
        hint=ui.single("",13,ui.muted,false);
        words.addView(title);words.addView(hint);
        ui.tap(words,0,9,0,this::details);
        ui.flex(parent,words);
        update();
    }
    void update(){
        if(control==null||ui.api==null)return;
        if(exit!=null&&ui.tab==Shell.DEVICES)exit.refresh();
        boolean active=MeshVpn.active(ui.api);
        String ip=active?MeshVpn.address():"",message=MeshVpn.detail(ui.api);
        boolean online=!ip.isEmpty();
        if(wasActive && !active)pendingRefresh=true;
        wasActive=active;
        if(!shown.equals(ip)){shown=ip;pendingRefresh=true;}
        String label=ui.api.demo?DEMO.t():!ui.tunnelEnabled?MESH_NOT_ENABLED.t():
            online?pathLabel():active?CONNECTING.t():message.isEmpty()?DISCONNECTED.t():CONNECTION_STOPPED.t();
        String detail=ui.api.demo?ui.account:!ui.tunnelEnabled?CHECK_REQUIREMENTS.t():
            online?ip:!message.isEmpty()?message:ui.account;
        if(!title.getText().toString().equals(label))title.setText(label);
        if(!hint.getText().toString().equals(detail))hint.setText(detail);
        title.setTextColor(online?ui.green:active?ui.orange:ui.ink);
        control.setChecked(active);control.setEnabled(active||!ui.busy);
        control.setContentDescription(MeshVpn.systemManaged(ui.api)?EXIT_SYSTEM_SETTINGS.t():
            active?DISCONNECT_VPN.t():CONNECT_VPN.t());
    }
    private String pathLabel(){
        if(MeshVpn.exitEnded(ui.api))return EXIT_AUTH_ENDED.t();
        int selected=MeshVpn.exitChoice(ui.api);
        if(selected>0){
            ExitClient link=MeshVpn.exits(ui.api);
            if(!MeshVpn.fullTunnel(ui.api))return EXIT_CHECKING.t();
            if(link==null||link.target()!=selected||!link.ready(SystemClock.elapsedRealtime()))return EXIT_PAUSED.t();
            return exitPath(ui.api,selected).t();
        }
        return CONNECTED.t();
    }
    static I18n exitPath(Api api,int slot){
        MeshLink link=MeshVpn.session(api);
        return PeerPresence.describeExit(link==null?null:link.exitStatus(slot));
    }
    void details(){
        if(ui.api==null)return;
        ui.sheet(PRIVATE_NETWORK.t(),b->{
            boolean active=MeshVpn.active(ui.api);
            String ip=active?MeshVpn.address():"";
            if(ui.api.demo||!ui.tunnelEnabled){
                b.addView(ui.txt(ui.api.demo?DEMO_ACTIVE.t():UPDATE_SERVER.t(),18,ui.ink,true));ui.gap(b,10);
                b.addView(ui.small(ui.api.demo?DEMO_INSTRUCTIONS.t():
                    SERVER_INSTRUCTIONS.t()));
                return;
            }
            String state=MeshVpn.detail(ui.api);
            b.addView(ui.txt(ip.isEmpty()?(state.isEmpty()?DISCONNECTED.t():state):
                pathLabel(),17,ip.isEmpty()?ui.ink:ui.green,true));
            ui.gap(b,12);ui.info(b,SERVER.t(),ui.api.origin);
            boolean full=MeshVpn.fullTunnel(ui.api);
            ui.info(b,PRIVATE_IP.t(),ip);ui.info(b,ROUTE_ONLY.t(),full?EXIT_ROUTING.t():"10.203.0.0/16");
            if(ui.tab!=Shell.SETTINGS)reconnectOptions(b);
            if(!ip.isEmpty()){
                ui.info(b,DATA_SENT.t(),android.text.format.Formatter.formatShortFileSize(ui,MeshVpn.bytes(true)));
                ui.info(b,DATA_RECEIVED.t(),android.text.format.Formatter.formatShortFileSize(ui,MeshVpn.bytes(false)));
                ui.gap(b,6);
                LinearLayout actions=ui.row();
                ui.flex(actions,ui.button(COPY_IP.t(),false,()->ui.copy(ip,false)));ui.gap(actions,9);
                TextView result=ui.small(full?EXIT_TEST_TIP.t():PING_EXPLAIN.t());
                if(!full)ui.flex(actions,ui.button(TEST_LATENCY.t(),false,()->probe(ip,result)));
                b.addView(actions);ui.gap(b,10);b.addView(result);
            }
            ui.gap(b,16);
            b.addView(ui.small(full?EXIT_TRUST.t():MeshVpn.exitChoice(ui.api)==-1?EXIT_PROVIDE_NOTE.t():PRIVATE_SCOPE.t()));
            ui.gap(b,8);b.addView(ui.small(NETWORK_WARNING.t()));
            shareAction(b,this::details);
            ui.gap(b,18);
            b.addView(ui.button(MeshVpn.systemManaged(ui.api)?EXIT_SYSTEM_SETTINGS.t():active?DISCONNECT.t():CONNECT_VPN.t(),true,()->{
                ui.close();if(active==MeshVpn.active(ui.api))ui.vpnToggle();
            }));
        });
    }
    void shareAction(LinearLayout body,Runnable refresh){
        if(ui.api==null||ui.api.directScope()==null)return;
        ui.gap(body,12);
        body.addView(ui.button(SHARE_DIRECT.t()+" · "+sharingLabel(),false,()->sharingOptions(refresh)));
    }
    private static String label(DirectConsent.Mode mode){
        return (mode==DirectConsent.Mode.ALWAYS?SHARE_DIRECT_ALWAYS:
            mode==DirectConsent.Mode.ONCE?SHARE_DIRECT_ONCE:SHARE_DIRECT_DISABLED).t();
    }
    String sharingLabel(){return label(MeshVpn.sharingMode(ui,ui.api));}
    void sharingOptions(Runnable refresh){
        Api owner=ui.api;
        String key=owner==null?null:owner.directScope();
        if(key==null||ui.account==null){ui.notifyUser(SHARE_DIRECT_UNAVAILABLE.t());return;}
        MeshLink link=MeshVpn.session(owner);
        DirectConsent.Mode selected=MeshVpn.sharingMode(ui,owner);
        String identity=ui.account+" · "+owner.origin;
        ui.sheet(SHARE_DIRECT.t(),body->{
            ui.gap(body,8);
            body.addView(ui.txt(identity,14,ui.accent,true));ui.gap(body,10);
            body.addView(ui.small(SHARE_DIRECT_DURATION.t()));ui.gap(body,10);
            body.addView(ui.small(SHARE_DIRECT_PRIVACY.t()));
            for(DirectConsent.Mode mode:DirectConsent.Mode.values()){
                boolean always=mode==DirectConsent.Mode.ALWAYS;
                Runnable change=()->setConsent(owner,key,link,mode,refresh);
                TextView option=ui.button(label(mode),mode==selected,()->{
                    if(mode==DirectConsent.Mode.OFF)change.run();
                    else ui.confirm(SHARE_DIRECT.t(),identity+"\n\n"+(always?
                        SHARE_DIRECT_PRIVACY.t()+"\n\n"+SHARE_DIRECT_PERSIST.t():SHARE_DIRECT_NOTICE.t()),
                        always?SHARE_DIRECT_CONFIRM.t():SHARE_DIRECT_ON.t(),change);
                });
                option.setSelected(mode==selected);
                if(mode==DirectConsent.Mode.ONCE&&link==null){option.setEnabled(false);option.setAlpha(.45f);}
                ui.gap(body,10);body.addView(option);
            }
            ui.gap(body,10);
            if(link==null)body.addView(ui.small(SHARE_DIRECT_DISCONNECTED.t()));
            else if(selected!=DirectConsent.Mode.OFF)body.addView(ui.small(SHARE_DIRECT_AUTOMATIC.t()));
        });
    }
    private void setConsent(Api owner,String key,MeshLink link,DirectConsent.Mode mode,Runnable refresh){
        ui.close();
        if(ui.api!=owner||ui.account==null||!MeshVpn.sharingMode(ui,owner,key,link,mode)){
            ui.notifyUser(SHARE_DIRECT_UNAVAILABLE.t());
            return;
        }
        ui.notifyUser(SHARE_DIRECT.t()+" · "+label(mode));
        update();
        refresh.run();
    }
    private boolean testing;
    private void probe(String ip,TextView result){
        if(testing||!ip.equals(MeshVpn.address()))return;
        testing=true;result.setText(PING_START.t());
        ui.worker.execute(()->{
            String feedback;
            try(DatagramSocket socket=new DatagramSocket(null)){
                socket.bind(new InetSocketAddress(InetAddress.getByName(ip),0));
                socket.connect(InetAddress.getByName("10.203.255.254"),39991);
                socket.setSoTimeout(4000);
                byte[] random=new byte[16];new SecureRandom().nextBytes(random);
                StringBuilder challenge=new StringBuilder("HAHA-PING-");
                for(byte value:random)challenge.append(Character.forDigit(value>>4&15,16)).append(Character.forDigit(value&15,16));
                byte[] bytes=challenge.toString().getBytes(StandardCharsets.US_ASCII);
                long start=SystemClock.elapsedRealtime();
                socket.send(new DatagramPacket(bytes,bytes.length));
                DatagramPacket echo=new DatagramPacket(new byte[bytes.length+1],bytes.length+1);
                socket.receive(echo);
                long ms=SystemClock.elapsedRealtime()-start;
                if(echo.getLength()!=bytes.length||!Arrays.equals(bytes,Arrays.copyOf(echo.getData(),echo.getLength())))throw new java.io.IOException();
                feedback=PING_REPLY.f(ms);
            }catch(Exception e){feedback=NO_PING.t();}
            String display=feedback;
            main.post(()->{
                testing=false;
                if(!ui.isDestroyed()&&result.isAttachedToWindow())result.setText(ip.equals(MeshVpn.address())?display:RETEST.t());
            });
        });
    }
}
