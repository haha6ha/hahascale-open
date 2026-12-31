package link.haha.p2p;

import static link.haha.p2p.I18n.*;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.view.*;
import android.widget.*;
import org.json.JSONObject;

/** Tied to the result sheet. Closing it cancels pending requests. */
final class PeerPingPanel implements Runnable, View.OnAttachStateChangeListener {
    private final DevicePanel ui;
    private final String ip;
    private final boolean shared,exit;
    private final JSONObject peer;
    private final Runnable changed=this::presence;
    private I18n blocked;
    private final SharedPreferences preferences;
    private final LinearLayout choices;
    private final TextView[] labels=new TextView[MeshPing.RECENT],cells=new TextView[MeshPing.RECENT];
    private final TextView progress,summary,times,note,action,route,hint,address;
    private MeshPing connection;
    private MeshPing.Test test;
    private int count;
    private long shown;

    static void show(DevicePanel ui,JSONObject peer){
        ui.sheet(PING_DEVICE.t(),body->new PeerPingPanel(ui,body,peer));
    }
    private PeerPingPanel(DevicePanel ui,LinearLayout body,JSONObject peer){
        this.ui=ui;this.peer=peer;this.ip=peer.optString("ip");
        shared=peer.optBoolean("shared");exit=DevicePanel.hasExit(peer);
        String name=peer.optString("name");
        preferences=ui.getSharedPreferences("peer-ping",Shell.MODE_PRIVATE);
        count=preferences.getInt("count",MeshPing.DEFAULT_COUNT);
        if(!MeshPing.validCount(count))count=MeshPing.DEFAULT_COUNT;

        ui.gap(body,8);
        body.addView(ui.single(name,19,ui.ink,true));
        ui.gap(body,4);
        address=ui.small(ip+"  ·  ICMP");
        body.addView(address);
        if(shared)showMode(PATH_UNCONFIRMED);else ui.gap(body,8);
        route=ui.txt("",15,ui.muted,true);
        route.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        if(!shared)body.addView(route,ViewGroup.LayoutParams.WRAP_CONTENT,ViewGroup.LayoutParams.WRAP_CONTENT);
        ui.gap(body,4);
        hint=ui.small("");
        body.addView(hint);
        showPath();
        ui.gap(body,14);
        LinearLayout header=ui.row();
        header.addView(ui.small(PING_COUNT.t()));
        ui.gap(header,8);
        progress=ui.txt("",13,ui.accent,true);
        progress.setGravity(Gravity.END);
        ui.flex(header,progress);
        body.addView(header);
        ui.gap(body,6);
        choices=ui.row();body.addView(choices);
        showChoices();

        ui.gap(body,12);
        LinearLayout row=ui.row();
        for(int i=0;i<cells.length;i++){
            if(i!=0)ui.gap(row,7);
            LinearLayout cell=ui.col();
            cell.setGravity(Gravity.CENTER);
            cell.setBackground(ui.fill(ui.soft,12,0));
            ui.pad(cell,3,10);
            labels[i]=ui.small(PING_ROUND.f(i+1));
            labels[i].setGravity(Gravity.CENTER);
            cell.addView(labels[i]);
            ui.gap(cell,4);
            cells[i]=ui.txt("—",16,ui.accent,true);
            cells[i].setGravity(Gravity.CENTER);
            cell.addView(cells[i]);
            ui.flex(row,cell);
        }
        body.addView(row);
        summary=ui.txt("",16,ui.ink,true);
        times=ui.small("");
        note=ui.small("");
        action=ui.button(PING_AGAIN.t(),true,()->{
            if(test==null)start();else refresh(true);
        });
        ui.gap(body,14);body.addView(summary);ui.gap(body,5);body.addView(times);
        ui.gap(body,14);body.addView(action);
        ui.gap(body,8);body.addView(note);
        if(shared)body.addView(ui.small(SHARED_PING_LIMITS.t()));
        action.addOnAttachStateChangeListener(this);
    }
    private void showChoices(){
        choices.removeAllViews();
        for(int n:new int[]{MeshPing.DEFAULT_COUNT,30,100,MeshPing.CONTINUOUS}){
            if(choices.getChildCount()>0)ui.gap(choices,6);
            boolean loop=n==MeshPing.CONTINUOUS;
            TextView choice=ui.chip(loop?PING_CONTINUOUS.t():Integer.toString(n),n==count,()->{
                if(count==n||!presence())return;
                count=n;
                preferences.edit().putInt("count",n).apply();
                showChoices();
                start();
            });
            choice.setContentDescription(loop?PING_UNTIL_STOP.t():PING_COUNT_LABEL.f(n));
            choice.setMinHeight(ui.dp(48));ui.pad(choice,2,6);
            ui.flex(choices,choice);
        }
    }

    public void onViewAttachedToWindow(View v){ui.watchPing(changed);start();}
    public void onViewDetachedFromWindow(View v){ui.unwatchPing(changed);cancel();}

    // An offline transition stops the current series, including an unlimited
    // series. Returning online enables a new test without sending on its own.
    private boolean presence(){
        // Keep the live path visible after the series finishes or is stopped.
        showPath();
        I18n reason=ui.pingDisabled(peer);
        if(reason==blocked)return reason==null;
        blocked=reason;
        boolean enabled=reason==null;
        if(!enabled){
            if(test!=null)refresh(true);
            action.setText(PING_AGAIN.t());
        }
        note.setText(enabled?PING_AVAILABLE.t():reason.t());
        note.setTextColor(enabled?ui.green:ui.orange);
        action.setEnabled(enabled);action.setAlpha(enabled?1f:0.42f);
        choices.setAlpha(enabled?1f:0.42f);
        for(int i=0;i<choices.getChildCount();i++)choices.getChildAt(i).setEnabled(enabled);
        return enabled;
    }

    private void showMode(I18n mode){
        String text=ip+"   /   "+PING_IN_APP.t()+"   /   "+mode.t();
        if(!text.contentEquals(address.getText()))address.setText(text);
    }
    private void showPath(){
        if(shared){
            hint.setText((exit?SHARED_PING_EXIT:SHARED_PING_SERVICE).t());
            return;
        }
        ui.refreshPath(route,peer);
        I18n reason=ui.pathHint(peer);
        String text=reason==null?"":reason.t();
        if(!text.contentEquals(hint.getText()))hint.setText(text);
        hint.setVisibility(reason==null?View.GONE:View.VISIBLE);
    }

    private void cancel(){
        action.removeCallbacks(this);
        if(connection!=null)connection.cancel(test);
        connection=null;test=null;
    }
    private void start(){
        cancel();
        if(!presence())return;
        note.setTextColor(ui.muted);
        connection=MeshVpn.pings(ui.api);
        test=connection==null?null:connection.start(MeshPackets.slot(ip),count,shared);
        shown=-1;
        if(test==null){
            progress.setText("");
            showRecent(null);
            summary.setText(connection==null?PING_CONNECT.t():PING_BUSY.t());
            summary.setTextColor(ui.orange);
            times.setText("");
            note.setText("");
            action.setText(PING_AGAIN.t());
            return;
        }
        action.setText(PING_STOP.t());
        refresh(false);
    }

    private void showRecent(MeshPing.Stats stats){
        long first=stats==null?1:Math.max(1,stats.done-cells.length+1);
        for(int i=0;i<cells.length;i++){
            long ms=stats==null?0:stats.recent[i];
            labels[i].setText(PING_ROUND.f(first+i));
            cells[i].setText(ms>0?ms+" ms":ms==MeshPing.LOST?PING_TIMEOUT.t():"—");
            cells[i].setTextColor(ms>0?ui.green:ms==MeshPing.LOST?ui.orange:ui.accent);
        }
    }

    @Override public void run(){
        if(!action.isAttachedToWindow()||ui.isDestroyed()||ui.isFinishing()){cancel();return;}
        if(test!=null&&presence())refresh(false);
    }

    private void refresh(boolean stop){
        boolean disconnected=connection!=MeshVpn.pings(ui.api);
        long now=SystemClock.elapsedRealtime();
        MeshPing.Stats stats=stop||disconnected?connection.stop(test,now):connection.snapshot(test,now);
        boolean running=!stop&&!disconnected&&stats!=null&&!stats.complete;
        if(stats==null||disconnected){
            if(stats==null)progress.setText(PING_STOPPED.t());
            note.setText(RETEST.t());
        }else note.setText("");
        if(stats!=null&&(!running||shown!=stats.done)){
            shown=stats.done;
            String state=running?"":(stats.done==count?PING_DONE:PING_STOPPED).t()+"  ";
            progress.setText(state+stats.done+" / "+(count==MeshPing.CONTINUOUS?"∞":count));
            showRecent(stats);
            if(shared&&stats.done>0)showMode(exit?RELAY:DIRECT_PATH);
            long lost=stats.done-stats.received;
            summary.setText(stats.done==0?(running?PING_WAIT.t():PING_NONE.t()):
                PING_STATS.f(stats.received,lost,Math.round(100.0*lost/stats.done)));
            summary.setTextColor(stats.done==0||lost>0?ui.ink:ui.green);
            times.setText(stats.done==0?"":stats.received==0?PING_NO_REPLY.t():PING_TIMES.f(stats.average,stats.min,stats.max));
        }
        if(running)action.postDelayed(this,180);
        else{
            cancel();
            action.setText(PING_AGAIN.t());
        }
    }
}
