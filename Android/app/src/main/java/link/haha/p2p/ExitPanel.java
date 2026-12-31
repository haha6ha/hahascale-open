package link.haha.p2p;

import static link.haha.p2p.I18n.*;
import android.os.SystemClock;
import android.view.*;
import android.widget.*;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.*;

/** Shows only real advertisements obtained over the current signed-in tunnel. */
final class ExitPanel {
    private final Shell ui;
    private final TextView value;
    ExitPanel(Shell ui,LinearLayout parent){
        this.ui=ui;
        LinearLayout row=ui.row(),words=ui.col();
        ui.pad(row,16,10);
        TextView heading=ui.txt(EXIT_TITLE.t().toUpperCase(Locale.ROOT),12,ui.muted,true);
        words.addView(heading);ui.gap(words,3);
        value=ui.txt("",16,ui.ink,true);
        words.addView(value);ui.flex(row,words);
        ui.gap(row,10);
        row.addView(ui.txt("▾",20,ui.accent,true));
        ui.tap(row,ui.card,15,ui.line,this::open);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);
        lp.setMargins(ui.dp(16),ui.dp(2),ui.dp(16),ui.dp(10));parent.addView(row,lp);
        refresh();
    }
    private Map<Integer,String> ownPeers(boolean ids){
        Map<Integer,String> result=new LinkedHashMap<>();
        JSONArray devices=ui.page==null?null:ui.page.optJSONArray("devices");
        if(devices==null)return result;
        int self=MeshPackets.slot(MeshVpn.address());
        for(int i=0;i<devices.length()&&result.size()<64;i++){
            JSONObject d=devices.optJSONObject(i);
            if(!MeshVpn.allowedPeer(d,ui.account))continue;
            int slot=MeshPackets.slot(d.optString("ip"));
            if(slot>0&&slot!=self)result.put(slot,d.optString(ids?"id":"name"));
        }
        return result;
    }
    private String sharedName(int slot){
        JSONArray devices=ui.page==null?null:ui.page.optJSONArray("devices");
        if(devices!=null)for(int i=0;i<devices.length();i++){
            JSONObject d=devices.optJSONObject(i);
            if(d==null||!d.optBoolean("shared")||!d.optBoolean("tunnel")||
                !MeshVpn.exitAddress(slot).equals(d.optString("ip")))continue;
            return EXIT_SHARED.t()+" · "+d.optString("owner")+" · "+d.optString("name");
        }
        return EXIT_SHARED.t();
    }
    void refresh(){
        int selected=MeshVpn.exitChoice(ui.api);
        ExitClient link=MeshVpn.exits(ui.api);
        boolean full=MeshVpn.fullTunnel(ui.api);
        String label=EXIT_NONE.t();
        int color=ui.ink;
        if(MeshVpn.exitEnded(ui.api)){
            label=EXIT_AUTH_ENDED.t();color=ui.orange;
        }else if(selected==-1){
            label=link==null?EXIT_CHECKING.t():EXIT_USERS.f(MeshVpn.exitUsers(ui.api));
            color=ui.accent;
        }else if(selected>0){
            if(full&&link!=null&&link.target()==selected&&link.ready(SystemClock.elapsedRealtime())){
                String name=ownPeers(false).get(selected);
                label=(name==null?sharedName(selected):name)+"  ·  "+MeshVpn.exitAddress(selected)+
                    "  ·  "+MeshHome.exitPath(ui.api,selected).t();
                color=ui.accent;
            }else{
                label=MeshVpn.exitAddress(selected)+"  ·  "+(full?EXIT_PAUSED.t():EXIT_CHECKING.t());color=ui.orange;
            }
        }else if(MeshVpn.exitFailed(ui.api)){label=EXIT_FAILED.t();color=ui.orange;}
        if(selected!=0&&MeshVpn.alwaysExit(ui.api))label=SHARE_DIRECT_ALWAYS.t()+" · "+label;
        if(!label.contentEquals(value.getText()))value.setText(label);
        value.setTextColor(color);
    }
    private void reset(){
        ui.close();MeshVpn.resetExit(ui.api);refresh();
    }
    private void enableRetry(){
        if(!AutoReconnect.enabled(ui))AutoReconnect.save(ui,true,AutoReconnect.seconds(ui));
    }
    private void choose(ExitClient link,int target,String deviceId,ExitGrants.Grant grant,boolean always,int family){
        ui.close();
        if(!MeshVpn.selectExit(ui.api,link,target,ownPeers(true),deviceId,grant,always,family))ui.notifyUser(RETEST.t());
        else if(always)enableRetry();
        refresh();
    }
    private void duration(LinearLayout body){
        if(MeshVpn.exitChoice(ui.api)==0||!ui.api.saved())return;
        Switch keep=new Switch(ui);
        keep.setText(SHARE_DIRECT_ALWAYS.t());keep.setTextColor(ui.ink);keep.setMinHeight(ui.dp(48));
        keep.setChecked(MeshVpn.alwaysExit(ui.api));
        keep.setOnClickListener(v->{
            if(!MeshVpn.rememberExit(ui.api,keep.isChecked())){
                keep.setChecked(MeshVpn.alwaysExit(ui.api));ui.notifyUser(RETEST.t());
            }else if(keep.isChecked())enableRetry();
            refresh();
        });
        body.addView(keep);body.addView(ui.small(EXIT_ALWAYS_HINT.t()));ui.gap(body,10);
    }
    private void confirm(ExitClient link,int target,String name,String deviceId,ExitGrants.Grant grant){
        String title=target==-1?EXIT_SHARE.t():name;
        String note=target==-1?EXIT_PROVIDE_NOTE.t():EXIT_USE_NOTE.f(name)+"\n\n"+EXIT_TRUST.t();
        ui.sheet(title,body->{
            ui.gap(body,8);body.addView(ui.txt(note,15,ui.muted,false));ui.gap(body,16);
            final int[] family={0};
            if(target>0){
                RadioGroup group=new RadioGroup(ui);
                for(int mode:new int[]{0,4,6}){
                    RadioButton button=new RadioButton(ui);
                    button.setText(mode==0?EXIT_AUTO.t():mode==4?EXIT_V4.t():EXIT_V6.t());
                    button.setTextColor(ui.ink);button.setId(View.generateViewId());
                    group.addView(button);button.setChecked(mode==0);
                    button.setOnCheckedChangeListener((v,on)->{if(on)family[0]=mode;});
                }
                body.addView(group);ui.gap(body,10);
            }
            if(ui.api.saved()){
                body.addView(ui.small(EXIT_ALWAYS_HINT.t()));ui.gap(body,10);
                body.addView(ui.button(SHARE_DIRECT_ALWAYS.t(),true,()->choose(link,target,deviceId,grant,true,family[0])));
                ui.gap(body,9);
                body.addView(ui.button(SHARE_DIRECT_ONCE.t(),false,()->choose(link,target,deviceId,grant,false,family[0])));
            }else{
                body.addView(ui.small(SESSION_NOT_SAVED.t()));ui.gap(body,9);
                body.addView(ui.button(target==-1?EXIT_BEGIN.t():EXIT_CHOOSE.t(),true,()->choose(link,target,deviceId,grant,false,family[0])));
            }
        });
    }
    void open(){
        ExitClient link=MeshVpn.exits(ui.api);
        ui.sheet(EXIT_TITLE.t(),body->{
            ui.gap(body,10);
            duration(body);
            if(link==null||!MeshVpn.active(ui.api)){
                if(MeshVpn.exitChoice(ui.api)!=0||MeshVpn.exitEnded(ui.api)){
                    body.addView(ui.button(EXIT_RESET.t(),false,this::reset));ui.gap(body,9);
                }
                body.addView(ui.small(EXIT_CONNECT.t()));ui.gap(body,15);
                if(!MeshVpn.active(ui.api))body.addView(ui.button(CONNECT_VPN.t(),true,()->{
                    ui.close();if(!MeshVpn.active(ui.api))ui.vpnToggle();
                }));
                return;
            }
            int current=MeshVpn.exitChoice(ui.api);
            if(MeshVpn.exitEnded(ui.api)){body.addView(ui.small(EXIT_AUTH_ENDED.t()));ui.gap(body,8);}
            body.addView(ui.button(EXIT_RESET.t(),current==0&&!MeshVpn.exitEnded(ui.api),this::reset));
            ui.gap(body,9);
            body.addView(ui.button(current==-1?EXIT_SHARING.t():EXIT_SHARE.t(),current==-1,()->{
                if(current==-1)reset();else confirm(link,-1,"",null,null);
            }));
            ui.mesh.shareAction(body,this::open);
            ui.gap(body,15);
            if(current==-1){
                body.addView(ui.small(EXIT_PROVIDE_NOTE.t()));
                return;
            }
            Map<Integer,String> devices=ownPeers(false),identities=ownPeers(true);
            Map<Integer,ExitGrants.Grant> shared=new HashMap<>();
            MeshVpn.ExitScan scan=MeshVpn.scan(ui.api,link);
            int[] slots=new int[devices.size()];
            int index=0;
            for(int slot:devices.keySet())slots[index++]=slot;
            link.discover(slots);
            TextView state=ui.txt(EXIT_SCANNING.t(),15,ui.ink,true);
            body.addView(state);
            LinearLayout options=ui.col();
            body.addView(options);
            ui.gap(body,10);body.addView(ui.small(EXIT_HINT.t()));
            ui.gap(body,13);
            body.addView(ui.button(EXIT_DISCOVER.t(),false,()->{
                ui.close();ui.reload(this::open);
            }));
            long start=SystemClock.elapsedRealtime();
            state.post(new Runnable(){
                final HashSet<Integer> shown=new HashSet<>();
                boolean extended;
                long deadline=start+5000;
                public void run(){
                    if(!state.isAttachedToWindow()||ui.isDestroyed()||ui.isFinishing())return;
                    if(link!=MeshVpn.exits(ui.api)){
                        state.setText(RETEST.t());options.removeAllViews();return;
                    }
                    long now=SystemClock.elapsedRealtime();
                    if(!extended&&scan!=null&&scan.done){
                        extended=true;
                        ExitGrants result=scan.result;
                        if(result!=null&&result.fresh(now)){
                            int[] extra=new int[result.exits.size()];
                            int count=0;
                            long wall=System.currentTimeMillis();
                            for(Map.Entry<Integer,ExitGrants.Grant> entry:result.exits.entrySet()){
                                int peer=entry.getKey();
                                if(devices.containsKey(peer)||!entry.getValue().valid(wall))continue;
                                devices.put(peer,EXIT_SHARED.t());shared.put(peer,entry.getValue());
                                extra[count++]=peer;
                            }
                            link.extend(Arrays.copyOf(extra,count));
                            deadline=now+5000L+count*12L;
                        }
                    }
                    for(int slot:devices.keySet())if(link.offered(slot,now)&&shown.add(slot)){
                        ExitGrants.Grant grant=shared.get(slot);
                        String label=(grant==null?devices.get(slot):sharedName(slot))+"  ·  "+MeshVpn.exitAddress(slot);
                        ui.gap(options,8);
                        options.addView(ui.button(label,current==slot,()->confirm(link,slot,label,identities.get(slot),grant)));
                    }
                    if(!shown.isEmpty())state.setText(EXIT_AVAILABLE.t());
                    if(now<deadline||(!extended&&scan!=null&&now-start<26000))state.postDelayed(this,180);
                    else if(shown.isEmpty())state.setText(EXIT_EMPTY.t());
                }
            });
        });
    }
}
