package link.haha.p2p;

import static link.haha.p2p.I18n.*;

import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.*;
import android.text.format.Formatter;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.*;
import java.util.*;
import java.security.SecureRandom;
import javax.net.ssl.SSLException;

/** Permission, notification, TLS stream and saved record of the user-approved VPN.
 * One Rust engine per run holds the tunnel, its paths and the exit.
 * Session credentials stay in this process. No password, session or ticket in Intents. */
public final class MeshVpn extends VpnService {
    private static final String CHANNEL="haha-network",STOP="link.haha.p2p.stop";
    private static final int NOTICE=907,QUESTION=908;
    static final class Profile {
        final Api api;
        final String account,mode,network,role;
        Profile(Api api,String account,String mode,String network,String role){
            this.api=api;this.account=account;this.mode=mode;this.network=network;this.role=role;
        }
    }
    static final class ExitScan {
        volatile ExitGrants result;
        volatile boolean done;
    }
    private static final class State {
        final int selected,users;
        final boolean online,full,always,failed,ended;
        State(String line){
            String[] v=(line==null?"0\t0\t0\t0\t0\t0\t0\t0":line).split("\t");
            selected=Integer.parseInt(v[0]);online="1".equals(v[2]);full="1".equals(v[3]);
            always="1".equals(v[4]);failed="1".equals(v[5]);ended="1".equals(v[6]);
            users=Integer.parseInt(v[7]);
        }
    }
    private static final class Run {
        final Profile profile;
        final ReconnectPolicy reconnect;
        final RemoteSettings remote;
        final MeshNetwork network;
        /** The answer to a question of the user center, until it has been applied. */
        volatile Boolean answer;
        /** The subnets changed, so that the server hears of it at once. */
        volatile boolean routes;
        volatile java.net.Socket connecting;
        volatile MeshSocket socket;
        volatile MeshLink link;
        volatile MeshPing pings;
        volatile ExitClient exit;
        ExitScan scan;
        // One engine for the whole run. It keeps an exit's interface in place
        // while the connection is replaced.
        final long engine=NativeMesh.open();
        volatile String localDevice;
        String ask(Object... fields){return NativeMesh.ask(engine,fields);}
        State state(){return new State(ask("STATE"));}
        volatile Thread thread;
        volatile Thread settings;
        volatile String ip="";
        volatile I18n stage=CHECKING_ACCOUNT;
        volatile int attempt;
        volatile boolean notified;
        // The notification's traffic line. Only the main thread uses these.
        String traffic="";
        long sent,received,measured;
        String detail(){return stage==RECONNECTING ? RECONNECTING.f(attempt) : stage.t();}
        Run(Context context,Profile p){
            profile=p;
            SharedPreferences prefs=settings(context);
            String key=p.api.origin+"#"+p.account;
            remote=new RemoteSettings(new RemoteSettings.Store(){
                public String read(){return prefs.getString(key,"");}
                public void write(String text){prefs.edit().putString(key,text).apply();}
            });
            network=new MeshNetwork(prefs,key);
            reconnect=new ReconnectPolicy(AutoReconnect.enabled(context),AutoReconnect.seconds(context));
        }
        void cancel(){
            reconnect.cancel();
            // Also closes the VPN interface and wakes every native wait.
            NativeMesh.close(engine);
            Thread t=thread;
            if(t!=null)t.interrupt();
            // The MeshSocket constructor can still be waiting for TCP/TLS. Its
            // underlying socket is published before connect.
            java.net.Socket pending=connecting;
            MeshSocket c=socket;
            if(c!=null)new Thread(c::close,"haha-close").start();
            else if(pending!=null)new Thread(()->{
                try{pending.close();}catch(IOException ignored){}
            },"haha-cancel-connect").start();
        }
    }
    private static volatile Run current;
    private static volatile String error="";
    private static volatile Api failed;
    private volatile Run running;
    private volatile Thread restoring;
    private static final String START="link.haha.p2p.connect";
    private static volatile boolean systemManaged;
    static boolean systemManaged(Api api){return active(api)&&systemManaged;}
    private final Handler main=new Handler(Looper.getMainLooper());
    static Profile profile(){Run r=current;return r==null?null:r.profile;}
    static String address(){Run r=current;return r==null?"":r.ip;}
    static int directCount(Api api){
        MeshLink link=session(api);
        return link==null?0:link.activeSlots().length;
    }
    static boolean isDirect(Api api,String ip){
        MeshLink link=session(api);
        return link!=null&&Arrays.binarySearch(link.activeSlots(),MeshPackets.slot(ip))>=0;
    }
    static MeshLink session(Api api){
        Run r=current;
        return r!=null&&r.profile.api==api&&!r.ip.isEmpty()&&!api.expired?r.link:null;
    }
    private static DirectConsent.Store sharingPreferences(Context context){
        SharedPreferences prefs=context.getSharedPreferences("direct-consent-v1",MODE_PRIVATE);
        return new DirectConsent.Store(){
            public boolean remembered(String key){
                try{return prefs.getBoolean(key,false);}
                catch(ClassCastException invalid){return false;}
            }
            public void save(String key,boolean enabled){
                if(enabled)prefs.edit().putBoolean(key,true).apply();
                else prefs.edit().remove(key).apply();
            }
        };
    }
    static DirectConsent.Mode sharingMode(Context context,Api api){
        MeshLink link=session(api);
        return DirectConsent.mode(sharingPreferences(context),api.directScope(),link!=null&&link.allowsSharing());
    }
    // Serialize automatic restore and manual changes. A switch to OFF during
    // reconnect must also reach a just-created link before its IP is published.
    static synchronized boolean sharingMode(Context context,Api api,String key,MeshLink expected,DirectConsent.Mode mode){
        Run r=current;
        if(api==null||api.expired||api.demo||(r!=null&&r.profile.api!=api))return false;
        MeshLink live=r==null?null:r.link;
        return DirectConsent.change(sharingPreferences(context),key,api.directScope(),mode,
            expected!=null&&live==expected&&session(api)==expected,live==null?null:live::allowSharing);
    }
    private static synchronized boolean attach(Context context,Run r,MeshLink link){
        Api api=r.profile.api;
        if(current!=r||api.expired||!r.reconnect.connected())return false;
        DirectConsent.restore(sharingPreferences(context),api.directScope(),link::allowSharing);
        r.link=link;
        return true;
    }
    static boolean directExit(Api api,int peer){
        MeshLink link=session(api);
        return link!=null&&Arrays.binarySearch(link.activeExits(),peer)>=0;
    }
    static boolean active(Api api){Run r=current;return r!=null&&r.profile.api==api;}
    static MeshPing pings(Api api){
        Run r=current;
        return r!=null&&r.profile.api==api&&!r.ip.isEmpty()?r.pings:null;
    }
    static ExitClient exits(Api api){
        Run r=current;
        return r!=null&&r.profile.api==api?r.exit:null;
    }
    private static State state(Api api){
        Run r=current;
        return r!=null&&r.profile.api==api?r.state():new State(null);
    }
    static boolean fullTunnel(Api api){return state(api).full;}
    static int exitChoice(Api api){return state(api).selected;}
    static boolean exitFailed(Api api){return state(api).failed;}
    static boolean alwaysExit(Api api){return state(api).always;}
    static boolean exitEnded(Api api){return state(api).ended;}
    static int exitUsers(Api api){return state(api).users;}
    // The engine writes and reads the record. Only the session vault stores it.
    private static boolean save(Api api,String record){
        return api.exitPreference("-".equals(record)?null:record);
    }
    static boolean rememberExit(Api api,boolean on){
        Run r=current;
        if(r==null||r.profile.api!=api||api.expired)return false;
        synchronized(r){
            String record=current==r?r.ask("REMEMBER",on?1:0):null;
            return record!=null&&save(api,record)&&r.ask("ALWAYS",on?1:0)!=null;
        }
    }
    static void resetExit(Api api){
        Run r=current;
        if(r==null||r.profile.api!=api)return;
        synchronized(r){
            if(current!=r)return;
            r.ask("RESET");api.exitPreference(null);
        }
    }
    private static SharedPreferences settings(Context context){
        return context.getSharedPreferences("remote-settings",MODE_PRIVATE);
    }
    /** What the user center asks this device to open to others, or null. */
    static String asked(Api api){
        Run r=current;
        return r!=null&&r.profile.api==api&&!r.ip.isEmpty()&&r.answer==null?question(r):null;
    }
    private static String question(Run r){
        RemoteSettings remote=r.remote;
        String name=remote.waiting();
        if(RemoteSettings.OFFERS.contains(name))return r.ask("QUESTION",I18n.isChinese()?1:0,name,remote.asked(name));
        return name==null?null:name.equals(RemoteSettings.PROVIDE)?REMOTE_EXIT.t()+"\n\n"+EXIT_PROVIDE_NOTE.t():
            REMOTE_SUBNETS.f(String.valueOf(remote.asked(name)).replaceAll("[\\[\\]]",""));
    }
    static void answer(Api api,boolean yes){
        Run r=current;
        if(r==null||asked(api)==null)return;
        r.answer=yes;
        synchronized(r.remote){r.remote.notifyAll();}
    }
    /** Reports what is in use, and applies what the user center asks for. */
    private void remote(Run r,int self,String id){
        RemoteSettings remote=r.remote;
        Profile p=r.profile;
        Map<Integer,String> own=new LinkedHashMap<>();
        String asked="";
        long next=0,routes=0;
        List<String[]> names=new ArrayList<>();
        while(current==r&&r.settings==Thread.currentThread()&&!p.api.expired&&!Thread.currentThread().isInterrupted()){
            try{
                if(SystemClock.elapsedRealtime()>=next){
                    // Sooner again after a failure, because others may use what is shared here only while the list is fresh.
                    next=SystemClock.elapsedRealtime()+15000;
                    JSONArray devices=p.api.call("devices",null).getJSONArray("devices");
                    own.clear();names.clear();
                    JSONArray rows=new JSONArray();
                    String lock="";
                    for(int i=0;i<devices.length();i++){
                        JSONObject d=devices.optJSONObject(i);
                        if(d==null)continue;
                        int slot=MeshPackets.slot(d.optString("ip"));
                        String six=d.optString("ipv6");
                        if(slot>0&&(slot==self||allowedPeer(d,p.account))){
                            rows.put(Api.obj("id",d.optString("id"),"name",d.optString("name"),"ip",d.optString("ip"),
                                "ipv6",six,"user",p.account,"cert",text(d,"certName")));
                            names.add(new String[]{d.optString("name").replaceAll("\\p{Cntrl}"," "),d.optString("ip")+(six.matches("[0-9a-f:]+")?","+six:"")});
                        }
                        if(id.equals(d.optString("id"))){asked=d.optString("settings");lock=text(d,"lock");}
                        else if(allowedPeer(d,p.account)&&slot>0&&slot!=self&&own.size()<64)own.put(slot,d.optString("id"));
                    }
                    next+=45000;
                    r.ask("DEVICES",exitAddress(self),lock,rows);
                }
                Boolean answer=r.answer;
                if(answer!=null){
                    String name=remote.waiting();
                    if(name!=null){
                        if(answer)remote.agree(name);
                        remote.done(name,answer?apply(r,name,remote.asked(name),own)?null:"failed":"declined");
                    }
                    r.answer=null;
                }
                // The second report confirms what the first answer asked for.
                for(int i=0;i<3&&remote.due(asked,used(r),SystemClock.elapsedRealtime());i++)
                    if(!report(r,id,own))break;
                notify(r);
                // Within the lease of 30 seconds.
                if(SystemClock.elapsedRealtime()>=routes||r.routes){
                    r.routes=false;routes=SystemClock.elapsedRealtime()+20000;
                    subnets(r,id);
                }
                r.network.use(this,r::ask,names);
            }catch(InterruptedException ended){return;}
            catch(Exception ignored){/* It is tried again soon. */}
            synchronized(remote){
                try{if(r.answer==null)remote.wait(5000);}
                catch(InterruptedException ended){return;}
            }
        }
    }
    /** JSON null is not a text. */
    private static String text(JSONObject row,String name){return row.isNull(name)?"":row.optString(name).replaceAll("\\p{Cntrl}","");}
    private Map<String,Object> used(Run r){
        int exit=r.state().selected;
        Map<String,Object> used=new TreeMap<>();
        used.put(RemoteSettings.SHIELDS,settings(this).getBoolean("shields",false));
        used.put(RemoteSettings.EXIT,exit>0?exitAddress(exit):"");
        used.put(RemoteSettings.PROVIDE,exit==-1);
        used.put(RemoteSettings.UPDATES,UpdateNotice.automatic(this));
        used.put(RemoteSettings.NAMES,r.network.on(RemoteSettings.NAMES));
        used.put(RemoteSettings.ROUTES,r.network.on(RemoteSettings.ROUTES));
        used.put(RemoteSettings.SUBNETS,r.network.offered());
        String offers=r.ask("USED");
        String[] v=offers==null?new String[0]:offers.split("\t");
        for(int i=0;i+1<v.length;i+=2)used.put(v[i],v[i+1]);
        return used;
    }
    /** Tells the server what this device shares, and learns the subnets of the others. */
    private void subnets(Run r,String id)throws org.json.JSONException{
        // The second time tells the server at once what the first answer changed.
        for(int i=0;i<2;i++){
            boolean shields=settings(this).getBoolean("shields",false);
            JSONObject body=r.network.report(r::ask,id,shields);
            if(body==null)return;
            JSONObject reply;
            // The last answer stays in use. Approvals end with the account or connection anyway.
            try{reply=r.profile.api.call("tunnel/routes",body);}catch(Exception later){return;}
            if(!r.network.answered(r::ask,reply,shields))return;
        }
    }
    /** Whether something changed, so that another report is due. */
    private boolean report(Run r,String id,Map<Integer,String> own)throws InterruptedException{
        RemoteSettings remote=r.remote;
        Map<String,Object> used=used(r);
        JSONObject set;
        String revision;
        try{
            JSONObject values=new JSONObject(used);
            for(String name:RemoteSettings.OFFERS)if(used.containsKey(name))
                values.put(name,new org.json.JSONTokener(String.valueOf(used.get(name))).nextValue());
            JSONObject reply=r.profile.api.call("tunnel/settings",Api.obj("deviceId",id,"revision",remote.revision(),
                "used",values,"problems",new JSONObject(remote.problems())));
            set=reply.getJSONObject("set");revision=reply.getString("revision");
            if(!revision.matches("([0-9a-f]{24})?"))throw new IOException();
        }catch(Exception unsupported){
            remote.failed(SystemClock.elapsedRealtime());
            return false;
        }
        remote.answered(used,revision);
        for(Iterator<String> names=set.keys();names.hasNext();){
            String name=names.next();
            Object value=set.opt(name);
            boolean opens=false;
            if(RemoteSettings.OFFERS.contains(name)){
                value=r.ask("PLAIN",value instanceof String?JSONObject.quote((String)value):value);
                if(value==null)value="";
                String question=name.equals("serve")||name.equals("drive")?r.ask("QUESTION",0,name,value):null;
                opens=question!=null&&!question.isEmpty();
            }else if(value instanceof JSONArray){
                List<String> list=new ArrayList<>();
                for(int i=0;i<((JSONArray)value).length();i++)list.add(((JSONArray)value).optString(i));
                value=list;
            }
            if(remote.take(name,value,used(r),opens))remote.done(name,apply(r,name,value,own)?null:"failed");
        }
        return set.length()>0;
    }
    private boolean apply(Run r,String name,Object value,Map<Integer,String> own)throws InterruptedException{
        boolean on=Boolean.TRUE.equals(value);
        Api api=r.profile.api;
        switch(name){
            case RemoteSettings.SHIELDS:
                return settings(this).edit().putBoolean("shields",on).commit()&&r.ask("SHIELDS",on?1:0)!=null;
            case RemoteSettings.NAMES:case RemoteSettings.ROUTES:case RemoteSettings.SUBNETS:
                r.routes=true;
                return r.network.save(name,value);
            case RemoteSettings.UPDATES:return UpdateNotice.automatic(this,on);
            case RemoteSettings.PROVIDE:
                if(on)return choose(r,-1,own);
                if(exitChoice(api)==-1)resetExit(api);
                return true;
            case RemoteSettings.EXIT:
                if(!"".equals(value))return choose(r,MeshPackets.slot(String.valueOf(value)),own);
                if(exitChoice(api)>0)resetExit(api);
                return true;
            default:
                if(!RemoteSettings.OFFERS.contains(name)||r.ask("APPLY",name,value)==null)return false;
                r.routes=true;
                return true;
        }
    }
    private boolean choose(Run r,int peer,Map<Integer,String> own)throws InterruptedException{
        ExitClient link=r.exit;
        if(link==null||peer>0&&!own.containsKey(peer)||peer==0)return false;
        if(peer>0){
            link.discover(new int[]{peer});
            for(int i=0;i<40&&!link.offered(peer,0);i++)Thread.sleep(200);
        }
        boolean always=r.profile.api.saved();
        if(!selectExit(r.profile.api,link,peer,own,peer>0?own.get(peer):null,null,always,0))return false;
        if(always&&!AutoReconnect.enabled(this))AutoReconnect.save(this,true,AutoReconnect.seconds(this));
        return true;
    }
    // The app asks once it is open. Until then a notification leads there.
    private boolean questioned;
    private void notify(Run r){
        boolean open=r!=null&&r.remote.waiting()!=null;
        if(questioned==open)return;
        questioned=open;
        NotificationManager manager=(NotificationManager)getSystemService(NOTIFICATION_SERVICE);
        try{
            if(open)manager.notify(QUESTION,plain(this,DEVICE_SETTINGS.t(),question(r)).setAutoCancel(true).build());
            else manager.cancel(QUESTION);
        }catch(RuntimeException ignored){/* The question in the app remains. */}
    }
    static boolean allowedPeer(JSONObject device,String account){
        return device!=null&&account!=null&&account.equals(device.optString("owner"))&&
            Boolean.TRUE.equals(device.opt("tunnel"))&&Boolean.FALSE.equals(device.opt("shared"))&&
            !device.optBoolean("blocked")&&!device.optBoolean("adminBlocked")&&
            !device.optBoolean("pendingApproval")&&!device.optBoolean("accountDisabled");
    }
    static ExitScan scan(Api api,ExitClient link){
        Run r=current;
        if(r==null||r.profile.api!=api||r.exit!=link)return null;
        synchronized(r){
            if(r.scan==null)r.scan=new ExitScan();
            r.ask("SCAN");
            return r.scan;
        }
    }
    // The normal device directory only authorizes our own account. A distinct,
    // device-bound directory governs each direction of cross-account exit use.
    private void directory(Run r,int link,int self,String id){
        for(String due;(due=NativeMesh.due(r.engine,link))!=null;){
            if(due.startsWith("CALL\t")){
                String[] call=due.split("\t",3);
                try{r.ask("ANSWER",link,1,r.profile.api.call(call[1],new JSONObject(call[2])));}
                catch(Exception failed){
                    String why=failed instanceof Api.Problem?String.valueOf(failed.getMessage()):NET_RESET.t();
                    r.ask("ANSWER",link,0,why.replaceAll("\\p{Cntrl}"," "));
                }
                continue;
            }
            if(due.length()>3){
                // Public links are made in the user center. A connected device opens them.
                try{r.ask("LINKED",r.profile.api.call("links/device",
                    Api.obj("installation",installation(r.profile),"allow",true)).getString("token"));
                }catch(Exception ignored){/* It is asked for again in a minute. */}
                continue;
            }
            if(due.charAt(0)=='1')try{
                List<Object> rows=new ArrayList<>(Arrays.asList("PEERS",link));
                JSONArray devices=r.profile.api.call("devices",null).getJSONArray("devices");
                for(int i=0;i<devices.length();i++){
                    JSONObject d=devices.optJSONObject(i);
                    if(allowedPeer(d,r.profile.account)&&MeshPackets.slot(d.optString("ip"))>0)
                        rows.add(d.optString("ip")+","+d.optString("id").replaceAll("[^0-9a-f]","?")+","+
                            (Boolean.TRUE.equals(d.opt("online"))?1:0));
                }
                r.ask(rows.toArray());
            }catch(Exception ignored){/* The last complete list keeps its own expiry. */}
            if(due.charAt(1)!='1')continue;
            ExitGrants next=null;
            boolean keep=false;
            try{next=r.profile.api.exitPeers(id,self);}
            catch(IOException unavailable){
                // An intermittent transport failure cannot extend a grant or its cache lifetime.
                keep=due.charAt(2)!='1';
            }catch(Exception denied){/* Unsupported, forbidden or invalid response. */}
            if(!keep){
                List<Object> rows=new ArrayList<>(Arrays.asList("GRANTS",link));
                if(next!=null){grants(rows,"E,",next.exits);grants(rows,"C,",next.clients);}
                r.ask(rows.toArray());
            }
            if(due.charAt(2)=='1')synchronized(r){
                if(r.scan!=null){r.scan.result=next;r.scan.done=true;r.scan=null;}
            }
        }
    }
    private static void grants(List<Object> rows,String direction,Map<Integer,ExitGrants.Grant> list){
        for(Map.Entry<Integer,ExitGrants.Grant> entry:list.entrySet())
            rows.add(direction+exitAddress(entry.getKey())+","+identity(entry.getValue()));
    }
    private static String identity(ExitGrants.Grant grant){
        return grant.shareId+","+grant.version+","+(grant.until==Long.MAX_VALUE?"-":grant.until);
    }
    static boolean selectExit(Api api,ExitClient link,int peer,Map<Integer,String> own,String deviceId,ExitGrants.Grant grant,boolean always,int family){
        Run r=current;
        if(r==null||r.profile.api!=api||r.exit==null||r.exit!=link||r.ip.isEmpty())return false;
        synchronized(r){
            if(current!=r||r.exit!=link||api.expired)return false;
            if(grant==null?peer>0&&(deviceId==null||!deviceId.equals(own.get(peer))):deviceId!=null)return false;
            String target=grant!=null?"shared:"+identity(grant):deviceId!=null?"own:"+deviceId:"-";
            StringBuilder guests=new StringBuilder();
            if(peer==-1)for(int slot:own.keySet())guests.append(exitAddress(slot)).append(',');
            String previous=api.exitPreference(),record=r.ask("CHECK",peer,family,target,always?1:0);
            if(record==null||!save(api,record))return false;
            if(r.ask("SELECT",guests,peer,family,target,always?1:0)!=null)return true;
            api.exitPreference(previous);
            return false;
        }
    }
    static String detail(Api api){
        Run r=current;
        if(r==null||r.profile.api!=api)return failed==api?I18n.serverLabel(error):"";
        return r.detail();
    }
    static long bytes(boolean up){
        Run r=current;
        String counts=r==null?null:r.ask("BYTES");
        return counts==null?0:Long.parseLong(counts.split("\t")[up?0:1]);
    }
    static void forget(Api api){
        if(failed==api){failed=null;error="";}
    }
    static synchronized boolean connect(Context ctx,Profile profile){
        if(current!=null||profile.api.demo||profile.api.expired)return false;
        failed=null;error="";
        Run r=new Run(ctx,profile);
        current=r;
        Intent intent=new Intent(ctx,MeshVpn.class).setAction(START);
        try{
            // Only requested from a visible activity. onStartCommand promotes
            // immediately; a quick cancellation cannot leave a pending FGS deadline.
            if(ctx.startService(intent)==null)throw new IllegalStateException();
            profile.api.autoConnect(true);
            return true;
        }catch(RuntimeException denied){
            fail(r,VPN_DENIED.t());
            return false;
        }
    }
    static synchronized void reconfigure(Context context,boolean enabled,int seconds){
        Run r=current;
        if(r!=null&&!enabled&&r.state().always)rememberExit(r.profile.api,false);
        if(r!=null&&r.reconnect.configure(enabled,seconds))disconnect(context,r.profile.api);
    }
    static synchronized void signOut(Context ctx,Api api){
        if(api==null)return;
        // The system and the login screen may restore two Api instances from the
        // same record. Logout must stop that VPN before clearing the shared vault.
        Run live=current;
        if(live!=null&&(live.profile.api==api||live.profile.api.sameLogin(api)))
            disconnect(ctx,live.profile.api);
        api.forgetLogin();
    }
    static synchronized void disconnect(Context ctx,Api api){
        if(api!=null)api.autoConnect(false);
        Run r=current;
        if(r==null||r.profile.api!=api)return;
        current=null;
        r.cancel();
        ctx.stopService(new Intent(ctx,MeshVpn.class));
    }
    private static void fail(Run r,String why){
        if(current!=r)return;
        failed=r.profile.api;error=why;current=null;r.cancel();
    }
    private static final class Api26 {
        static Notification.Builder builder(Context c){
            NotificationManager manager=(NotificationManager)c.getSystemService(NOTIFICATION_SERVICE);
            manager.createNotificationChannel(new NotificationChannel(CHANNEL,PRIVATE_NETWORK.t(),NotificationManager.IMPORTANCE_LOW));
            return new Notification.Builder(c,CHANNEL);
        }
    }
    private static Notification notice(Context context,String status){return notice(context,"hahascale",status);}
    private static Notification.Builder plain(Context context,String title,String status){
        Notification.Builder b=Build.VERSION.SDK_INT>=26?Api26.builder(context):new Notification.Builder(context);
        int flags=PendingIntent.FLAG_UPDATE_CURRENT|(Build.VERSION.SDK_INT>=23?PendingIntent.FLAG_IMMUTABLE:0);
        Intent home=new Intent(context,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP|Intent.FLAG_ACTIVITY_CLEAR_TOP);
        b.setSmallIcon(R.drawable.vpn).setColor(Ui.PURPLE).setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setContentTitle(title).setContentText(status)
            .setContentIntent(PendingIntent.getActivity(context,0,home,flags));
        return b;
    }
    private static Notification notice(Context context,String title,String status){
        Notification.Builder b=plain(context,title,status).setOngoing(true).setCategory(Notification.CATEGORY_SERVICE);
        int flags=PendingIntent.FLAG_UPDATE_CURRENT|(Build.VERSION.SDK_INT>=23?PendingIntent.FLAG_IMMUTABLE:0);
        if(!systemManaged)b.addAction(R.drawable.vpn,STOP_VPN.t(),
            PendingIntent.getService(context,1,new Intent(context,MeshVpn.class).setAction(STOP),flags));
        return b.build();
    }
    private void cancelRestore(){
        Thread previous=restoring;
        restoring=null;
        if(previous!=null)previous.interrupt();
    }
    // The OS may start the service before an Activity exists. Restore only the
    // current saved login, never a password, a cached grant or a previous tunnel.
    private void restoreService(SessionVault vault){
        Thread owner=Thread.currentThread();
        Profile profile=null;
        while(owner==restoring&&current==null&&vault.reconnect()&&AutoReconnect.enabled(this)){
            try{
                String origin=getSharedPreferences("last-server",MODE_PRIVATE).getString("origin","");
                if(!Rules.DEFAULT_SERVER.equals(Rules.initialServer(origin)))break;
                Api api=new Api(Rules.DEFAULT_SERVER);
                JSONObject data=api.resume(vault);
                if(data.optInt("tunnelVersion")!=1||api.directScope()==null)break;
                JSONObject user=data.getJSONObject("user");
                profile=new Profile(api,user.getString("username"),data.optBoolean("peerOnly")?"peer":data.optString("mode"),
                    data.optString("networkName"),user.optString("role"));
                break;
            }catch(Api.Problem failure){
                if(!ReconnectPolicy.temporary(failure.status))break;
            }catch(SSLException failure){
                if(!ReconnectPolicy.interruptedTls(failure))break;
            }catch(Transport.Failure failure){
                if(failure.reason!=NET_CONNECT_TIMEOUT&&failure.reason!=NET_READ_TIMEOUT)break;
            }catch(IOException offline){/* Retry the original saved login once the network returns. */}
            catch(Exception invalid){break;}
            try{Thread.sleep(AutoReconnect.seconds(this)*1000L);}
            catch(InterruptedException stopped){return;}
        }
        Profile restored=profile;
        main.post(()->{
            if(restoring!=owner)return;
            restoring=null;
            if(current!=null)return;
            try{
                if(restored!=null&&vault.reconnect()&&AutoReconnect.enabled(this)&&VpnService.prepare(this)==null){
                    Run fresh=new Run(this,restored);
                    current=fresh;startRun(fresh);
                    return;
                }
            }catch(RuntimeException denied){/* System consent must be obtained by the activity. */}
            stopForeground(true);stopSelf();
        });
    }
    @Override public int onStartCommand(Intent intent,int flags,int startId){
        String action=intent==null?null:intent.getAction();
        Run r=current;
        if(STOP.equals(action)){
            cancelRestore();
            if(r!=null){r.profile.api.autoConnect(false);current=null;r.cancel();}
            else new SessionVault(this).reconnect(false);
            stopForeground(true);stopSelf();return START_NOT_STICKY;
        }
        if(!START.equals(action)&&intent!=null&&Build.VERSION.SDK_INT>=24)systemManaged=true;
        if(r==null){
            if(restoring!=null)return START_STICKY;
            try{
                SessionVault vault=new SessionVault(this);
                if(!START.equals(action)&&vault.reconnect()&&AutoReconnect.enabled(this)&&VpnService.prepare(this)==null){
                    startForeground(NOTICE,notice(this,CHECKING_ACCOUNT.t()));
                    restoring=new Thread(()->restoreService(vault),"haha-vpn-restore");
                    restoring.start();
                    return START_STICKY;
                }
            }catch(RuntimeException denied){cancelRestore();}
            stopForeground(true);stopSelf();return START_NOT_STICKY;
        }
        cancelRestore();
        if(running!=r)startRun(r);
        else refreshNotice(this);
        return r.profile.api.saved()&&AutoReconnect.enabled(this)?START_STICKY:START_NOT_STICKY;
    }
    private void startRun(Run r){
        if(running!=null)running.cancel();
        running=r;
        try{
            startForeground(NOTICE,notice(this,JOINING_NETWORK.t()));
            r.notified=true;
            r.thread=new Thread(()->{try{loop(r);}finally{NativeMesh.close(r.engine);}},"haha-vpn");
            r.thread.start();
            main.removeCallbacks(meter);main.post(meter);
        }catch(RuntimeException denied){
            fail(r,SERVICE_FAILED.t());
            stopForeground(true);stopSelf();
        }
    }
    @Override public void onRevoke(){
        // Android may call this on a Binder thread. Never revoke a subsequent session.
        Run r=running;
        Thread pending=restoring;
        main.post(()->{
            if(pending!=null&&pending==restoring){
                cancelRestore();
                new SessionVault(this).reconnect(false);
                stopSelf();
            }
            if(r!=null&&current==r){r.profile.api.autoConnect(false);fail(r,VPN_REVOKED.t());stopSelf();}
        });
    }
    @Override public void onDestroy(){
        cancelRestore();systemManaged=false;main.removeCallbacks(meter);
        if(running!=null){
            if(current==running)fail(running,VPN_STOPPED.t());else running.cancel();
        }
        notify(null);
        stopForeground(true);super.onDestroy();
    }
    // Speeds and the traffic of this connection, once a second while the screen is on.
    private final Runnable meter=new Runnable(){
        @Override public void run(){
            Run r=running;
            if(r==null||current!=r)return;
            if(((PowerManager)getSystemService(POWER_SERVICE)).isInteractive()&&measure(MeshVpn.this,r))refreshNotice(MeshVpn.this);
            main.postDelayed(this,1000);
        }
    };
    private static boolean measure(Context context,Run r){
        String counts=r.ip.isEmpty()?null:r.ask("BYTES");
        if(counts==null)return false;
        String[] v=counts.split("\t");
        long up=Long.parseLong(v[0]),down=Long.parseLong(v[1]),now=SystemClock.elapsedRealtime(),time=Math.max(1,now-r.measured);
        // The first reading has nothing to compare with.
        long upRate=r.measured==0?0:Math.max(0,up-r.sent)*1000/time,downRate=r.measured==0?0:Math.max(0,down-r.received)*1000/time;
        r.sent=up;r.received=down;r.measured=now;
        String text=NOTICE_TRAFFIC.f(Formatter.formatShortFileSize(context,upRate),
            Formatter.formatShortFileSize(context,downRate),Formatter.formatShortFileSize(context,up+down));
        if(text.equals(r.traffic))return false;
        r.traffic=text;
        return true;
    }
    private void update(Run r){
        main.post(()->{if(current==r)refreshNotice(this);});
    }
    // Rebuild the existing notification in place without restarting the VPN.
    static void refreshNotice(Context context){
        Run r=current;
        if (r==null || !r.notified) return;
        String ip=r.ip;
        MeshLink link=r.link;
        State state=r.state();
        int direct=directCount(r.profile.api);
        String text=ip.isEmpty()?r.detail():state.selected==-1?EXIT_SHARING.t():state.ended?EXIT_AUTH_ENDED.t():
            state.full?(state.online?EXIT_ACTIVE.f(exitAddress(state.selected))+" · "+
                PeerPresence.describeExit(link==null?"WAIT":link.exitStatus(state.selected)).t():EXIT_PAUSED.t()):
            direct>0?ip+"  ·  "+DIRECT_COUNT.f(direct):CONNECTED_IP.f(ip);
        try {
            NotificationManager m=(NotificationManager)context.getSystemService(NOTIFICATION_SERVICE);
            m.notify(NOTICE,ip.isEmpty()||r.traffic.isEmpty()?notice(context,text):notice(context,text,r.traffic));
        }catch(RuntimeException ignored){}
    }
    private String installation(Profile p)throws IOException{
        SharedPreferences prefs=getSharedPreferences("mesh-identities",MODE_PRIVATE);
        String key=p.api.origin+"#"+p.account;
        String id=prefs.getString(key,"");
        if(id!=null&&id.matches("[0-9a-f]{64}"))return id;
        byte[] bytes=new byte[32];new SecureRandom().nextBytes(bytes);
        StringBuilder value=new StringBuilder();
        for(byte b:bytes)value.append(Character.forDigit((b>>4)&15,16)).append(Character.forDigit(b&15,16));
        id=value.toString();
        if(!prefs.edit().putString(key,id).commit())throw new IOException();
        return id;
    }
    private SharedPreferences.Editor keys(Profile p,String text){
        return getSharedPreferences("mesh-identities",MODE_PRIVATE).edit().putString(p.api.origin+"#"+p.account+"#keys",text);
    }
    /** The secret of this device stays in the app. The controller gets the public part. */
    private String publicKey(Run r)throws IOException{
        Profile p=r.profile;
        String saved=getSharedPreferences("mesh-identities",MODE_PRIVATE).getString(p.api.origin+"#"+p.account+"#keys",null);
        String key=r.ask("IDENTITY",saved==null?"-":saved);
        if(key==null)throw saved==null||current!=r?new IOException():new Transport.Failure(KEYS_DAMAGED);
        if(saved==null&&!keys(p,r.ask("KEYS")).commit())throw new IOException();
        return key;
    }
    private void loop(Run r){
        String message=VPN_INTERRUPTED.t();
        while(current==r&&!r.profile.api.expired){
            try{session(r);}
            catch(Api.Problem e){
                if(!ReconnectPolicy.temporary(e.status)){
                    message=e.status==404?VPN_UNSUPPORTED.t():e.getMessage();break;
                }
            }catch(SSLException e){
                if(r.localDevice==null||!ReconnectPolicy.interruptedTls(e)){message=TLS_FAILED.t();break;}
            }
            catch(SecurityException e){message=VPN_PERMISSION.t();break;}
            catch(Transport.Failure e){
                if(e.reason!=NET_READ_TIMEOUT&&e.reason!=NET_CONNECT_TIMEOUT){message=e.reason.t();break;}
            }
            catch(IOException lost){/* Network or adapter interruption. */}
            catch(Exception invalid){message=BAD_VPN_SETTINGS.t();break;}
            if(current!=r)return;
            r.ip="";
            if(r.profile.api.expired||!r.reconnect.schedule(SystemClock.elapsedRealtime()))break;
            if(r.attempt<Integer.MAX_VALUE)r.attempt++;
            r.stage=RECONNECTING;
            update(r);
            try{if(!r.reconnect.awaitRetry(SystemClock::elapsedRealtime))break;}
            catch(InterruptedException stop){break;}
        }
        String status=r.profile.api.expired?SESSION_EXPIRED.t():message;
        main.post(()->{if(current==r){fail(r,status);stopForeground(true);stopSelf();}});
    }
    static String exitAddress(int slot){return "10.203."+(slot>>8)+"."+(slot&255);}
    private void install(Run r,String ip,boolean full,int family)throws IOException,PackageManager.NameNotFoundException{
        MeshNetwork.Shape shape=r.network.build();
        Builder builder=new Builder().setSession("hahascale")
            .setMtu(MeshPackets.MTU).addAddress(ip,32)
            .addAddress(MeshPackets.address6(MeshPackets.slot(ip)),128).setBlocking(false);
        if(full){
            // Capture both families even in single-family mode. The blocked
            // family must not fall back to the device's physical default route.
            builder.addDisallowedApplication(getPackageName()).addRoute("0.0.0.0",0).addRoute("::",0);
            // Questions beside the exit would show the names that are visited.
            if(shape.names&&family!=6)builder.addDnsServer("10.203.255.254").addSearchDomain("haha.internal");
            else if(family!=6)builder.addDnsServer("223.5.5.5").addDnsServer("1.1.1.1");
            if(family!=4&&!(shape.names&&family==0))builder.addDnsServer("2606:4700:4700::1111").addDnsServer("2400:3200::1");
        }else{
            builder.addRoute(MeshPackets.NETWORK,16).addRoute(MeshPackets.PREFIX6,112);
            if(shape.names)builder.addDnsServer("10.203.255.254").addSearchDomain("haha.internal");
            for(String net:shape.routes)builder.addRoute(net.split("/")[0],Integer.parseInt(net.split("/")[1]));
        }
        // The engine keeps its own copy. The previous interface stays until then.
        if(current!=r)throw new IOException();
        try(ParcelFileDescriptor replacement=builder.establish()){
            if(replacement==null)throw new SecurityException();
            if(r.ask("TUN",replacement.getFd(),full?1:0,family)==null)throw new IOException();
        }
    }
    private JSONObject ticketRequest(String identity,String name,String publicKey)throws org.json.JSONException{
        JSONObject body=Api.obj("installation",identity,"name",name,"os","Android","meshIPv6",true,"publicKey",publicKey);
        try{
            String installed=getPackageManager().getPackageInfo(getPackageName(),0).versionName;
            if(ReleaseCheck.validVersion(installed))body.put("clientVersion",installed);
        }catch(PackageManager.NameNotFoundException|RuntimeException unavailable){
            // Package metadata is optional. Do not report a guessed version.
        }
        return body;
    }
    private void session(Run r)throws Exception{
        Profile p=r.profile;
        String name=Build.MODEL==null?"Android":Build.MODEL.trim().replaceAll("[\\p{Cc}\\p{Cf}]","");
        if(name.isEmpty()||name.length()>60)name="Android";
        String identity=installation(p),publicKey=publicKey(r);
        // A phone that cannot read its device lock must not connect without it.
        if(r.ask("STATION",new java.io.File(getFilesDir(),"offers/"+identity),
                new java.io.File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),"hahascale"))==null){
            if(current!=r)return;
            throw new Transport.Failure(KEYS_DAMAGED);
        }
        if(current!=r)return;
        JSONObject ticket=p.api.call("tunnel/ticket",ticketRequest(identity,name,publicKey));
        String ip=ticket.getString("ip"),id=ticket.getString("id");
        int self=MeshPackets.slot(ip);
        if(self==0||!id.matches("[0-9a-f]{24}")||ticket.getInt("mtu")!=MeshPackets.MTU)throw new IllegalArgumentException();
        if(current!=r)return;
        r.stage=ENCRYPTING;update(r);
        String token=ticket.getString("token");
        if(!token.matches("[0-9a-f]{64}"))throw new IOException(INVALID_TOKEN.t());
        try(MeshSocket connection=new MeshSocket(Rules.connection(p.api.origin),socket->{
            r.connecting=socket;
            return current==r&&!p.api.expired&&protect(socket);
        })){
            r.socket=connection;
            r.connecting=null;
            if(current!=r)return;
            String opened=r.ask("OPEN",connection.authority,token,ip,connection.server(),connection.source());
            if(opened==null)throw new IOException();
            int link=Integer.parseInt(opened);
            IOException[] failure=new IOException[1];
            Thread writer=new Thread(()->send(r,connection,link),"haha-mesh-out");
            Thread reader=new Thread(()->receive(r,connection,link,failure),"haha-mesh-in");
            writer.start();reader.start();
            boolean greeted=false;
            try{
                String line;
                while((line=NativeMesh.event(r.engine))!=null&&current==r&&!p.api.expired){
                    String[] event=line.split("\t",2);
                    switch(event[0]){
                        case "HELLO":
                            greet(r,event[1],id,ip);
                            greeted=true;
                            break;
                        case "TUN":
                            String[] mode=event[1].split("\t");
                            install(r,ip,"1".equals(mode[0]),Integer.parseInt(mode[1]));
                            if(r.ip.isEmpty())publish(r,link,self,id,ip);
                            update(r);
                            break;
                        case "SAVE":
                            synchronized(r){
                                String record=current==r?r.ask("RECORD"):null;
                                if(record!=null)save(p.api,record);
                            }
                            update(r);
                            break;
                        case "KEYS":
                            // The first key of another device, or one that the person trusts.
                            String known=r.ask("KEYS");
                            if(known!=null)keys(p,known).apply();
                            break;
                        case "STATE":update(r);break;
                        default: // A periodic check of the login and this run.
                    }
                }
            }finally{
                r.pings=null;r.exit=null;r.ip="";r.link=null;
                if(r.settings!=null)r.settings.interrupt();
                r.ask("LOST",link);
                connection.close();
                try{writer.join(1000);reader.join(1000);}catch(InterruptedException ignored){}
                synchronized(r){r.scan=null;}
            }
            synchronized(failure){if(!greeted&&failure[0]!=null)throw failure[0];}
        }finally{r.socket=null;r.connecting=null;}
    }
    // Only the authenticated controller can start this device's tunnel.
    private void greet(Run r,String json,String id,String ip)throws Exception{
        Rules.checkEnvelope(json);
        JSONObject hello=new JSONObject(json);
        if(hello.getInt("v")!=1||!id.equals(hello.getString("id"))||!ip.equals(hello.getString("ip"))||
           hello.getInt("mtu")!=MeshPackets.MTU)throw new IllegalArgumentException();
        if(VpnService.prepare(this)!=null)throw new SecurityException();
        // Keep both UDP sockets out of the VPN before anything is sent. Without
        // that permission continue on IPv4 only, or on the TLS stream alone.
        for(int sockets=2;;sockets--){
            String fds=r.ask("UDP",sockets);
            if(fds==null)throw new IOException();
            boolean ok=true;
            for(String fd:fds.split(","))ok&="-1".equals(fd)||protect(Integer.parseInt(fd));
            if(ok)break;
            if(sockets==0)throw new IOException(PROTECT_FAILED.t());
        }
        String saved=r.profile.api.exitPreference(),scope=r.profile.api.directScope();
        if(saved==null)saved="-";
        else if(!saved.matches("[0-9a-z:]{1,192}"))saved="invalid";
        if(r.ask("START",id,scope==null?"-":scope,saved)==null)throw new IOException();
        r.ask("SHIELDS",settings(this).getBoolean("shields",false)?1:0);
        r.network.fresh();
        r.network.use(this,r::ask,new ArrayList<>());
        r.ask("LINKS",new java.io.File(getFilesDir(),"links"));
        r.localDevice=id;
    }
    private void publish(Run r,int link,int self,String id,String ip)throws IOException{
        if(!attach(this,r,new MeshLink(r.engine)))throw new IOException();
        r.attempt=0;
        r.exit=new ExitClient(r.engine);
        r.pings=new MeshPing(r.engine);
        r.stage=RELAY;r.ip=ip;
        new Thread(()->directory(r,link,self,id),"haha-exit-devices").start();
        r.settings=new Thread(()->remote(r,self,id),"haha-settings");
        r.settings.start();
    }
    private static void send(Run r,MeshSocket connection,int link){
        byte[] data=new byte[16384];
        try{
            for(int n;(n=NativeMesh.output(r.engine,link,data))>0;)connection.out.write(data,0,n);
        }catch(IOException lost){/* The reader reports the reason. */}
        finally{connection.close();}
    }
    private static void receive(Run r,MeshSocket connection,int link,IOException[] failure){
        byte[] data=new byte[16384];
        try{
            for(int n;(n=connection.in.read(data))>0&&NativeMesh.feed(r.engine,link,data,n););
        }catch(IOException lost){
            synchronized(failure){failure[0]=lost;}
        }finally{r.ask("LOST",link);}
    }
}
