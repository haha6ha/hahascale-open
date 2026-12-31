package link.haha.p2p;

import android.content.*;
import android.net.*;
import org.json.*;
import java.net.*;
import java.util.*;

/** Device names and private subnets of one account. The engine carries the packets.
 * Nothing is shared before the user center approved it. */
final class MeshNetwork {
    /** What the VPN interface needs besides the mesh. */
    static final class Shape {
        final boolean names;
        final List<String> routes;
        Shape(boolean names,List<String> routes){this.names=names;this.routes=routes;}
        @Override public boolean equals(Object o){return o instanceof Shape&&((Shape)o).names==names&&((Shape)o).routes.equals(routes);}
        @Override public int hashCode(){return routes.hashCode();}
    }
    private final SharedPreferences prefs;
    private final String key;
    // The last answer of the server, and what it knows of this device.
    private String revision,state="off";
    private List<String> provide=new ArrayList<>();
    private Map<String,Integer> via=new LinkedHashMap<>();
    private Shape built=new Shape(false,new ArrayList<>());
    private String subnets="",names="";
    // Single addresses of sites behind other devices.
    private List<String> sites=new ArrayList<>();

    MeshNetwork(SharedPreferences prefs,String key){this.prefs=prefs;this.key=key;}
    boolean on(String name){return prefs.getBoolean(name+":"+key,false);}
    List<String> offered(){return RemoteSettings.networks(prefs.getString(RemoteSettings.SUBNETS+":"+key,""));}
    boolean save(String name,Object value){
        SharedPreferences.Editor edit=prefs.edit();
        if(!name.equals(RemoteSettings.SUBNETS))return edit.putBoolean(name+":"+key,Boolean.TRUE.equals(value)).commit();
        List<String> list=new ArrayList<>();
        for(Object v:(Collection<?>)value){
            if(!String.valueOf(v).matches("[0-9.]{7,15}/[0-9]{1,2}"))return false;
            list.add(String.valueOf(v));
        }
        return list.size()<=16&&edit.putString(name+":"+key,RemoteSettings.join(list)).commit();
    }
    /** A new connection starts without the answers of the last one. */
    synchronized void fresh(){
        revision=null;state="off";subnets=names="";
        provide=new ArrayList<>();via=new LinkedHashMap<>();
    }
    /** The interface of this moment. Networks that the phone is in itself stay as they are. */
    synchronized Shape shape(){
        List<InetAddress> own=new ArrayList<>();
        try{
            for(NetworkInterface n:Collections.list(NetworkInterface.getNetworkInterfaces()))own.addAll(Collections.list(n.getInetAddresses()));
        }catch(SocketException|RuntimeException unknown){/* Without them all routes are used. */}
        List<String> routes=new ArrayList<>();
        for(String net:via.keySet()){
            boolean inside=false;
            for(InetAddress a:own)inside|=contains(net,a);
            if(!inside)routes.add(net);
        }
        routes.addAll(sites);
        return new Shape(on(RemoteSettings.NAMES),routes);
    }
    synchronized Shape build(){return built=shape();}
    static boolean contains(String net,InetAddress a){
        byte[] ip=a.getAddress();
        if(ip.length!=4)return false;
        String[] v=net.split("/");
        String[] parts=v[0].split("\\.");
        int start=0,at=0,bits=Integer.parseInt(v[1]);
        for(int i=0;i<4;i++){start=start<<8|Integer.parseInt(parts[i]);at=at<<8|ip[i]&255;}
        return bits==0||(start^at)>>>(32-bits)==0;
    }

    /** The engine and the interface follow the settings, the last answer and the network of the phone. */
    synchronized void use(Context context,Ask ask,List<String[]> devices){
        StringBuilder text=new StringBuilder();
        for(Map.Entry<String,Integer> v:via.entrySet())text.append(text.length()==0?"":",").append(v.getKey()).append('@').append(v.getValue());
        // Addresses and names of app connectors, and names of certificates.
        String nets=ask.ask("NETS");
        String[] more=nets==null?new String[]{"","",""}:nets.split("\t",3);
        String given=RemoteSettings.join(provide);
        if(!more[0].isEmpty())given+=(given.isEmpty()?"":",")+more[0];
        if(!more[1].isEmpty())text.append(text.length()==0?"":",").append(more[1]);
        sites=new ArrayList<>();
        for(String net:RemoteSettings.networks(more[1]))sites.add(net.split("@")[0]);
        String now=given+" "+text;
        if(!now.equals(subnets)&&ask.ask("SUBNETS",given,text)!=null)subnets=now;
        List<Object> line=new ArrayList<>(Arrays.asList("NAMES",on(RemoteSettings.NAMES)?1:0));
        if(on(RemoteSettings.NAMES)){
            line.add(server(context));
            for(String[] d:devices){line.add(d[0]);line.add(d[1]);}
        }
        String all=line+(on(RemoteSettings.NAMES)?more[2]:"");
        if(!all.equals(names)&&ask.ask(line.toArray())!=null)names=all;
        if(!shape().equals(built))ask.ask("REBUILD");
    }
    interface Ask {String ask(Object... fields);}
    /** The name server of the network below the VPN. */
    private static String server(Context context){
        ConnectivityManager manager=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        String found=null;
        try{
            for(Network n:manager.getAllNetworks()){
                NetworkCapabilities c=manager.getNetworkCapabilities(n);
                LinkProperties p=manager.getLinkProperties(n);
                if(c==null||p==null||c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))continue;
                for(InetAddress a:p.getDnsServers()){
                    if(a.isLinkLocalAddress()||a.isLoopbackAddress())continue;
                    // Android prefers Wi-Fi over mobile data as well.
                    if(found==null||c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)||c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))found=a.getHostAddress();
                    break;
                }
            }
        }catch(RuntimeException unknown){/* The public one below. */}
        return found==null?"223.5.5.5":found;
    }

    /** The next report, or null if there is nothing to tell. */
    synchronized JSONObject report(Ask ask,String id,boolean shields)throws JSONException{
        List<String> offered=offered();
        String own=ask.ask("SITES",shields?1:0);
        String[] apps=(own==null?"0\t[]":own).split("\t",2);
        connects="1".equals(apps[0]);
        boolean idle=idle();
        // Once more after the last setting was turned off, so that the server forgets it.
        if(idle&&revision==null)return null;
        return Api.obj("deviceId",id,"revision",revision==null?JSONObject.NULL:revision,"exitSupported",false,"subnetSupported",true,
            "exitState","unsupported","subnetState",shields||idle?"off":state,"advertise",new JSONArray(offered),"apps",new JSONArray(apps[1]));
    }
    private boolean connects;
    private boolean idle(){return offered().isEmpty()&&!on(RemoteSettings.ROUTES)&&!connects;}
    /** Whether the server should hear about the result. */
    synchronized boolean answered(Ask ask,JSONObject reply,boolean shields)throws JSONException{
        List<String> offered=offered();
        boolean last=idle();
        ask.ask("ROUTED",on(RemoteSettings.ROUTES)&&!last?1:0,reply);
        provide=new ArrayList<>();via=new LinkedHashMap<>();
        JSONArray list=reply.getJSONArray("subnets");
        for(int i=0;i<list.length();i++)if(!shields&&offered.contains(list.getString(i)))provide.add(list.getString(i));
        list=reply.optJSONArray("peers");
        for(int i=0;list!=null&&on(RemoteSettings.ROUTES)&&i<list.length();i++){
            JSONObject row=list.getJSONObject(i);
            String net=row.getString("cidr");
            int slot=MeshPackets.slot(row.getString("ip"));
            if(slot>0&&net.matches("[0-9.]{7,15}/[0-9]{1,2}")&&!offered.contains(net))via.put(net,slot);
        }
        String next=reply.getString("revision"),now=shields||offered.isEmpty()?"off":provide.isEmpty()?"waiting":"on";
        boolean same=next.equals(revision)&&now.equals(state);
        revision=last?null:next;state=now;
        return !same&&!last;
    }
}
