package link.haha.p2p;

import static link.haha.p2p.I18n.*;

import org.json.*;
import java.util.UUID;

import static link.haha.p2p.Api.obj;

// In-memory examples, deliberately independent of both transport and Android storage.
final class Samples {
    private final JSONArray devices = new JSONArray(), outgoing = new JSONArray(), incoming = new JSONArray();
    private final JSONObject settings = obj("networkName",DEMO_NETWORK.t(),"sessionLoginDays",14,"receiveInvites",true);
    private boolean redeemed,customNetwork;

    Samples() {
        devices.put(example("studio",DEMO_DESKTOP.t(),"Windows","100.82.5.24",true,false,true));
        devices.put(example("laptop","MacBook Air","macOS","100.88.12.6",true,false,false));
        devices.put(example("files",DEMO_NAS.t(),"Linux","100.77.1.94",true,false,false));
        devices.put(example("tablet","iPad mini","iPadOS","100.74.36.2",false,false,false));
        devices.put(example("mobile","Pixel 9","Android","100.90.20.8",true,false,false));
        devices.put(example("shared",DEMO_DESIGN.t(),"Linux","100.112.2.1",true,true,false));
        outgoing.put(grant("a","files",DEMO_NAS.t(),"mina","tcp:445","accepted",24));
        incoming.put(grant("b","shared",DEMO_DESIGN.t(),"alex","tcp:443","accepted",24));
    }

    // Only translate built-in examples, even if an edited name happens to
    // match one of the labels. Keep favorites, aliases and share state.
    String refreshLanguage() {
        try {
            if(!customNetwork)settings.put("networkName",DEMO_NETWORK.t());
            for(int i=0;i<devices.length();i++){
                JSONObject device=devices.getJSONObject(i);
                String id=device.getString("id"),name;
                switch(id){
                    case "studio":name=DEMO_DESKTOP.t();break;
                    case "files":name=DEMO_NAS.t();break;
                    case "shared":name=DEMO_DESIGN.t();break;
                    case "sample":name=DEMO_ALBUM.t();break;
                    default:continue;
                }
                device.put("hostname",name);
                if(!device.optString("alias").isEmpty())continue;
                device.put("name",name);
                for(JSONArray shares:new JSONArray[]{outgoing,incoming}){
                    for(int j=0;j<shares.length();j++){
                        JSONObject share=shares.getJSONObject(j);
                        if(id.equals(share.optString("deviceId")))share.put("deviceName",name);
                    }
                }
            }
        } catch (JSONException invalid) {throw new IllegalStateException(invalid);}
        return settings.optString("networkName");
    }

    private JSONObject example(String id,String name,String os,String ip,boolean online,boolean shared,boolean favorite) {
        return obj("id",id,"name",name,"hostname",name,"os",os,"ip",ip,"online",online,"favorite",favorite,
            "owner",shared?"mina":"alex","shared",shared,"access",shared?"tcp:443":"",
            "lastSeen",Rules.utcTime(System.currentTimeMillis()-(online?0:36000000L)));
    }

    private JSONObject grant(String id,String device,String name,String to,String access,String state,int hours) {
        return obj("id",id,"deviceId",device,"deviceName",name,"recipient",to,"owner","mina","access",access,
            "state",state,"expiresAt",Rules.utcTime(System.currentTimeMillis()+hours*3600000L));
    }

    private static int index(JSONArray a,String id) throws Exception {
        for (int i=0; i<a.length(); i++) if (id.equals(a.getJSONObject(i).getString("id"))) return i;
        throw new Api.Problem(404,DEMO_REFRESH.t());
    }

    JSONObject call(String path, JSONObject b) throws Exception {
        // Return snapshots so asynchronous edits cannot modify a list currently displayed on screen.
        if (path.equals("login")) return obj("user",obj("username","alex","role","user"),"networkName",DEMO_NETWORK.t());
        if (path.equals("devices")) return obj("devices",new JSONArray(devices.toString()));
        if (path.equals("settings")) return new JSONObject(settings.toString());
        if (path.equals("settings/general")) {
            String key = b.keys().next();
            settings.put(key,b.get(key));
            if ("networkName".equals(key)) customNetwork=true;
        } else if (path.equals("received")) return obj("shares",new JSONArray(incoming.toString()));
        else if (path.equals("shares") && b==null) return obj("shares",new JSONArray(outgoing.toString()));
        else if (path.startsWith("devices/")) {
            JSONObject d = devices.getJSONObject(index(devices,path.split("/")[1]));
            for (String key : new String[]{"favorite","alias","note","labels","blocked"}) if (b.has(key)) d.put(key,b.get(key));
            String name = d.optString("alias");
            d.put("name",name.isEmpty()?d.getString("hostname"):name);
            for (int i=0; i<outgoing.length(); i++) {
                JSONObject share = outgoing.getJSONObject(i);
                if (share.getString("deviceId").equals(d.getString("id"))) {
                    share.put("deviceName",d.getString("name"));
                    share.put("suspended",d.optBoolean("blocked"));
                }
            }
        } else if (path.equals("shares")) {
            String id = b.getString("deviceId");
            JSONObject d = devices.getJSONObject(index(devices,id));
            outgoing.put(grant(UUID.randomUUID().toString(),id,d.getString("name"),b.getString("recipient"),
                b.getString("access"),"pending",b.getInt("ttlHours")));
        } else if (path.startsWith("shares/")) {
            String id = path.split("/")[1];
            if (path.endsWith("/leave")) {
                JSONObject item = (JSONObject)incoming.remove(index(incoming,id));
                devices.remove(index(devices,item.getString("deviceId")));
            } else {
                JSONObject item = outgoing.getJSONObject(index(outgoing,id));
                if (path.endsWith("/edit")) item.put("access",b.getString("access"));
                else item.put("state","revoked");
            }
        } else if (path.startsWith("invitations/")) {
            if (redeemed || !"DEMO".equals(b.optString("token"))) throw new Api.Problem(404,DEMO_RESTART.t());
            JSONObject item = grant("c","sample",DEMO_ALBUM.t(),"alex","tcp:443","accepted",24);
            if (path.endsWith("/preview")) return item;
            redeemed=true;
            devices.put(example("sample",DEMO_ALBUM.t(),"Linux","100.77.99.11",true,true,false));
            incoming.put(item);
        } else if (!path.equals("logout")) throw new Api.Problem(404,SIGN_IN_REQUIRED.t());
        return obj("ok",true);
    }
}
