package link.haha.p2p;

import static link.haha.p2p.I18n.*;

import java.nio.charset.StandardCharsets;
import org.json.*;

final class Api {
    private final Transport transport;
    private final Samples samples;
    final String origin;
    final boolean demo;
    volatile boolean expired;
    volatile String loginServer="";
    private SessionVault vault;
    private volatile String consentKey;

    String directScope(){return demo||expired?null:consentKey;}
    void keepSession(SessionVault storage){if(!demo)vault=storage;}
    // A browser attempt owns a fresh transport. Attach the vault only after
    // the activity has accepted the result, never from a cancelled poll.
    synchronized void saveBrowserSession(SessionVault storage){
        if(directScope()==null||vault!=null)throw new IllegalStateException();
        vault=storage;
        vault.save(transport);
    }
    boolean saved(){return vault!=null&&vault.present();}
    boolean sameLogin(Api other){
        return other!=null&&vault!=null&&origin.equals(other.origin)&&vault.sameLogin(other.vault);
    }
    void forgetLogin(){consentKey=null;if(vault!=null)vault.clear();}
    void autoConnect(boolean on){if(vault!=null)vault.reconnect(on);}
    String exitPreference(){return vault==null?null:vault.exitPreference();}
    boolean exitPreference(String value){
        return vault==null?value==null:vault.exitPreference(value);
    }

    synchronized JSONObject resume(SessionVault storage)throws Exception {
        if(demo||storage==null)throw new IllegalStateException();
        vault=storage;
        try{vault.restore(transport);}
        catch(Exception locked){throw new Problem(0,SESSION_NOT_SAVED.t());}
        try{return call("me",null);}
        catch(Problem problem){
            if(problem.status==401||problem.status==403||problem.status==409){
                forgetLogin();transport.clear();expired=true;
            }
            throw problem;
        }
    }

    Api(String address) {
        if (BuildFlags.RELEASE && address==null) throw new IllegalArgumentException(SERVER_URL_REQUIRED.t());
        demo = address == null;
        origin = demo ? "" : Rules.origin(address);
        transport = demo ? null : new Transport(origin);
        if (!demo) transport.androidVersion(android.os.Build.VERSION.RELEASE);
        samples = demo ? new Samples() : null;
    }

    static boolean checkServer(Transport transport,boolean ready) throws Exception {
        Transport.Response r=transport.check(ready);
        if(r.status!=200) throw new Problem(r.status,NET_HTTP.f(r.status));
        JSONObject data=parse(r.text);
        if(!Boolean.TRUE.equals(data.opt("ok"))) throw new Problem(503,NET_READY_ERROR.t());
        if(!ready && (!("local".equals(data.optString("mode"))||"headscale".equals(data.optString("mode")))
                || data.optBoolean("demo"))) throw new Problem(200,BAD_SERVER_DATA.t());
        return data.optInt("tunnelVersion",0)==1;
    }

    synchronized String refreshDemoLanguage() {
        return samples==null?"":samples.refreshLanguage();
    }

    static JSONObject obj(Object... entries) {
        JSONObject result = new JSONObject();
        try {
            for (int i=0; i<entries.length; i+=2) result.put((String) entries[i], entries[i+1]);
        } catch (JSONException e) { throw new IllegalArgumentException(BAD_FORMAT.t(), e); }
        return result;
    }

    static final class Problem extends Exception {
        final int status;
        Problem(int status, String message) { super(message); this.status=status; }
    }

    private static JSONObject parse(String raw) throws JSONException {
        try {Rules.checkEnvelope(raw);}
        catch (IllegalArgumentException malformed) {throw new JSONException(malformed.getMessage());}
        return new JSONObject(raw);
    }

    private static String text(JSONObject row,String key,int limit,boolean required) throws JSONException {
        Object v=row.opt(key);
        if (!required && (v==null || v==JSONObject.NULL)) return "";
        if (!(v instanceof String) || ((String)v).length()>limit || required && ((String)v).trim().isEmpty())
            throw new JSONException(BAD_FIELD.t());
        return (String)v;
    }

    // Validate fields before they reach text measurement, dialog actions or the
    // activity. In particular, optString would coerce nested objects to text.
    private void validate(String path,boolean read,JSONObject data) throws JSONException,Problem {
        if (!Rules.responseConfirmed(path,read,data.opt("ok")))
            throw new Problem(200,MISSING_CONFIRMATION.t());
        if (path.equals("login") || path.equals("register") || path.equals("me")) {
            JSONObject u=data.getJSONObject("user");
            try { Rules.user(text(u,"username",24,true)); }
            catch(IllegalArgumentException malformed) {throw new JSONException(BAD_ACCOUNT.t());}
            text(u,"role",24,false);text(data,"networkName",36,false);text(data,"mode",24,false);
            String raw=text(data,"loginServer",280,false);
            try { data.put("loginServer",raw.isEmpty()?"":Rules.meshServer(raw)); }
            catch (IllegalArgumentException invalid) {throw new Problem(200,BAD_MESH_URL.t());}
        } else if (path.equals("enroll")) {
            if (read || demo || data.has("error")) throw new Problem(200,NO_ENROLLMENT_KEY.t());
            try {
                String server=Rules.enrollment(loginServer,text(data,"loginServer",280,true),text(data,"key",332,true));
                data.put("loginServer",server);
            } catch (IllegalArgumentException invalid) {throw new Problem(200,invalid.getMessage());}
        } else if (path.equals("invitations/preview")) {
            text(data,"owner",24,true);recipient(data);
            text(data,"deviceName",256,true);text(data,"access",300,true);
        } else if (path.equals("settings")) {
            if (!(data.opt("receiveInvites") instanceof Boolean)) throw new JSONException(MISSING_INVITE_PREF.t());
            text(data,"networkName",36,false);
        } else if (read && path.startsWith("tunnel/exit-peers?deviceId=")) {
            if(data.has("error")||data.getJSONArray("exits").length()>1024||data.getJSONArray("clients").length()>1024)
                throw new JSONException(BAD_SERVER_DATA.t());
        } else if (read) {
            String key=path.equals("received")?"shares":path;
            JSONArray items=data.getJSONArray(key);
            if (items.length()>4096) throw new JSONException(TOO_MANY_ROWS.t());
            for (int i=0;i<items.length();i++) {
                JSONObject item=items.getJSONObject(i);
                if (key.equals("devices")) {
                    text(item,"id",180,true);text(item,"name",256,true);text(item,"ip",64,true);
                    text(item,"os",120,false);text(item,"owner",24,false);
                    text(item,"hostname",256,false);text(item,"alias",48,false);
                    text(item,"version",256,false);text(item,"note",240,false);
                    text(item,"access",300,false);
                    if (!item.isNull("labels")) {
                        JSONArray tags=item.getJSONArray("labels");
                        if (tags.length()>8) throw new JSONException(TOO_MANY_TAGS.t());
                        for (int n=0;n<tags.length();n++)
                            if (!(tags.opt(n) instanceof String) || tags.optString(n).length()>24)
                                throw new JSONException(BAD_TAG_FORMAT.t());
                    }
                } else if (key.equals("shares")) {
                    text(item,"id",64,true);text(item,"deviceName",256,true);text(item,"access",300,true);
                    text(item,"state",24,true);recipient(item);text(item,"owner",24,false);
                } else if (key.equals("sessions")) {
                    text(item,"id",24,true);text(item,"client",120,true);
                } else if (key.equals("logs")) {
                    text(item,"action",256,true);text(item,"detail",4096,false);
                }
                text(item,"expiresAt",64,false);text(item,"at",64,false);text(item,"lastSeen",64,false);
            }
        }
    }

    private static void recipient(JSONObject row)throws JSONException {
        // A web share may be claimable by another signed-in account. Only an
        // explicit empty recipient denotes that case; an absent field never does.
        if(!"".equals(row.opt("recipient")))text(row,"recipient",24,true);
    }

    ExitGrants exitPeers(String deviceId,int self)throws Exception {
        if(demo||deviceId==null||!deviceId.matches("[0-9a-f]{24}"))throw new IllegalArgumentException();
        ExitGrants grants=new ExitGrants(self,android.os.SystemClock.elapsedRealtime());
        JSONObject data=call("tunnel/exit-peers?deviceId="+deviceId,null);
        for(String key:new String[]{"exits","clients"}){
            JSONArray list=data.getJSONArray(key);
            for(int i=0;i<list.length();i++){
                JSONObject row=list.getJSONObject(i);
                Object version=row.get("version"),until=row.get("accessUntil");
                if(!(version instanceof Integer||version instanceof Long)||!(until==JSONObject.NULL||until instanceof String))
                    throw new JSONException(BAD_SERVER_DATA.t());
                grants.add(key.equals("exits"),text(row,"ip",15,true),text(row,"shareId",24,true),
                    ((Number)version).longValue(),until==JSONObject.NULL?null:(String)until);
            }
        }
        return grants;
    }

    // Only the paired device can check the content.
    private static boolean sealed(String s){return s.length()%4==0&&s.matches("[A-Za-z0-9+/]+={0,2}");}
    private static void file(JSONObject f) throws JSONException {
        if (!text(f,"id",24,true).matches("[a-f0-9]{24}") || !sealed(text(f,"name",584,true)) ||
            !(f.opt("size") instanceof Integer) || f.getInt("size")<=PeerSeal.OVERHEAD || f.getInt("size")>Rules.FILE_LIMIT+PeerSeal.OVERHEAD)
            throw new JSONException(BAD_FILE_DATA.t());
    }
    private static void peer(JSONObject b,JSONObject data) throws JSONException,Problem {
        if (data.has("error") || data.has("ok") && !Boolean.TRUE.equals(data.opt("ok"))) throw new JSONException(TRANSFER_FAILED.t());
        switch (b.getString("action")) {
            case "create": case "join":
                if (!text(data,"code",12,true).matches("[a-f0-9]{12}") || !text(data,"key",48,true).matches("[a-f0-9]{48}") ||
                    b.has("code") && !data.getString("code").equals(b.getString("code"))) throw new JSONException(BAD_PAIR_DATA.t());
                if (!"relay".equals(b.optString("mode"))) {
                    JSONArray servers=data.getJSONArray("servers");
                    if (servers.length()>1 || servers.length()==1 &&
                        !text(servers.getJSONObject(0),"urls",280,true).matches("(?i)stun:[a-z0-9.-]+(:[0-9]{1,5})?"))
                        throw new JSONException(BAD_STUN.t());
                }
                break;
            case "poll":
                if (!(data.opt("joined") instanceof Boolean)) throw new JSONException(BAD_PAIR_STATUS.t());
                text(data,"sdp",9600,false);
                JSONArray rows=data.getJSONArray("messages");
                if (rows.length()>16) throw new JSONException(TOO_MANY_MESSAGES.t());
                int seq=b.getInt("ack");
                for (int i=0;i<rows.length();i++) {
                    JSONObject row=rows.getJSONObject(i);
                    if (!(row.opt("id") instanceof Integer) || row.getInt("id")!=++seq ||
                        !sealed(text(row,"message",2784,true))) throw new JSONException(BAD_MESSAGE.t());
                }
                if (!data.isNull("file")) file(data.getJSONObject("file"));
                break;
            case "download":
                file(data);
                if (!data.getString("id").equals(b.getString("id")) ||
                    text(data,"data",1398144,true).length()!=4*((data.getInt("size")+2)/3)) throw new JSONException(BAD_LENGTH.t());
                break;
            default:
                if (!Boolean.TRUE.equals(data.opt("ok"))) throw new Problem(200,TRANSFER_UNCONFIRMED.t());
        }
    }

    // The password itself never leaves this device.
    synchronized JSONObject signIn(String path,JSONObject body) throws Exception {
        if (!demo) {
            String salt=text(call("salt",obj("username",body.getString("username"))),"salt",64,true);
            byte[] proof=NativeMesh.proof(((String)body.remove("password")).getBytes(StandardCharsets.UTF_8),
                salt.getBytes(StandardCharsets.UTF_8));
            body.put("proof",new String(proof,StandardCharsets.US_ASCII));
        }
        return call(path,body);
    }

    synchronized JSONObject call(String path, JSONObject body) throws Exception {
        if (path.equals("enroll") && (demo || body==null || body.length()!=0))
            throw new Problem(400,ENROLL_SIGN_IN.t());
        if (demo) {
            JSONObject data=samples.call(path,body);
            validate(path,body==null,data);
            return data;
        }
        String payload=body==null?null:body.toString();
        // Some old JSONObject implementations escape every slash in Base64.
        if ("peer".equals(path) && payload!=null) payload=payload.replace("\\/","/");
        boolean signing=path.equals("login") || path.equals("register");
        if(signing||path.equals("me"))consentKey=null;
        if (expired && !signing && !path.equals("salt")) throw new Problem(401,SESSION_EXPIRED.t());
        Transport.Response response = transport.exchange("/api/" + path, payload);
        if (response.status != 200) {
            if (response.status==401) {loginServer="";expired=!signing;if(!signing)forgetLogin();}
            if(path.startsWith("device-login/"))throw new Problem(response.status,DEVICE_SIGN_IN_ERROR.t());
            // Never surface a server error body which might echo a credential.
            if (path.equals("enroll")) throw new Problem(response.status,
                response.status==409?MESH_UNAVAILABLE.t():ISSUE_KEY_FAILED.t());
            String message = NET_HTTP.f(response.status);
            try {
                String detail = text(parse(response.text),"error",200,false);
                if (!detail.isEmpty() && detail.length() <= 200) message = detail;
            } catch (JSONException ignored) {}
            throw new Problem(response.status, message);
        }
        JSONObject data = parse(response.text);
        if ("peer".equals(path)) {
            peer(body,data);
            return data;
        }
        if(path.equals("device-login/poll")&&"approved".equals(data.opt("status"))){
            if(data.optBoolean("demo")||data.has("error"))throw new Problem(200,DEVICE_SIGN_IN_ERROR.t());
            path="login";
            signing=true;
        }
        validate(path,body==null,data);
        if (path.equals("login") || path.equals("register")) {
            transport.bind(data.getJSONObject("user").getString("id"));
            expired=false;
            loginServer=data.getString("loginServer");
            if(vault!=null&&!data.optBoolean("demo"))vault.save(transport);
        }
        if(path.equals("me")){
            if(!transport.boundTo(data.getJSONObject("user").optString("id"))||data.optBoolean("demo"))
                throw new Problem(409,SESSION_EXPIRED.t());
            loginServer=data.getString("loginServer");
        }
        if((signing||path.equals("me"))&&!data.optBoolean("demo")){
            String id=data.getJSONObject("user").getString("id");
            if(transport.boundTo(id))consentKey=DirectConsent.key(origin,id);
        }
        if (path.equals("logout")) {transport.clear(); loginServer="";forgetLogin();}
        return data;
    }
}
