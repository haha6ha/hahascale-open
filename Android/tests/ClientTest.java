package link.haha.p2p;

import java.io.*;
import java.net.URL;
import java.security.cert.Certificate;
import java.util.*;
import javax.net.ssl.HttpsURLConnection;

public class ClientTest {
    private static int passed;
    static void check(boolean value) { if (!value) throw new AssertionError(); passed++; }
    interface Action { void run() throws IOException; }
    static void fails(Action block) {
        try { block.run(); throw new AssertionError("unexpected acceptance"); }
        catch (IllegalArgumentException | IOException expected) { passed++; }
    }
    static void expectFailure(I18n reason,Action block) throws IOException {
        try {block.run();throw new AssertionError("expected "+reason.name());}
        catch (Transport.Failure failed) {check(failed.reason==reason);}
    }

    // This fake HTTP stream only runs on the host. It is not linked into the APK.
    static class Reply extends HttpsURLConnection {
        int status = 200;
        String cookie;
        int length = 2;
        boolean timeOut,hugeError,connectTimeout,html;
        ByteArrayOutputStream sent = new ByteArrayOutputStream();
        Reply(URL url) { super(url); }
        public void connect() throws IOException { if(connectTimeout)throw new java.net.SocketTimeoutException(); }
        public boolean usingProxy() {return false;}
        public void disconnect() {}
        public String getCipherSuite() {return null;}
        public Certificate[] getServerCertificates() {return null;}
        public Certificate[] getLocalCertificates() {return null;}
        public int getResponseCode() {return status;}
        public OutputStream getOutputStream() throws IOException {connect();return sent;}
        public InputStream getInputStream() throws IOException {
            if (timeOut) throw new java.net.SocketTimeoutException();
            if(html)return new ByteArrayInputStream("<html>".getBytes("UTF-8"));
            return new ByteArrayInputStream(length==2?new byte[]{123,125}:new byte[length]);
        }
        public InputStream getErrorStream() {return hugeError ? new ByteArrayInputStream(new byte[length]) : null;}
        public Map<String,List<String>> getHeaderFields() {
            return cookie == null ? Collections.emptyMap() : Collections.singletonMap("set-cookie", Arrays.asList("other=ignored", cookie));
        }
    }

    public static void main(String[] args) throws Exception {
        I18n.select("zh",Locale.ENGLISH);
        TimeZone utc=TimeZone.getTimeZone("UTC"),east=TimeZone.getTimeZone("GMT+08:00");
        check(Rules.utcTime(123).equals("1970-01-01T00:00:00.123Z"));
        check(Rules.localTime(Rules.utcTime(123),east).equals("1970-01-01 08:00"));
        check(Rules.localTime("2024-02-29T16:01:05Z",east).equals("2024-03-01 00:01"));
        check(Rules.localTime("2024-03-01T00:01:05.123456789+08:00",utc).equals("2024-02-29 16:01"));
        check(Rules.localTime("2024-02-29T12:31:05.9-03:30",utc).equals("2024-02-29 16:01"));
        check(Rules.localTime("2024-02-29T23:59:59.999Z",utc).equals("2024-02-29 23:59"));
        for (String malformed:Arrays.asList(null,"","null","bad","2024-02-30T00:00:00Z",
                "2023-02-29T00:00:00Z","2024-02-29T00:00:00","2024-02-29T00:00:00Zbad",
                "2024-02-29T00:00:00+18:01","2024-02-29T00:00:00+08:60","2024-02-29T25:00:00Z",
                "2024-02-29T00:00:00.1234567890Z"))
            check(Rules.localTime(malformed,utc).equals("暂无记录"));
        for (String path:Arrays.asList("devices/d/edit","devices/d/block","shares/s/edit","shares/s/revoke",
                "shares/s/leave","settings/general","sessions/s/revoke","sessions/revoke-others","invitations/accept","logout")) {
            check(Rules.responseConfirmed(path,false,true));
            check(!Rules.responseConfirmed(path,false,false));
            check(!Rules.responseConfirmed(path,false,null));
            check(!Rules.responseConfirmed(path,false,"true"));
        }
        for (String path:Arrays.asList("login","register","shares","invitations/preview","enroll")) {
            check(Rules.responseConfirmed(path,false,null));
            check(!Rules.responseConfirmed(path,false,false));
        }
        check(Rules.responseConfirmed("settings",true,null));
        check(!Rules.responseConfirmed("devices",true,false));
        for(String name:Arrays.asList("sample.txt","记录 12.png","a".repeat(100))) check(Rules.fileName(name));
        for(String name:Arrays.asList("","..","a.","CON.txt","ab/c","a\\b","?bad","a\n"," b","x".repeat(101),"nul","a\u202eb"))
            check(!Rules.fileName(name));
        check(Rules.peerText("消息 🙂"));
        check(!Rules.peerText("\nline"));check(!Rules.peerText("x".repeat(513)));check(!Rules.peerText("   "));
        Rules.checkEnvelope("{\"logs\":[{\"detail\":\"\\\"a[]{};中文\\\"\"}],\"b\":false,\"c\":null,\"d\":true,\"e\":1.0e+2}");
        Rules.checkEnvelope(" {\"data\":"+"[".repeat(23)+"]".repeat(23)+"}  ");
        for (String invalid:Arrays.asList("", "null", "<html>error</html>", "{}[]", "{\"a\":{]", "{\"a\":\"unfinished}", "{#comment}",
                "{\"value\":"+"[".repeat(50000)+"]".repeat(50000)+"}", "{\"array\":["+"0,".repeat(100000)+"0]}"))
            fails(()->Rules.checkEnvelope(invalid));
        Rules.Delivery delivery=new Rules.Delivery();
        int[] calls={0};
        delivery.submit(()->calls[0]++);
        check(calls[0]==0);
        delivery.resume();delivery.resume();check(calls[0]==1);
        delivery.submit(()->calls[0]++);check(calls[0]==2);
        delivery.pause();delivery.submit(()->calls[0]++);
        check(calls[0]==2);delivery.resume();check(calls[0]==3);
        delivery.pause();delivery.submit(()->calls[0]++);delivery.destroy();delivery.resume();
        delivery.submit(()->calls[0]++);check(calls[0]==3);
        check(Rules.pageStart(40,20)==0);check(Rules.pageStart(40,40)==20);
        check(Rules.pageStart(40,41)==40);check(Rules.pageStart(40,0)==0);
        String root = "https://console.example.org";
        for (String saved:Arrays.asList(null,"","  ","http://invalid.test","https://example.org/admin/"))
            check(Rules.initialServer(saved).equals("https://haha2.cc.cd"));
        check(Rules.initialServer("https://CONSOLE.Example.org:8443/").equals(root+":8443"));
        check(Rules.initialServer("https://console.haha2.cc.cd/").equals(Rules.DEFAULT_SERVER));
        check(Rules.connection(Rules.DEFAULT_SERVER).equals("https://v2.haha2.cc.cd"));
        check(Rules.connection(root).equals(root));
        List<String> hosts=new ArrayList<>();
        try{new Transport(Rules.DEFAULT_SERVER,url->{hosts.add(url.getHost());throw new IOException();}).check(false);}catch(IOException expected){}
        check(hosts.equals(Arrays.asList("v2.haha2.cc.cd")));
        check(Rules.origin(Rules.DEFAULT_SERVER).equals(Rules.DEFAULT_SERVER));
        check(Rules.DEVICE_CONSOLE.equals("https://haha2.cc.cd/user/#/devices"));
        check(Rules.splitHeader(320,1f,false));
        check(Rules.splitHeader(360,1f,false));
        check(!Rules.splitHeader(390,1f,false));
        check(Rules.splitHeader(411,1.4f,false));
        check(!Rules.splitHeader(600,2f,true));
        check(!Rules.splitHeader(760,1f,true));
        check(Rules.origin("https://CONSOLE.Example.org:443/").equals(root));
        check(Rules.origin(root + ":8443").equals(root + ":8443"));
        for (String bad : Arrays.asList("", "http://server", "https://", "https://person@server",
                "https://server:0", "https://server:65536", "https://server?u=1", root + "/api", root + "#invitation",
                "https://server\\@other", "https://server:")) fails(() -> Rules.origin(bad));
        String mesh="https://mesh.example.org",key="hskey-auth-demo_TEST-"+"x".repeat(16);
        check(Rules.meshServer("https://MESH.example.org:443/").equals(mesh));
        check(Rules.enrollment(mesh,"https://Mesh.Example.org/",key).equals(mesh));
        check(Rules.enrollment("",mesh+":8443",key).equals(mesh+":8443"));
        check(Rules.enrollment(mesh,mesh,"hskey-auth-"+"X".repeat(64)+"-"+"x".repeat(256)).equals(mesh));
        for(String bad : Arrays.asList(null,"","http://mesh.example.org"," "+mesh,mesh+" ",mesh+"\n",mesh+"/admin",
                "https://user@mesh.example.org",mesh+"?key=secret",mesh+"#fragment",mesh+"\\evil",mesh+"\u202e"))
            fails(()->Rules.enrollment("",bad,key));
        for(String bad : Arrays.asList(root,mesh+":4430",mesh+".example.org"))
            fails(()->Rules.enrollment(mesh,bad,key));
        for(String bad : Arrays.asList(null,"",key+" ",key+"\n",key.substring(0,key.length()-1),
                key.replace("demo_TEST","short"),key.replace("hskey-auth","hskey-api"),key+"?",key+"X".repeat(241)))
            fails(()->Rules.enrollment(mesh,mesh,bad));
        String token = UUID.randomUUID().toString().replace("-", "") + "_Demo123456";
        check(Rules.invitation(root, root + "/#/invite/" + token).equals(token));
        check(Rules.invitation(root, token).equals(token));
        fails(() -> Rules.invitation(root, root + ".fake/#/invite/" + token));
        fails(() -> Rules.invitation(root, root + "/#/invite/" + token + "?x"));
        Rules.user("小王_2a"); Rules.ports("tcp:443,8080;udp:19132,65535");
        fails(() -> Rules.user("abc:@"));
        for (String bad : Arrays.asList("tcp:0", "udp:65536", "tcp:80;tcp:1", "sctp:1", "udp:", "udp:2,", "tcp:08", "tcp:1;"))
            fails(() -> Rules.ports(bad));
        Reply r = new Reply(new URL(root));
        check(Transport.classify(new java.net.UnknownHostException(),false)==I18n.NET_LOOKUP);
        check(Transport.classify(new java.net.NoRouteToHostException(),false)==I18n.NET_UNREACHABLE);
        check(Transport.classify(new java.net.ConnectException(),false)==I18n.NET_UNREACHABLE);
        check(Transport.classify(new javax.net.ssl.SSLHandshakeException(""),false)==I18n.HTTPS_FAILED);
        check(Transport.classify(new SecurityException(),false)==I18n.NET_PERMISSION);
        check(Transport.classify(new java.io.EOFException(),true)==I18n.NET_RESET);
        List<Reply> probes=new ArrayList<>();
        Transport probe=new Transport(root,url->{Reply next=new Reply(url); probes.add(next);return next;});
        check(probe.check(false).status==200 && probe.check(true).status==200);
        check(probes.get(0).getURL().getPath().equals("/api/health"));
        check(probes.get(1).getURL().getPath().equals("/api/ready"));
        for(Reply raw:probes){
            check("GET".equals(raw.getRequestMethod()) && raw.sent.size()==0 && !raw.getInstanceFollowRedirects());
            check(raw.getRequestProperty("X-P2P-Account")==null && raw.getRequestProperty("Cookie")==null);
        }
        Transport client = new Transport(root, url -> {
            check(url.getHost().equals("console.example.org") && url.getProtocol().equals("https"));
            return r;
        });
        fails(() -> client.exchange("/api/devices", null));
        r.cookie = "__Host-p2plink_admin=" + token;
        expectFailure(I18n.NET_INVALID_SESSION,()->client.exchange("/api/login","{}"));
        r.connectTimeout=true;
        int before=r.sent.size();
        expectFailure(I18n.NET_CONNECT_TIMEOUT,()->client.exchange("/api/login","{}"));
        check(before==r.sent.size());
        r.connectTimeout=false;r.timeOut=true;
        expectFailure(I18n.NET_READ_TIMEOUT,()->client.exchange("/api/login","{}"));
        check(r.sent.size()==before+2);
        r.timeOut=false;r.html=true;
        expectFailure(I18n.NET_WRONG_PAGE,()->client.exchange("/api/login","{}"));
        r.html=false;
        r.cookie = "__Host-p2plink=" + token + "; HttpOnly; Path=/; Secure";
        client.exchange("/api/login", "{}");
        check(r.getConnectTimeout()==25000 && r.getReadTimeout()==30000);
        check(!r.getInstanceFollowRedirects() && !r.getUseCaches());
        check("1".equals(r.getRequestProperty("X-P2P-Link")));
        check("android".equals(r.getRequestProperty("X-P2P-Client")));
        check("zh".equals(r.getRequestProperty("Accept-Language")));
        check("POST".equals(r.getRequestMethod()));
        check(r.getRequestProperty("Cookie") == null);
        check(r.sent.toString("UTF-8").endsWith("{}"));
        fails(() -> client.bind("bad-id"));
        String account = UUID.randomUUID().toString().replace("-", "").substring(0,24);
        for(String family:Arrays.asList("android","linux","windows")){
            Reply loginReply=new Reply(new URL(root));
            Transport web=new Transport(root,url->loginReply,family);
            fails(()->web.exchange("/api/device-login/start",null));
            fails(()->web.exchange("/api/device-login/approve","{}"));
            for(String action:Arrays.asList("start","poll","cancel")){
                web.exchange("/api/device-login/"+action,"{}");
                check(family.equals(loginReply.getRequestProperty("X-P2P-Client")));
                check(Rules.CLIENT_VERSION.equals(loginReply.getRequestProperty("X-P2P-Version")));
                check(loginReply.getRequestProperty("Cookie")==null&&loginReply.getRequestProperty("X-P2P-Account")==null);
                fails(()->web.bind(account));
                fails(()->web.exchange("/api/me",null));
            }
            loginReply.cookie=r.cookie;
            web.exchange("/api/device-login/start","{}");
            fails(()->web.bind(account));
            web.exchange("/api/device-login/poll","{}");
            web.bind(account);
            web.exchange("/api/me",null);
            check(account.equals(loginReply.getRequestProperty("X-P2P-Account")));
        }
        List<Reply> samples = new ArrayList<>();
        Transport metrics = new Transport(root, url -> {
            Reply raw = new Reply(url);
            if (url.getPath().equals("/api/login")) raw.cookie = r.cookie;
            if (url.getPath().equals("/api/logs")) raw.length = 16385;
            if (url.getPath().equals("/api/settings")) raw.status = 503;
            samples.add(raw);
            return raw;
        });
        String latency = "X-P2P-Latency-Ms";
        metrics.androidVersion("14.1.2");
        metrics.exchange("/api/login", "{}");
        check("HahaLink/1 (Android 14)".equals(samples.get(0).getRequestProperty("User-Agent")));
        metrics.bind(account);
        metrics.exchange("/api/devices", null);
        metrics.check(true);
        metrics.exchange("/api/peer", "{}");
        String sample = samples.get(3).getRequestProperty(latency);
        check(sample != null && sample.matches("[0-9]+") && Integer.parseInt(sample) <= 60000);
        metrics.exchange("/api/logs", null);
        metrics.exchange("/api/settings", null);
        metrics.exchange("/api/devices", null);
        metrics.exchange("/api/login", "{}");
        metrics.bind(account);
        metrics.exchange("/api/devices", null);
        for (int i : new int[]{0,1,2,4,5,6,7,8}) check(samples.get(i).getRequestProperty(latency) == null);
        client.bind(account);
        byte[] saved=client.sessionRecord();
        List<Reply> resumed=new ArrayList<>();
        Transport restored=new Transport(root+":443/",url->{ Reply raw=new Reply(url);resumed.add(raw);return raw;});
        restored.restoreRecord(saved);
        check(restored.boundTo(account)&&!restored.boundTo("other"));
        check(restored.exchange("/api/me",null).status==200);
        check(resumed.size()==1&&resumed.get(0).getRequestMethod().equals("GET"));
        check(account.equals(resumed.get(0).getRequestProperty("X-P2P-Account")));
        check(("__Host-p2plink="+token).equals(resumed.get(0).getRequestProperty("Cookie")));
        String directory="/api/tunnel/exit-peers?deviceId="+account;
        check(restored.exchange(directory,null).status==200);
        check(resumed.get(1).getURL().toString().equals(root+directory));
        check(account.equals(resumed.get(1).getRequestProperty("X-P2P-Account")));
        check(resumed.get(1).getRequestMethod().equals("GET"));
        fails(()->restored.exchange(directory,"{}"));
        for(String malformed:Arrays.asList(directory+"&extra=1",directory+"#",directory+"/../",directory+"0",
                directory.substring(0,directory.length()-1),"/api/devices?deviceId="+account))
            fails(()->restored.exchange(malformed,null));
        check(resumed.size()==2);
        fails(()->restored.restoreRecord(saved));
        fails(()->new Transport("https://other.example.org").restoreRecord(saved));
        fails(()->new Transport(root+":444").restoreRecord(saved));
        fails(()->new Transport(root,url->r,"windows").restoreRecord(saved));
        fails(()->new Transport(root).restoreRecord(Arrays.copyOf(saved,55)));
        byte[] bad=saved.clone();bad[32]='z';
        fails(()->new Transport(root).restoreRecord(bad));
        bad[32]=saved[32];bad[bad.length-1]=10;
        fails(()->new Transport(root).restoreRecord(bad));
        restored.clear();
        fails(()->restored.sessionRecord());
        check(!restored.boundTo(account));
        I18n.select("en",Locale.CHINESE);
        check(client.exchange("/api/enroll","{}").status==200);
        check(r.getConnectTimeout()==10000 && r.getReadTimeout()==15000);
        check("en".equals(r.getRequestProperty("Accept-Language")));
        check("POST".equals(r.getRequestMethod()));
        check(account.equals(r.getRequestProperty("X-P2P-Account")));
        check(("__Host-p2plink=" + token).equals(r.getRequestProperty("Cookie")));
        fails(()->client.exchange("/api/devices","x".repeat(8193)));
        client.exchange("/api/peer","x".repeat(1398104));
        fails(()->client.exchange("/api/peer","x".repeat(1450001)));
        fails(() -> client.bind(account));
        fails(() -> client.exchange("https://other.example.org",null));
        fails(() -> client.exchange("/api/../logout",null));
        client.exchange("/api/devices",null);
        check(account.equals(r.getRequestProperty("X-P2P-Account")));
        check(("__Host-p2plink=" + token).equals(r.getRequestProperty("Cookie")));
        r.status = 307;
        expectFailure(I18n.NET_REDIRECT,()->client.exchange("/api/devices",null));
        r.status = 200;
        r.timeOut=true;
        fails(()->client.exchange("/api/devices",null));
        r.timeOut=false;
        check(client.exchange("/api/devices",null).status==200);
        r.length = 2 * 1024 * 1024 + 1;
        fails(() -> client.exchange("/api/devices",null));
        r.status = 503;r.hugeError=true;
        check(client.exchange("/api/devices",null).status==503);
        r.status = 401;
        Transport.Response expired=client.exchange("/api/devices",null);
        check(expired.status == 401);
        check(expired.text.isEmpty());
        fails(() -> client.exchange("/api/devices",null));
        System.out.println("Android host checks passed: " + passed);
    }
}
