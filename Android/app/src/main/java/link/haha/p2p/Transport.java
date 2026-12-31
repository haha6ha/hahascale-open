package link.haha.p2p;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLException;

// One transport per sign-in. Only the single background executor performs network requests.
final class Transport {
    interface Factory { HttpsURLConnection open(URL url) throws IOException; }
    private final Factory factory;
    private final String client;
    final String origin;
    private String cookie;
    private String account;
    private String userAgent = "HahaLink/1 (Android)";
    private long latencyMs = -1;
    private long sampledAt;

    Transport(String origin) {
        this(origin, url -> (HttpsURLConnection) url.openConnection());
    }

    Transport(String origin, Factory factory) {
        this(origin,factory,"android");
    }

    Transport(String origin, Factory factory, String client) {
        if(!client.matches("android|linux|windows"))throw new IllegalArgumentException();
        this.client=client;
        this.origin = Rules.origin(origin);
        this.factory = factory;
    }

    static final class Response {
        final int status;
        final String text;
        Response(int status, String text) { this.status = status; this.text = text; }
    }

    // Stable, non-sensitive diagnostics. Never display exception text, request bodies or headers.
    static final class Failure extends IOException {
        final I18n reason;
        Failure(I18n reason) {this.reason=reason;}
    }

    static I18n classify(Throwable error,boolean connected) {
        if (error instanceof Failure) return ((Failure)error).reason;
        if (error instanceof UnknownHostException) return I18n.NET_LOOKUP;
        if (error instanceof SSLException) return I18n.HTTPS_FAILED;
        if (error instanceof SocketTimeoutException)
            return connected?I18n.NET_READ_TIMEOUT:I18n.NET_CONNECT_TIMEOUT;
        if (error instanceof ConnectException || error instanceof NoRouteToHostException) return I18n.NET_UNREACHABLE;
        if (error instanceof SecurityException) return I18n.NET_PERMISSION;
        if (error instanceof EOFException || error instanceof SocketException) return I18n.NET_RESET;
        return I18n.NO_RESPONSE;
    }

    void bind(String id) throws IOException {
        if (cookie == null || account != null || id==null || !id.matches("[a-f0-9]{24}"))
            throw new Failure(I18n.NET_INVALID_SESSION);
        this.account = id;
    }

    void androidVersion(String release) {
        String major = release == null ? "" : release.split("\\.", 2)[0];
        if (major.matches("[0-9]{1,2}")) userAgent = "HahaLink/1 (Android " + major + ")";
    }

    void clear() { cookie = null; account = null; latencyMs = -1; }

    // Only the Android keystore layer consumes this short-lived value. Never
    // serialize passwords, request bodies, other origins or a partial sign-in.
    byte[] sessionRecord() throws IOException {
        if (!client.equals("android") || account == null || cookie == null)
            throw new Failure(I18n.NET_INVALID_SESSION);
        byte[] header=(account+cookie).getBytes(StandardCharsets.US_ASCII);
        byte[] record=Arrays.copyOf(siteBinding(),32+header.length);
        System.arraycopy(header,0,record,32,header.length);
        Arrays.fill(header,(byte)0);
        return record;
    }
    private byte[] siteBinding() throws IOException {
        return siteBinding(origin);
    }
    private static byte[] siteBinding(String site) throws IOException {
        try {return MessageDigest.getInstance("SHA-256").digest(site.getBytes(StandardCharsets.UTF_8));}
        catch(NoSuchAlgorithmException unavailable){throw new IOException();}
    }
    void restoreRecord(byte[] record) throws IOException {
        if(!client.equals("android")||account!=null||cookie!=null||record==null||
                record.length!=32+24+"__Host-p2plink=".length()+43||
                !(MessageDigest.isEqual(siteBinding(),Arrays.copyOf(record,32))||
                  (Rules.DEFAULT_SERVER.equals(origin)&&MessageDigest.isEqual(
                      siteBinding(Rules.PREVIOUS_SERVER),Arrays.copyOf(record,32)))))
            throw new Failure(I18n.NET_INVALID_SESSION);
        String id=new String(record,32,24,StandardCharsets.US_ASCII);
        String saved=new String(record,56,record.length-56,StandardCharsets.US_ASCII);
        if(!id.matches("[a-f0-9]{24}")||!saved.matches("__Host-p2plink=[a-zA-Z0-9_-]{43}"))
            throw new Failure(I18n.NET_INVALID_SESSION);
        cookie=saved;account=id;
    }
    boolean boundTo(String expected) {
        return account!=null&&account.equals(expected)&&cookie!=null;
    }

    Response exchange(String path, String body) throws IOException {
        return request(path,body,false);
    }

    Response check(boolean ready) throws IOException {
        return request(ready?"/api/ready":"/api/health",null,true);
    }

    private Response request(String path, String body,boolean check) throws IOException {
        boolean exitPeers=body==null && path.matches("/api/tunnel/exit-peers\\?deviceId=[0-9a-f]{24}");
        if (!exitPeers && (!path.matches("/api/[A-Za-z0-9_:-][A-Za-z0-9_:./-]*") || path.contains("/../") || path.contains("/./")))
            throw new IOException();
        boolean devicePoll = body!=null && path.equals("/api/device-login/poll");
        boolean deviceAuth = devicePoll || body!=null && (path.equals("/api/device-login/start") ||
                path.equals("/api/device-login/cancel") || path.equals("/api/salt"));
        boolean login = deviceAuth || path.equals("/api/login") || path.equals("/api/register");
        if (login) clear();
        else if (!check && (cookie == null || account == null)) throw new Failure(I18n.NET_INVALID_SESSION);
        HttpsURLConnection c = factory.open(new URL(Rules.connection(origin) + path));
        boolean connected=false;
        try {
            c.setInstanceFollowRedirects(false);
            c.setUseCaches(false);
            // Cold cellular connections can take longer than a previously warm browser session.
            c.setConnectTimeout(login || check ? 25000 : 10000);
            c.setReadTimeout(login || check ? 30000 : 15000);
            c.setRequestProperty("Accept", "application/json");
            c.setRequestProperty("Accept-Language", I18n.language());
            c.setRequestProperty("X-P2P-Link", "1");
            c.setRequestProperty("X-P2P-Client", client);
            c.setRequestProperty("X-P2P-Version", Rules.CLIENT_VERSION);
            if (client.equals("android")) c.setRequestProperty("User-Agent", userAgent);
            if (!login && !check) {
                c.setRequestProperty("X-P2P-Account", account);
                c.setRequestProperty("Cookie", cookie);
                // Report once on the next authenticated request, without starting a probe.
                if (latencyMs >= 0 && System.nanoTime()-sampledAt < 60_000_000_000L)
                    c.setRequestProperty("X-P2P-Latency-Ms", Long.toString(latencyMs));
                latencyMs = -1;
            }
            long started;
            if (body != null) {
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                if (bytes.length > (path.equals("/api/peer") ? 1450000 : 8192)) throw new Failure(I18n.NET_PAYLOAD_SIZE);
                c.setRequestMethod("POST");
                c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                c.setDoOutput(true);
                c.setFixedLengthStreamingMode(bytes.length);
                started = System.nanoTime();
                try (OutputStream stream = c.getOutputStream()) { connected=true;stream.write(bytes); }
            } else {
                c.setRequestMethod("GET");
                started = System.nanoTime();
                c.connect();
                connected=true;
            }
            int status = c.getResponseCode();
            if (status >= 300 && status < 400) throw new Failure(I18n.NET_REDIRECT);
            if (status < 100) throw new Failure(I18n.BAD_SERVER_DATA);
            if (status == 401 && !check) clear();
            String session=null;
            if(login && (!deviceAuth || devicePoll) && status==200) {
                for (Map.Entry<String,List<String>> pair : c.getHeaderFields().entrySet()) {
                    if (!"Set-Cookie".equalsIgnoreCase(pair.getKey()) || pair.getValue()==null) continue;
                    for (String header : pair.getValue()) {
                        if (header==null) continue;
                        String value=header.split(";",2)[0].trim();
                        if (value.matches("__Host-p2plink=[a-zA-Z0-9_-]{43}")) session=value;
                    }
                }
            }
            String text;
            if (status>=400) {
                // A proxy can send a truncated or oversized HTML error page. Keep
                // the HTTP status, particularly 401, even if its body isn't usable.
                try { text=read(c.getErrorStream(),8192); }
                catch (IOException ignored) { text=""; }
            } else text=read(c.getInputStream(),check?8192:2*1024*1024);
            if ((login || check) && status==200 && !text.trim().startsWith("{"))
                throw new Failure(I18n.NET_WRONG_PAGE);
            if (login && status == 200) {
                // Pending/denied polls have no session. bind() still requires a valid
                // cookie before any approved login can use authenticated endpoints.
                if (!deviceAuth && session == null) throw new Failure(I18n.NET_INVALID_SESSION);
                cookie=session;
            } else if (!login && !check && status == 200 && !path.equals("/api/peer")
                    && !path.equals("/api/logout") && !path.equals("/api/password")
                    && text.length() <= 16384 && text.trim().startsWith("{")) {
                long ended = System.nanoTime();
                long elapsed = (ended - started) / 1_000_000L;
                if (elapsed >= 0 && elapsed <= 60000 && text.getBytes(StandardCharsets.UTF_8).length <= 16384) {
                    latencyMs = elapsed;
                    sampledAt = ended;
                }
            }
            return new Response(status, text);
        } catch (SocketTimeoutException timeout) {
            // Never replay a credential POST when the result is uncertain.
            throw new Failure(classify(timeout,connected));
        } finally {
            c.disconnect();
        }
    }

    private static String read(InputStream input,int limit) throws IOException {
        if (input == null) return "";
        try (InputStream stream = input; ByteArrayOutputStream buffer = new ByteArrayOutputStream()) {
            byte[] chunk = new byte[8192];
            int n;
            while ((n = stream.read(chunk)) >= 0) {
                if (buffer.size() + n > limit) throw new Failure(I18n.NET_RESPONSE_SIZE);
                buffer.write(chunk, 0, n);
            }
            return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
        }
    }
}
