package link.haha.p2p;

import static link.haha.p2p.I18n.*;

import java.net.URI;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashSet;
import java.util.Locale;
import java.util.TimeZone;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class Rules {
    private Rules() {}
    static final String DEFAULT_SERVER="https://haha2.cc.cd";
    // API and tunnel. Pages, links and saved data stay with DEFAULT_SERVER.
    static final String CONNECT_SERVER="https://v2.haha2.cc.cd";
    static final String PREVIOUS_SERVER="https://console.haha2.cc.cd";
    static final String CLIENT_VERSION="2.2.0";
    static final String DEVICE_CONSOLE=DEFAULT_SERVER+"/user/#/devices";

    // Allow room for the switch, avatar, 48 dp actions and an uncut IP.
    static boolean splitHeader(int widthDp,float fontScale,boolean rail){
        int fixed=32+50+10+44+48*(rail?2:3);
        return widthDp-fixed < Math.ceil(108*Math.max(1f,fontScale));
    }

    static String connection(String origin){return DEFAULT_SERVER.equals(origin)?CONNECT_SERVER:origin;}
    // Only a previously confirmed origin may override the built-in service.
    static String initialServer(String saved) {
        if (saved==null || saved.trim().isEmpty()) return DEFAULT_SERVER;
        try {
            String confirmed=origin(saved);
            return PREVIOUS_SERVER.equals(confirmed)?DEFAULT_SERVER:confirmed;
        }
        catch (IllegalArgumentException invalid) {return DEFAULT_SERVER;}
    }

    // API 21 has neither java.time nor the ISO "X" SimpleDateFormat token.
    // The UI shows minutes, so discard fractions before parsing the UTC offset.
    private static final Pattern TIMESTAMP=Pattern.compile(
        "([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\\.[0-9]{1,9})?(Z|[+-](?:0[0-9]|1[0-8]):[0-5][0-9])");
    static String localTime(String value,TimeZone local) {
        final String missing=NO_RECORD.t();
        if (value==null || value.length()>35) return missing;
        Matcher parts=TIMESTAMP.matcher(value);
        if (!parts.matches()) return missing;
        String offset=parts.group(2);
        if (offset.startsWith("+18:") || offset.startsWith("-18:"))
            if (!offset.endsWith(":00")) return missing;
        SimpleDateFormat parser=new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssZ",Locale.US);
        parser.setLenient(false);
        SimpleDateFormat output=new SimpleDateFormat("yyyy-MM-dd HH:mm",Locale.US);
        output.setTimeZone(local);
        try {
            return output.format(parser.parse(parts.group(1)+("Z".equals(offset)?"+0000":offset.replace(":",""))));
        } catch (ParseException invalid) {return missing;}
    }

    static String utcTime(long millis) {
        SimpleDateFormat format=new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'",Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date(millis));
    }

    // opt("ok") is null for an absent field and JSONObject.NULL for explicit JSON null.
    // Resource-creating POSTs may return their result without an explicit acknowledgement.
    static boolean responseConfirmed(String path,boolean read,Object flag) {
        if (flag!=null) return Boolean.TRUE.equals(flag);
        return read || path.equals("salt") || path.equals("login") || path.equals("register") ||
            path.equals("invitations/preview") || path.equals("shares") || path.equals("enroll");
    }

    // A 2 MiB body can still contain thousands of levels of recursion. Android's
    // JSONObject parser is recursive. Limit structure before invoking it, including
    // error bodies. The server always emits JSON.stringify objects, never comments.
    static void checkEnvelope(String raw) {
        final String message=INVALID_DATA.t();
        if (raw==null || raw.isEmpty()) throw new IllegalArgumentException(message);
        char[] close=new char[24];
        int depth=0, parts=0;
        boolean quoted=false, finished=false;
        for (int i=0;i<raw.length();i++) {
            char c=raw.charAt(i);
            if (quoted) {
                if (c=='\\') i++;
                else if (c=='"') quoted=false;
                else if (c<32) throw new IllegalArgumentException(message);
                continue;
            }
            if (c==' ' || c=='\t' || c=='\r' || c=='\n') continue;
            if (finished || (depth==0 && c!='{')) throw new IllegalArgumentException(message);
            if (c=='"') quoted=true;
            else if (c=='{' || c=='[') {
                if (depth==close.length) throw new IllegalArgumentException(message);
                close[depth++]=c=='{'?'}':']';
                parts++;
            } else if (c=='}' || c==']') {
                if (depth==0 || close[--depth]!=c) throw new IllegalArgumentException(message);
                if (depth==0) finished=true;
            } else if (c==',' || c==':') parts++;
            else if ("-+.0123456789eEtrufalsn".indexOf(c)==-1) throw new IllegalArgumentException(message);
            if (parts>100000) throw new IllegalArgumentException(message);
        }
        if (!finished || quoted) throw new IllegalArgumentException(message);
    }

    // Main-thread only. Requests are serialized, so at most one result can wait.
    static final class Delivery {
        private boolean active,disposed;
        private Runnable waiting;
        void resume() {
            if (disposed) return;
            active=true;
            Runnable task=waiting;
            waiting=null;
            if (task!=null) task.run();
        }
        void pause() { active=false; }
        void destroy() { active=false; disposed=true; waiting=null; }
        void submit(Runnable task) {
            if (disposed) return;
            if (active) task.run(); else waiting=task;
        }
    }

    static int pageStart(int offset,int count) {
        if (count<=0 || offset<0) return 0;
        return Math.min(offset/20,(count-1)/20)*20;
    }

    static final int FILE_LIMIT=1024*1024;
    static boolean fileName(String s) {
        if (s==null || s.length()==0 || s.length()>100 || !s.equals(s.trim()) || s.startsWith(".") || s.endsWith(".")) return false;
        for (int i=0;i<s.length();) {
            int ch=s.codePointAt(i);
            int t=Character.getType(ch);
            if (t==Character.CONTROL || t==Character.FORMAT || t==Character.SURROGATE ||
                t==Character.LINE_SEPARATOR || t==Character.PARAGRAPH_SEPARATOR ||
                "\\/:*?\"<>|".indexOf(ch)>=0) return false;
            i+=Character.charCount(ch);
        }
        return !s.matches("(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\\..*)?");
    }
    static boolean peerText(String s) {
        return s!=null && s.length()<=512 && !s.trim().isEmpty() && !s.matches("(?s).*[\\p{Cc}\\p{Cf}\\p{Cs}].*");
    }

    static String origin(String input) {
        String message = SERVER_URL_REQUIRED.t();
        try {
            URI u = new URI(input.trim());
            String host = u.getHost();
            int port = u.getPort();
            if (!"https".equalsIgnoreCase(u.getScheme()) || host == null ||
                    u.getRawUserInfo() != null || u.getRawQuery() != null || u.getRawFragment() != null ||
                    !(u.getRawPath().isEmpty() || "/".equals(u.getRawPath())) ||
                    host.contains("%") || port == 0 || port > 65535 ||
                    !(host + (port < 0 ? "" : ":" + port)).equalsIgnoreCase(u.getRawAuthority()))
                throw new IllegalArgumentException(message);
            return "https://" + host.toLowerCase(Locale.ROOT) + (port < 0 || port == 443 ? "" : ":" + port);
        } catch (Exception e) {
            throw new IllegalArgumentException(message);
        }
    }

    // A server-provided value must be a complete, printable origin. Do not silently
    // trim whitespace or copy a URL containing credentials, paths or control bytes.
    static String meshServer(String value) {
        if (value==null || !value.matches("[!-~]{1,280}"))
            throw new IllegalArgumentException(BAD_SERVER_URL.t());
        return origin(value);
    }

    static String enrollment(String expected,String reported,String key) {
        String server=meshServer(reported);
        if (expected==null || !expected.isEmpty() && !server.equals(expected))
            throw new IllegalArgumentException(SERVER_CHANGED.t());
        if (key==null || key.length()>332 ||
            !key.matches("hskey-auth-[a-zA-Z0-9_-]{8,64}-[a-zA-Z0-9_-]{16,256}"))
            throw new IllegalArgumentException(BAD_KEY.t());
        return server;
    }

    static String invitation(String origin, String input) {
        String value = input.trim();
        String prefix = origin + "/#/invite/";
        if (value.startsWith(prefix)) value = value.substring(prefix.length());
        if (!value.matches("[A-Za-z0-9_-]{43}"))
            throw new IllegalArgumentException(INVITE_REQUIRED.t());
        return value;
    }

    static void user(String name) {
        if (!name.matches("[\\u3400-\\u4dbf\\u4e00-\\u9fffA-Za-z0-9_-]{2,24}"))
            throw new IllegalArgumentException(USERNAME_REQUIRED.t());
    }

    static void ports(String input) {
        String message = PORTS_REQUIRED.t();
        HashSet<String> protocols = new HashSet<>();
        if (input.length() > 300) throw new IllegalArgumentException(message);
        for (String rule : input.split(";", -1)) {
            String[] parts = rule.split(":", -1);
            if (parts.length != 2 || !parts[0].matches("tcp|udp") || !protocols.add(parts[0]))
                throw new IllegalArgumentException(message);
            HashSet<String> ports = new HashSet<>();
            for (String port : parts[1].split(",", -1)) {
                if (!port.matches("[1-9][0-9]{0,4}") || Integer.parseInt(port) > 65535)
                    throw new IllegalArgumentException(message);
                ports.add(port);
            }
            if (ports.size() > 24) throw new IllegalArgumentException(message);
        }
    }
}
