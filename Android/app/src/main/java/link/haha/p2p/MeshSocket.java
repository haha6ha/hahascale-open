package link.haha.p2p;

import static link.haha.p2p.I18n.*;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.util.ArrayList;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** The system checks the certificate. Rust speaks the protocol inside this stream.
 * No redirects, cookies, proxy state or URL credentials. */
final class MeshSocket implements Closeable {
    interface Protector { boolean protect(Socket socket); }
    private final Socket tcp;
    private final SSLSocket tls;
    final InputStream in;
    final OutputStream out;
    // The Host header of the upgrade request.
    final String authority;

    MeshSocket(String httpsOrigin,Protector protector) throws IOException {
        URI origin=origin(httpsOrigin);
        String host=origin.getHost();
        if (host.startsWith("[")) host=host.substring(1,host.length()-1);
        int port=origin.getPort()<0?443:origin.getPort();
        tcp=new Socket();
        SSLSocket encrypted=null;
        boolean ready=false;
        try {
            // Allocate the underlying descriptor before VpnService.protect reads it.
            tcp.setSoTimeout(35000);
            tcp.setTcpNoDelay(true);
            if (protector!=null && !protector.protect(tcp)) throw new IOException(PROTECT_FAILED.t());
            tcp.connect(new InetSocketAddress(host,port),10000);
            SSLSocketFactory factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
            tls=encrypted=(SSLSocket)factory.createSocket(tcp,host,port,true);
            tls.setSoTimeout(35000);
            ArrayList<String> protocols=new ArrayList<>();
            for (String protocol:tls.getEnabledProtocols())
                if ("TLSv1.2".equals(protocol) || "TLSv1.3".equals(protocol)) protocols.add(protocol);
            if (protocols.isEmpty()) throw new SSLHandshakeException(TLS_UNSUPPORTED.t());
            tls.setEnabledProtocols(protocols.toArray(new String[protocols.size()]));
            tls.startHandshake();
            // Android's SSLSocket checks the trust chain but not the hostname by default.
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host,tls.getSession()))
                throw new SSLHandshakeException(CERT_MISMATCH.t());
            in=tls.getInputStream();out=tls.getOutputStream();
            authority=origin.getRawAuthority();
            ready=true;
        } finally {
            if (!ready) { release(tcp); release(encrypted); }
        }
    }

    private static URI origin(String raw) throws IOException {
        if (raw!=null && raw.matches("[!-~]{1,280}")) {
            try {
                URI u=new URI(raw);
                int port=u.getPort();
                String authority=u.getHost()+(port<0?"":":"+port);
                if ("https".equalsIgnoreCase(u.getScheme()) && u.getHost()!=null && !u.getHost().contains("%")
                        && port!=0 && port<=65535 && authority.equalsIgnoreCase(u.getRawAuthority())
                        && u.getRawUserInfo()==null && u.getRawQuery()==null && u.getRawFragment()==null
                        && ("".equals(u.getRawPath()) || "/".equals(u.getRawPath()))) return u;
            } catch (java.net.URISyntaxException ignored) { /* never expose URL contents */ }
        }
        throw new IOException(HTTPS_REQUIRED.t());
    }

    private static void release(Closeable resource) {
        if (resource!=null) try { resource.close(); } catch (IOException ignored) {}
    }

    // An interface suffix names a local scope. It is not part of the address.
    private static String text(InetAddress address) {
        return address.getHostAddress().replaceAll("%.*","");
    }
    String server() { return text(tcp.getInetAddress()); }
    String source() { return text(tcp.getLocalAddress()); }

    @Override public void close() {
        // Revocation must interrupt a blocked reader or writer.
        release(tcp);
        release(tls);
    }
}
