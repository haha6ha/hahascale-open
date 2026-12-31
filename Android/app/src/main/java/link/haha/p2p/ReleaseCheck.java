package link.haha.p2p;

import java.io.*;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import javax.net.ssl.HttpsURLConnection;

/** Public release information. Never use the API transport, a saved origin or a manifest URL. */
final class ReleaseCheck {
    private ReleaseCheck() {}
    static final String CURRENT="2.3.0";
    /** The words of the setting. The addresses are never taken from a manifest. */
    static final String SITE="site",GITHUB="github";
    static final String RELEASES="https://github.com/haha6ha/hahascale-open/releases/";
    static String manifest(String source){
        return GITHUB.equals(source)?RELEASES+"latest/download/releases.json":Rules.DEFAULT_SERVER+"/releases.json";
    }
    static String apk(String version){return "hahascale-Android-"+version+"-release.apk";}
    static String download(String source,String version){
        if(!validVersion(version))throw new IllegalArgumentException();
        return (GITHUB.equals(source)?RELEASES+"download/v"+version+"/":Rules.DEFAULT_SERVER+"/downloads/")+apk(version);
    }
    static final String NOTICE=Rules.DEFAULT_SERVER+"/api/release-notice";
    static final int MAX_BYTES=64*1024;
    static final long INTERVAL=6*60*60*1000L;

    static boolean due(long now,long last){
        return last<=0 || now<last || now-last>=INTERVAL;
    }

    static boolean validVersion(String version) {
        // Require exactly three non-negative, canonical ASCII integers.
        return version!=null && version.length()<=29 &&
            version.matches("(0|[1-9][0-9]{0,8})(\\.(0|[1-9][0-9]{0,8})){2}");
    }
    private static int[] parts(String version) {
        if(!validVersion(version))throw new IllegalArgumentException();
        String[] values=version.split("\\.");
        return new int[]{Integer.parseInt(values[0]),Integer.parseInt(values[1]),Integer.parseInt(values[2])};
    }
    static boolean newer(String latest,String installed){
        int[] offered=parts(latest),local=parts(installed);
        for(int i=0;i<3;i++)if(offered[i]!=local[i])return offered[i]>local[i];
        return false;
    }

    interface Open { HttpsURLConnection connect(URL url) throws IOException; }
    /** GitHub sends its files from another host of its own. Nobody else may lead on. */
    static boolean follows(URL url){
        String host=url.getHost();
        return "https".equals(url.getProtocol()) && url.getPort()==-1 && url.getUserInfo()==null &&
            (host.equals("github.com") || host.endsWith(".githubusercontent.com"));
    }
    private static HttpsURLConnection open(String address,Open open,int timeout,String accept) throws IOException {
        URL url=new URL(address);
        for(int i=0;i<5;i++){
            HttpsURLConnection c=open.connect(url);
            boolean good=false;
            try {
                c.setConnectTimeout(timeout);
                c.setReadTimeout(timeout);
                c.setInstanceFollowRedirects(false);
                c.setUseCaches(false);
                c.setRequestMethod("GET");
                c.setRequestProperty("Accept",accept);
                c.setRequestProperty("Accept-Encoding","identity");
                int status=c.getResponseCode();
                if(status==200){good=true;return c;}
                String next=c.getHeaderField("Location");
                if((status!=301 && status!=302 && status!=303 && status!=307 && status!=308) || next==null || !follows(url))throw new IOException();
                url=new URL(next);
                if(!follows(url))throw new IOException();
            } finally {if(!good)c.disconnect();}
        }
        throw new IOException();
    }
    interface Progress { void percent(int n); }
    /** Writes exactly these bytes, or fails. */
    static void save(String address,long size,String sha256,OutputStream out,Open open,Progress progress) throws IOException {
        HttpsURLConnection c=open(address,open,20000,"*/*");
        try(InputStream body=c.getInputStream()){
            MessageDigest hash=MessageDigest.getInstance("SHA-256");
            byte[] part=new byte[32768];
            long done=0;
            for(int n;(n=body.read(part))>=0;){
                done+=n;
                if(done>size || Thread.currentThread().isInterrupted())throw new InterruptedIOException();
                hash.update(part,0,n);
                out.write(part,0,n);
                progress.percent((int)(done*100/size));
            }
            StringBuilder hex=new StringBuilder();
            for(byte b:hash.digest())hex.append(String.format(java.util.Locale.ROOT,"%02x",b));
            if(done!=size || !hex.toString().equals(sha256))throw new StreamCorruptedException();
        } catch(NoSuchAlgorithmException impossible) {throw new IOException(impossible);}
        finally {c.disconnect();}
    }
    static String fetch(String address,Open open) throws IOException {
        long start=System.nanoTime();
        HttpsURLConnection c=open(address,open,4000,"application/json");
        try {
            if(c.getContentLength()>MAX_BYTES)throw new IOException();
            // Bound chunked bodies as well as declared lengths and slow trickles.
            byte[] bytes=new byte[MAX_BYTES+1];
            int size=0;
            try(InputStream body=c.getInputStream()){
                while(true){
                    int n=body.read(bytes,size,bytes.length-size);
                    if(Thread.currentThread().isInterrupted() || System.nanoTime()-start>10_000_000_000L)
                        throw new InterruptedIOException();
                    if(n<0)break;
                    size+=n;
                    if(size>MAX_BYTES)throw new IOException();
                }
            }
            String raw=StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes,0,size)).toString();
            Rules.checkEnvelope(raw);
            return raw;
        } finally {c.disconnect();}
    }
}
