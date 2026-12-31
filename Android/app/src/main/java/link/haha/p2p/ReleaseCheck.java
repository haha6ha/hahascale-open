package link.haha.p2p;

import java.io.*;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.HttpsURLConnection;

/** Public release information. Never use the API transport, a saved origin or a manifest URL. */
final class ReleaseCheck {
    private ReleaseCheck() {}
    static final String CURRENT="2.2.0";
    static final String MANIFEST=Rules.DEFAULT_SERVER+"/releases.json";
    static final String NOTICE=Rules.DEFAULT_SERVER+"/api/release-notice";
    static final String DOWNLOADS=Rules.DEFAULT_SERVER+"/downloads.html#android";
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
    static String fetch(String address,Open open) throws IOException {
        long start=System.nanoTime();
        HttpsURLConnection c=open.connect(new URL(address));
        try {
            c.setConnectTimeout(4000);
            c.setReadTimeout(4000);
            c.setInstanceFollowRedirects(false);
            c.setUseCaches(false);
            c.setRequestMethod("GET");
            c.setRequestProperty("Accept","application/json");
            c.setRequestProperty("Accept-Encoding","identity");
            if(c.getResponseCode()!=200 || c.getContentLength()>MAX_BYTES)throw new IOException();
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
