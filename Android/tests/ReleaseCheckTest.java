package link.haha.p2p;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import static link.haha.p2p.ClientTest.*;
import static link.haha.p2p.ReleaseCheck.*;

/** All traffic goes to a local fake. No Android process, network, account or API session. */
public final class ReleaseCheckTest {
    static final class Response extends ClientTest.Reply {
        byte[] bytes;
        boolean closed;
        int declared=-1;
        Response(String text) throws IOException{
            super(new URL(MANIFEST));
            bytes=text.getBytes(StandardCharsets.UTF_8);
        }
        public int getContentLength(){return declared;}
        public InputStream getInputStream() throws IOException{
            if(timeOut)throw new SocketTimeoutException();
            return new ByteArrayInputStream(bytes);
        }
        public void disconnect(){closed=true;}
    }
    private static String read(Response r) throws IOException{
        try{
            return fetch(MANIFEST,url->{
                check(url.toString().equals("https://haha2.cc.cd/releases.json"));
                return r;
            });
        }finally{
            check(r.closed && !r.getInstanceFollowRedirects() && !r.getUseCaches());
            check(r.getRequestMethod().equals("GET") && !r.getDoOutput());
            check(r.getRequestProperties().keySet().equals(java.util.Set.of("Accept","Accept-Encoding")));
            check(r.getConnectTimeout()>0 && r.getConnectTimeout()<=5000);
            check(r.getReadTimeout()>0 && r.getReadTimeout()<=5000);
        }
    }
    public static void main(String[] args) throws IOException{
        check(CURRENT.equals(args[0]));
        check(validVersion(CURRENT)&&validVersion("1.2.10")&&!validVersion("1208"));
        check(DOWNLOADS.equals("https://haha2.cc.cd/downloads.html#android"));
        check(NOTICE.equals("https://haha2.cc.cd/api/release-notice"));
        check(!newer(CURRENT,CURRENT) && !newer("1.1.4",CURRENT));
        check(newer("1.2.10","1.2.9") && !newer("1.2.9","1.2.10"));
        check(newer("1.10.0","1.9.99") && newer("2.0.0","1.99.99"));
        check(newer("0.0.1","0.0.0") && !newer("0.100.1","1.0.0"));
        for(String invalid:Arrays.asList(null,"","1","1.2","0.0.1.1","1..2","1.0."," 1.0.0","1.0.0\n",
            "v1.1.9","1.0.0-beta","2.1.1+1","1.1.-1","1.+1.1","1.00.1","01.2.3","1.2.09",
            "100000000000000000.1.0","２.１.１","https://example.test/1.2.3")){
            check(!validVersion(invalid));
            fails(()->newer(invalid,CURRENT));
            fails(()->newer(CURRENT,invalid));
        }
        long now=INTERVAL*5;
        check(due(now,0) && !due(now,now) && !due(now,now-INTERVAL+1));
        check(due(now,now-INTERVAL) && due(now,now+1));
        String sample="{\"schema\":1,\"android\":{\"latest\":\""+CURRENT+"\",\"files\":[]},\"windows\":{\"latest\":\"9.9.9\"}}";
        check(read(new Response(sample)).equals(sample));
        for(int code:new int[]{204,301,302,307,308,401,404,500}){
            Response redirect=new Response(sample);redirect.status=code;fails(()->read(redirect));
        }
        Response timeout=new Response(sample);timeout.timeOut=true;fails(()->read(timeout));
        Response large=new Response(sample);large.declared=MAX_BYTES+1;fails(()->read(large));
        Response chunked=new Response(sample+" ".repeat(MAX_BYTES-sample.length()));
        check(read(chunked).length()==MAX_BYTES);
        chunked.bytes=Arrays.copyOf(chunked.bytes,MAX_BYTES+1);fails(()->read(chunked));
        Response malformed=new Response("{\"a\":\"X\"}");malformed.bytes[6]=(byte)0xff;fails(()->read(malformed));
        for(String body:Arrays.asList("","<html>","[]","{}{}","{\"a\":[}","{\"a\":"+"[".repeat(100)+"]".repeat(100)+"}"))
            fails(()->read(new Response(body)));
        System.out.println("Android release check passed: numeric versions, cooldown, public GET, limits and failures");
    }
}
