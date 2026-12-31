package link.haha.p2p;

/** One worker per VPN run. Settings wake the existing wait, never start a second worker. */
final class ReconnectPolicy {
    interface Clock { long now(); }
    static final int DEFAULT_SECONDS=5;
    private static final int[] INTERVALS={1,3,5,10,15,30,60};
    private boolean enabled,retrying,stopped;
    private int seconds;
    private long failedAt;

    ReconnectPolicy(boolean enabled,int seconds){
        this.enabled=enabled;
        this.seconds=seconds(seconds);
    }

    static int[] intervals(){return INTERVALS.clone();}
    static int seconds(int value){
        for(int interval:INTERVALS)if(value==interval)return value;
        return DEFAULT_SECONDS;
    }

    static boolean temporary(int status){
        return status==408 || status>=500&&status<=599;
    }

    // A mobile handover can tear down an established TLS socket with SSLException
    // rather than SocketException. Never treat trust or negotiation errors as success.
    static boolean interruptedTls(javax.net.ssl.SSLException e){
        if(e instanceof javax.net.ssl.SSLHandshakeException||
            e instanceof javax.net.ssl.SSLPeerUnverifiedException||
            e instanceof javax.net.ssl.SSLProtocolException||
            e instanceof javax.net.ssl.SSLKeyException)return false;
        Throwable cause=e;
        for(int n=0;cause!=null&&n<12;n++,cause=cause.getCause())
            if(cause instanceof java.security.GeneralSecurityException||
                cause instanceof javax.net.ssl.SSLHandshakeException||
                cause instanceof javax.net.ssl.SSLPeerUnverifiedException)return false;
        return true;
    }

    // Return true when the caller must stop a pending or in-flight retry.
    // A healthy connection and the user's initial connection are unaffected.
    synchronized boolean configure(boolean enabled,int seconds){
        this.enabled=enabled;
        this.seconds=seconds(seconds);
        boolean stop=!enabled&&retrying&&!stopped;
        if(stop)stopped=true;
        notifyAll();
        return stop;
    }

    synchronized boolean schedule(long now){
        if(stopped||!enabled)return false;
        retrying=true;
        failedAt=now;
        return true;
    }

    // Delay changes are relative to the last failure, including time already spent waiting.
    synchronized long remaining(long now){
        if(stopped||!retrying)return -1;
        return Math.max(0,seconds*1000L-Math.max(0,now-failedAt));
    }

    synchronized boolean awaitRetry(Clock clock)throws InterruptedException{
        while(true){
            long delay=remaining(clock.now());
            if(delay<=0)return delay==0;
            wait(delay);
        }
    }

    synchronized boolean connected(){
        if(stopped)return false;
        retrying=false;
        return true;
    }

    synchronized void cancel(){
        stopped=true;
        notifyAll();
    }
}
