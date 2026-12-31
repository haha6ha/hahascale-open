package link.haha.p2p;

import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

/** No service, wall-clock sleeps, credentials or network. */
public final class ReconnectPolicyTest {
    private static int checks;
    private static void check(boolean value){
        if(!value)throw new AssertionError("Reconnect check "+checks);
        checks++;
    }

    private static void waiting(boolean disable,boolean cancel)throws Exception{
        ReconnectPolicy policy=new ReconnectPolicy(true,60);
        check(policy.schedule(1000));
        CountDownLatch waiting=new CountDownLatch(1);
        FutureTask<Boolean> worker=new FutureTask<>(()->policy.awaitRetry(()->{
            waiting.countDown();
            return 6000;
        }));
        Thread thread=new Thread(worker,"test-vpn-wait");
        thread.setDaemon(true);
        thread.start();
        try{
            check(waiting.await(2,TimeUnit.SECONDS));
            if(cancel)policy.cancel();
            else check(policy.configure(!disable,3)==disable);
            check(worker.get(2,TimeUnit.SECONDS)==(!disable&&!cancel));
            if(disable||cancel){
                check(!policy.configure(true,1));
                check(!policy.connected()&&!policy.schedule(7000));
            }
        }finally{thread.interrupt();}
    }

    public static void main(String[] args)throws Exception{
        int[] options={1,3,5,10,15,30,60};
        check(Arrays.equals(ReconnectPolicy.intervals(),options));
        ReconnectPolicy.intervals()[0]=0;
        check(ReconnectPolicy.intervals()[0]==1);
        for(int n:new int[]{-1,0,2,6,61,Integer.MAX_VALUE})check(ReconnectPolicy.seconds(n)==5);
        for(int n:options){
            ReconnectPolicy policy=new ReconnectPolicy(true,n);
            check(policy.schedule(1234));
            check(policy.remaining(1234)==n*1000L);
            check(policy.remaining(1234+n*1000L-1)==1);
            check(policy.remaining(1234+n*1000L)==0);
        }
        for(int status:new int[]{200,301,400,401,403,404,409,429})check(!ReconnectPolicy.temporary(status));
        for(int status:new int[]{408,500,502,503,504})check(ReconnectPolicy.temporary(status));
        check(ReconnectPolicy.interruptedTls(new javax.net.ssl.SSLException("read interrupted")));
        check(!ReconnectPolicy.interruptedTls(new javax.net.ssl.SSLHandshakeException("invalid handshake")));
        check(!ReconnectPolicy.interruptedTls(new javax.net.ssl.SSLPeerUnverifiedException("unverified")));
        check(!ReconnectPolicy.interruptedTls(new javax.net.ssl.SSLException(new java.security.cert.CertificateException())));
        ReconnectPolicy policy=new ReconnectPolicy(false,5);
        check(policy.connected()&&!policy.schedule(0));
        check(!policy.configure(true,5));
        for(int i=0;i<20;i++){
            long now=i*8000L;
            check(policy.schedule(now));
            check(policy.remaining(now+4999)==1);
            check(policy.awaitRetry(()->now+5000));
        }
        check(policy.connected());
        check(!policy.configure(false,10)&&policy.connected());
        check(!policy.schedule(180000));
        check(!policy.configure(true,1)&&policy.schedule(180000));
        check(!policy.configure(true,30)&&policy.remaining(180500)==29500);
        check(policy.awaitRetry(()->210000));
        // Disabling during the new ticket/handshake also invalidates that worker.
        check(policy.configure(false,1)&&!policy.connected());
        waiting(false,false);
        waiting(true,false);
        waiting(false,true);
        System.out.println("Reconnect policy passed: "+checks);
    }
}
