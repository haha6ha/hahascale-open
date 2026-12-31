package link.haha.p2p;

import java.io.*;
import java.net.*;
import java.util.Arrays;
import java.util.concurrent.*;

// Two native peers, with only the WebRTC hop replaced by in-process delivery.
// All endpoint fixtures bind numeric IPv4 loopback with ephemeral ports.
public final class ServiceTest implements AutoCloseable {
    static final InetAddress LOCAL;
    static {
        try{LOCAL=InetAddress.getByAddress(new byte[]{127,0,0,1});}
        catch(IOException e){throw new AssertionError(e);}
    }
    final CountDownLatch running=new CountDownLatch(2);
    final PeerService[] peers=new PeerService[2];
    volatile boolean error;
    ServiceTest(boolean udp,int provider,int port){
        for (int i=0;i<2;i++){
            int index=i;
            peers[i]=new PeerService(i==0,udp,i==0?provider:port,(op,id,data)->{
                PeerService other=peers[1-index];
                switch (op){
                    case "started": running.countDown();return;
                    case "error": error=true;return;
                    case "packet": other.receive(id,data);break;
                    case "drop": other.drop(id);break;
                    case "connect": other.ready(id);peers[index].ready(id);break;
                    default: throw new AssertionError(op);
                }
                peers[index].ack();
            });
        }
    }
    void start() throws Exception{
        for (PeerService peer:peers) peer.start();
        if (!running.await(15,TimeUnit.SECONDS)) throw new AssertionError("listener failed",peers[0].failure!=null?peers[0].failure:peers[1].failure);
    }
    public void close(){
        for (PeerService peer:peers) peer.close();
        if (error) throw new AssertionError("service failed",peers[0].failure!=null?peers[0].failure:peers[1].failure);
    }
    private static void tcp() throws Exception{
        int port;
        try (ServerSocket temp=new ServerSocket(0,1,LOCAL)){port=temp.getLocalPort();}
        try (ServerSocket service=new ServerSocket(0,2,LOCAL);
             ServiceTest pair=new ServiceTest(false,service.getLocalPort(),port)){
            service.setSoTimeout(5000);
            pair.start();
            try (Socket client=new Socket(LOCAL,port);Socket target=service.accept();
                 Socket client2=new Socket(LOCAL,port);Socket target2=service.accept()){
                for (Socket s:new Socket[]{client,target,client2,target2}) s.setSoTimeout(5000);
                byte[] data=new byte[32769];Arrays.fill(data,(byte)0x8f);
                client.getOutputStream().write(data);client.shutdownOutput();
                client2.getOutputStream().write(13);client2.shutdownOutput();
                if (target2.getInputStream().read()!=13 || target2.getInputStream().read()!=-1) throw new AssertionError();
                target2.getOutputStream().write(14);target2.shutdownOutput();
                if (client2.getInputStream().read()!=14 || client2.getInputStream().read()!=-1) throw new AssertionError();
                if (!Arrays.equals(target.getInputStream().readAllBytes(),data)) throw new AssertionError();
                target.getOutputStream().write(35);target.shutdownOutput();
                if (client.getInputStream().read()!=35 || client.getInputStream().read()!=-1) throw new AssertionError();
            }
        }
    }
    private static void udp() throws Exception{
        int port;
        try (DatagramSocket temp=new DatagramSocket(0,LOCAL)){port=temp.getLocalPort();}
        try (DatagramSocket service=new DatagramSocket(0,LOCAL);
             DatagramSocket client=new DatagramSocket(0,LOCAL);
             DatagramSocket other=new DatagramSocket(0,LOCAL);
             ServiceTest pair=new ServiceTest(true,service.getLocalPort(),port)){
            pair.start();
            service.setSoTimeout(5000);client.setSoTimeout(5000);
            client.send(new DatagramPacket(new byte[]{28},1,LOCAL,port));
            DatagramPacket got=new DatagramPacket(new byte[1],1);service.receive(got);
            if (got.getData()[0]!=28 || !LOCAL.equals(got.getAddress())) throw new AssertionError();
            service.send(new DatagramPacket(new byte[]{19},1,got.getSocketAddress()));
            client.receive(got);if (got.getData()[0]!=19) throw new AssertionError();
            other.send(new DatagramPacket(new byte[]{14},1,LOCAL,port));
            client.send(new DatagramPacket(new byte[16385],16385,LOCAL,port));
            client.send(new DatagramPacket(new byte[]{8},1,LOCAL,port));
            service.receive(got);if (got.getData()[0]!=8) throw new AssertionError("unexpected UDP source/size");
        }
    }
    public static void main(String[] args) throws Exception{
        for(int port:new int[]{0,1023,65536}) {
            try {new PeerService(true,false,port,null);throw new AssertionError("invalid port");}
            catch(IllegalArgumentException expected){}
        }
        tcp();udp();
        System.out.println("Native loopback passed: two simultaneous TCP streams, half-close, UDP, second-client and size limits.");
    }
}
