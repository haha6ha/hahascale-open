package link.haha.p2p;

import java.io.*;
import java.net.*;
import java.nio.*;
import java.nio.channels.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/** One confirmed loopback service. Socket addresses never come from a peer. */
final class PeerService implements Closeable {
    interface Sink {void event(String op,int id,byte[] data);}
    static final int MAX=16384, STREAMS=4;
    private static final byte[] EMPTY=new byte[0];
    private final boolean host,udp;
    private final int port;
    private final Sink sink;
    private final ArrayBlockingQueue<Runnable> inbox=new ArrayBlockingQueue<>(32);
    private final AtomicInteger pending=new AtomicInteger();
    private final HashMap<Integer,Stream> streams=new HashMap<>();
    private final ByteBuffer packet=ByteBuffer.allocate(MAX+1);
    private volatile boolean stopped;
    volatile Exception failure;
    private volatile Selector selector;
    private DatagramChannel datagrams;
    private SocketAddress target;
    private int nextId;
    private InetAddress loopback;

    PeerService(boolean host,boolean udp,int port,Sink sink){
        if (port<1024 || port>65535) throw new IllegalArgumentException();
        this.host=host;this.udp=udp;this.port=port;this.sink=sink;
    }
    void start(){new Thread(this::run,"local-service").start();}
    private void wake(){Selector s=selector;if (s!=null && s.isOpen()) s.wakeup();}
    public void close(){stopped=true;wake();}
    void ack(){
        if (pending.decrementAndGet()<0) throw new IllegalStateException();
        wake();
    }
    private void emit(String op,int id,byte[] data){
        if (stopped) return;
        if (pending.incrementAndGet()>16) throw new IllegalStateException();
        sink.event(op,id,data);
    }
    private void post(Runnable task){
        if (stopped) return;
        if (!inbox.offer(task)) throw new IllegalStateException();
        wake();
    }
    void ready(int id){
        if (udp || id<1) throw new IllegalArgumentException();
        post(()->{
            Stream stream=streams.get(id);
            if (!host) {
                if (stream!=null) stream.ready=true;
                return;
            }
            if (stream!=null || streams.size()>=STREAMS) {emit("drop",id,EMPTY);return;}
            try {
                SocketChannel socket=SocketChannel.open();
                try {
                    socket.configureBlocking(false);
                    socket.connect(new InetSocketAddress(loopback,port));
                    new Stream(id,socket,true);
                } catch (IOException e){socket.close();throw e;}
            } catch (IOException e){emit("drop",id,EMPTY);}
        });
    }
    void drop(int id){
        post(()->{
            Stream s=streams.get(id);
            if (s!=null) s.remoteClosed=true;
        });
    }
    void receive(int id,byte[] data){
        if (data.length>MAX || (udp?(id!=0 || data.length==0):id<1)) throw new IllegalArgumentException();
        post(()->{
            if (udp) {
                try {
                    if (target!=null) datagrams.send(ByteBuffer.wrap(data),target);
                } catch (IOException e){throw new IllegalStateException(e);}
            } else {
                Stream s=streams.get(id);
                if (s==null) return;
                if (s.remoteEof || s.out.size()>=32) s.end();
                else if (data.length==0) s.remoteEof=true;
                else s.out.add(ByteBuffer.wrap(data));
            }
        });
    }
    private final class Stream {
        final int id;
        final SocketChannel ch;
        final SelectionKey key;
        final long created=System.nanoTime();
        final ArrayDeque<ByteBuffer> out=new ArrayDeque<>();
        boolean ready,localEof,remoteEof,remoteClosed,shutdown;
        Stream(int id,SocketChannel socket,boolean ready) throws IOException {
            this.id=id;this.ch=socket;this.ready=ready;
            key=ch.register(selector,0,this);streams.put(id,this);
        }
        void end(){
            if (streams.remove(id)==null) return;
            key.cancel();
            try {ch.close();} catch(IOException ignored){}
            if (!remoteClosed) emit("drop",id,EMPTY);
        }
        void update(){
            try {
                if (remoteClosed && out.isEmpty()) {end();return;}
                if (!ready || !ch.isConnected()){
                    if (System.nanoTime()-created>10000000000L) {end();return;}
                    key.interestOps(ch.isConnectionPending()?SelectionKey.OP_CONNECT:0);
                    return;
                }
                if (remoteEof && out.isEmpty() && !shutdown) {
                    ch.socket().shutdownOutput();shutdown=true;
                }
                if (shutdown && localEof) {end();return;}
                int mask=out.isEmpty()?0:SelectionKey.OP_WRITE;
                if (!localEof && !remoteClosed && pending.get()<8) mask|=SelectionKey.OP_READ;
                key.interestOps(mask);
            } catch (IOException e) {end();}
        }
        void io(){
            try {
                if (key.isConnectable()) {ch.finishConnect();return;}
                if (key.isWritable() && !out.isEmpty()) {
                    ch.write(out.peek());if (!out.peek().hasRemaining()) out.remove();
                }
                if (key.isReadable() && pending.get()<8) {
                    packet.clear();packet.limit(MAX);
                    int n=ch.read(packet);
                    if (n<0) {localEof=true;emit("packet",id,EMPTY);}
                    else if (n>0) emit("packet",id,Arrays.copyOf(packet.array(),n));
                }
            } catch (IOException e) {end();}
        }
    }
    private void accept(ServerSocketChannel server) throws IOException {
        SocketChannel socket=server.accept();
        if (socket==null) return;
        if (streams.size()>=STREAMS || pending.get()>=8 || !loopback.equals(socket.socket().getInetAddress())) {socket.close();return;}
        try {
            socket.configureBlocking(false);
            new Stream(++nextId,socket,false);
            emit("connect",nextId,EMPTY);
        } catch(IOException e){socket.close();throw e;}
    }
    private void datagram() throws IOException {
        packet.clear();
        SocketAddress from=datagrams.receive(packet);
        if (!(from instanceof InetSocketAddress) || !loopback.equals(((InetSocketAddress)from).getAddress()) ||
            ((InetSocketAddress)from).getPort()<1024 || packet.position()==0 || packet.position()>MAX) return;
        if (target==null) target=from; // First loopback client only, never an address in a WebRTC message.
        if (target.equals(from) && pending.get()<8) emit("packet",0,Arrays.copyOf(packet.array(),packet.position()));
    }
    private void run(){
        boolean error=false;
        ServerSocketChannel server=null;
        try {
            selector=Selector.open();
            loopback=InetAddress.getByAddress(new byte[]{127,0,0,1});
            if (stopped) return;
            if (udp) {
                datagrams=DatagramChannel.open();datagrams.configureBlocking(false);
                datagrams.socket().bind(new InetSocketAddress(loopback,host?0:port));
                if (host) target=new InetSocketAddress(loopback,port);
                datagrams.register(selector,SelectionKey.OP_READ);
            } else if (!host) {
                server=ServerSocketChannel.open();server.configureBlocking(false);
                server.socket().bind(new InetSocketAddress(loopback,port),STREAMS);
                server.register(selector,SelectionKey.OP_ACCEPT);
            }
            if (!stopped) sink.event("started",0,EMPTY);
            while (!stopped){
                Runnable task;
                while (!stopped && (task=inbox.poll())!=null) task.run();
                if (stopped) break;
                for (Stream s:new ArrayList<>(streams.values())) s.update();
                selector.select(250);
                Iterator<SelectionKey> keys=selector.selectedKeys().iterator();
                while (!stopped && keys.hasNext()){
                    SelectionKey k=keys.next();keys.remove();
                    if (!k.isValid()) continue;
                    if (k.channel()==server) accept(server);
                    else if (k.channel()==datagrams) datagram();
                    else ((Stream)k.attachment()).io();
                }
            }
        } catch (IOException | RuntimeException e) {error=!stopped;if (error) failure=e;}
        finally {
            stopped=true;
            for (Stream s:new ArrayList<>(streams.values())) s.end();
            if (server!=null) try {server.close();} catch (IOException ignored){}
            if (datagrams!=null) try {datagrams.close();} catch (IOException ignored){}
            if (selector!=null) try {selector.close();} catch (IOException ignored){}
            inbox.clear();
            if (error) sink.event("error",0,EMPTY);
        }
    }
}
