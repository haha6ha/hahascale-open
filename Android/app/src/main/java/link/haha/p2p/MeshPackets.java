package link.haha.p2p;

/** Addresses of the private network. Rust checks every packet. */
final class MeshPackets {
    static final int MTU=1280;
    static final String NETWORK="10.203.0.0",PREFIX6="fd73:6861:6861::";
    private MeshPackets(){}
    static boolean peer(int slot){return slot>0&&slot<65534;}
    static String address6(int slot){
        if(!peer(slot))throw new IllegalArgumentException();
        return PREFIX6+Integer.toHexString(slot);
    }
    static int slot(String ip){
        if(ip==null||!ip.matches("10\\.203\\.(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})"))return 0;
        String[] parts=ip.split("\\.");
        int a=Integer.parseInt(parts[2]), b=Integer.parseInt(parts[3]);
        int n=256*a+b;
        return a<=255&&b<=255&&peer(n)?n:0;
    }
}
