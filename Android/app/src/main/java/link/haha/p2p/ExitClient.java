package link.haha.p2p;

/** Exit discovery and the live exit of one connection. Rust owns the lease. */
final class ExitClient {
    private final long engine;
    ExitClient(long engine){this.engine=engine;}
    private String state(int field){
        String state=NativeMesh.ask(engine,"STATE");
        return state==null?"0":state.split("\t")[field];
    }
    int target(){return Integer.parseInt(state(1));}
    boolean ready(long now){return "1".equals(state(2));}
    boolean offered(int peer,long now){return "1".equals(NativeMesh.ask(engine,"OFFERED",peer));}
    private void find(int reset,int[] peers){
        StringBuilder list=new StringBuilder();
        for(int peer:peers)if(MeshPackets.peer(peer)){
            if(list.length()>0)list.append(',');
            list.append(peer);
        }
        NativeMesh.ask(engine,"FIND",reset,list);
    }
    void discover(int[] peers){find(1,peers);}
    void extend(int[] peers){find(0,peers);}
}
