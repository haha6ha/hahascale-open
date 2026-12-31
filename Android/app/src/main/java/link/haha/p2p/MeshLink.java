package link.haha.p2p;

/** Paths of one authenticated tunnel, as the Rust engine observes them. */
final class MeshLink {
    private final long engine;
    MeshLink(long engine){this.engine=engine;}

    private String path(String command,int slot,String none){
        String code=slot>0?NativeMesh.ask(engine,command,slot):null;
        return code==null?none:code;
    }
    String status(int slot){return path("PATH",slot,"NOUDP");}
    String exitStatus(int slot){return path("EXITPATH",slot,"WAIT");}
    private int[] slots(int kind){
        String list=NativeMesh.ask(engine,"SLOTS",kind);
        if(list==null||list.isEmpty())return new int[0];
        String[] parts=list.split(",");
        int[] slots=new int[parts.length];
        for(int i=0;i<slots.length;i++)slots[i]=Integer.parseInt(parts[i]);
        return slots;
    }
    int[] activeSlots(){return slots(0);}
    int[] activeExits(){return slots(4);}
    /** What two people compare to be sure that nobody is between their devices. */
    static final class Safety {
        final boolean changed;
        final String code;
        Safety(String line){changed=line.charAt(0)=='1';code=line.substring(2);}
    }
    /** Null while no key of this device is known. */
    Safety safety(int slot){
        String line=slot>0?NativeMesh.ask(engine,"SAFETY",slot):null;
        return line==null||line.isEmpty()?null:new Safety(line);
    }
    /** A shared exit is tested under its grant, other shares on a verified direct path. */
    boolean sharedPing(int slot,boolean exit){return slot>0&&"1".equals(NativeMesh.ask(engine,"MAYPING",slot,exit?1:0));}
    void trust(int slot){NativeMesh.ask(engine,"TRUST",slot);}
    boolean allowSharing(boolean enabled){return "1".equals(NativeMesh.ask(engine,"SHARE",enabled?1:0));}
    boolean allowsSharing(){return "1".equals(NativeMesh.ask(engine,"SHARED"));}
}
