package link.haha.p2p;

/** At most one test per authenticated connection. Rust sends and matches each probe. */
final class MeshPing {
    static final int DEFAULT_COUNT=10, CONTINUOUS=0, RECENT=3;
    static final long LOST=-1;
    private final long engine;
    private volatile Test active;

    static final class Test {
        private final String id;
        private Test(String id){this.id=id;}
    }

    // Only completed attempts count towards loss. A stopped, in-flight ping is discarded.
    static final class Stats {
        final long done,received,average,min,max;
        final long[] recent=new long[RECENT];
        final boolean complete;
        private Stats(String[] values){
            done=Long.parseLong(values[0]);received=Long.parseLong(values[1]);
            average=Long.parseLong(values[2]);min=Long.parseLong(values[3]);max=Long.parseLong(values[4]);
            for(int i=0;i<RECENT;i++)recent[i]=Long.parseLong(values[5+i]);
            complete="1".equals(values[5+RECENT]);
        }
    }

    MeshPing(long engine){this.engine=engine;}

    static boolean validCount(int count){
        return count==DEFAULT_COUNT||count==30||count==100||count==CONTINUOUS;
    }
    synchronized Test start(int target,int count,long now){return start(target,count,false);}
    /** The engine picks the way to test a shared device and ends the test with its grant. */
    synchronized Test start(int target,int count,boolean shared){
        String id=target>0&&validCount(count)?NativeMesh.ask(engine,shared?"SHAREPING":"PING",target,count):null;
        return active=id==null?null:new Test(id);
    }
    private Stats read(Test test,int stop){
        String values=test==null?null:NativeMesh.ask(engine,"PONG",test.id,stop);
        return values==null?null:new Stats(values.split("\t"));
    }
    Stats snapshot(Test test,long now){return read(test,0);}
    Stats stop(Test test,long now){return read(test,1);}
    synchronized void cancel(Test test){
        if(test==null||active!=test)return;
        active=null;
        read(test,1);
    }
}
