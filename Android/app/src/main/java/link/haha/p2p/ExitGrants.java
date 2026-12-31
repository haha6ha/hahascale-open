package link.haha.p2p;

import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;

/** A single tunnel's authenticated cross-account directory. Never used for ordinary traffic. */
final class ExitGrants {
    static final long MAX_AGE=90000;
    static final class Grant {
        final String shareId;
        final long version,until;
        private Grant(String id,long version,long until){
            if(id==null||!id.matches("[a-f0-9]{24}")||version<1)throw new IllegalArgumentException();
            this.shareId=id;this.version=version;this.until=until;
        }
        // A saved identity is only used for comparison. It never populates the live directory.
        static Grant expected(String id,long version,long until){
            if(until<=0||(until!=Long.MAX_VALUE&&until>253402300799999L))throw new IllegalArgumentException();
            return new Grant(id,version,until);
        }
        boolean matches(Grant other){
            return other!=null&&shareId.equals(other.shareId)&&version==other.version&&until==other.until;
        }
        boolean valid(long wallMillis){return wallMillis<until;}
    }
    final Map<Integer,Grant> exits=new LinkedHashMap<>(),clients=new LinkedHashMap<>();
    private final int self;
    private final long fetched;
    ExitGrants(int self,long elapsedMillis){
        if(!MeshPackets.peer(self))throw new IllegalArgumentException();
        this.self=self;fetched=elapsedMillis;
    }
    boolean fresh(long elapsedMillis){
        return elapsedMillis>=fetched&&elapsedMillis-fetched<MAX_AGE;
    }
    private static long parseUntil(String value){
        if(value==null)return Long.MAX_VALUE;
        if(!value.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{3})?Z"))
            throw new IllegalArgumentException();
        SimpleDateFormat parser=new SimpleDateFormat(value.length()==20?
            "yyyy-MM-dd'T'HH:mm:ss'Z'":"yyyy-MM-dd'T'HH:mm:ss.SSS'Z'",Locale.US);
        parser.setLenient(false);
        parser.setTimeZone(TimeZone.getTimeZone("UTC"));
        try{return parser.parse(value).getTime();}
        catch(ParseException invalid){throw new IllegalArgumentException();}
    }
    void add(boolean isExit,String ip,String shareId,long version,String accessUntil){
        int peer=MeshPackets.slot(ip);
        Map<Integer,Grant> list=isExit?exits:clients;
        if(peer==0||peer==self||list.size()>=1024||list.containsKey(peer))throw new IllegalArgumentException();
        list.put(peer,new Grant(shareId,version,parseUntil(accessUntil)));
    }
    Grant lookup(boolean isExit,int peer,long elapsedMillis,long wallMillis){
        Grant grant=(isExit?exits:clients).get(peer);
        return fresh(elapsedMillis)&&grant!=null&&grant.valid(wallMillis)?grant:null;
    }
}
