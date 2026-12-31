package link.haha.p2p;

import java.util.HashSet;
import static link.haha.p2p.DirectConsent.*;
import static link.haha.p2p.DirectConsent.Mode.*;

/** Memory-only preference store and fake WSS connections, no account or APK required. */
public final class DirectConsentTest {
    private static int checks;
    private static void check(boolean ok){if(!ok)throw new AssertionError("Direct consent check "+checks);checks++;}
    private static final class Memory implements Store {
        final HashSet<String> enabled=new HashSet<>();
        public boolean remembered(String key){return enabled.contains(key);}
        public void save(String key,boolean on){if(on)enabled.add(key);else enabled.remove(key);}
    }
    private static final class FakeLink implements Link {
        boolean shared,closed;
        public boolean share(boolean on){return shared=on&&!closed;}
    }
    public static void main(String[] args){
        String id="0123456789abcdef01234567";
        String site="https://office.example.test";
        String a=key(site,id),b=key(site,"0123456789abcdef01234568"),other=key(site+":8443",id);
        check(a.matches("[0-9a-f]{64}")&&!a.contains(id));
        check(a.equals(key("HTTPS://OFFICE.EXAMPLE.TEST:443/",id)));
        check(!a.equals(b)&&!a.equals(other)&&!a.equals(key("https://other.example.test",id)));
        check(key(site,null)==null&&key(site,"alice")==null&&key("http://office.example.test",id)==null);
        Memory store=new Memory();
        FakeLink first=new FakeLink();
        restore(store,a,first);
        check(!first.shared&&mode(store,a,false)==OFF);
        check(!change(store,null,null,ALWAYS,true,first));
        check(!change(store,a,null,ALWAYS,true,first));
        check(!change(store,a,b,ALWAYS,true,first));
        check(!change(store,a,other,ALWAYS,true,first));
        check(!change(store,a,a,ONCE,false,first)&&!first.shared);
        check(change(store,a,a,ONCE,true,first)&&first.shared&&mode(store,a,true)==ONCE);
        check(store.enabled.isEmpty());
        FakeLink next=new FakeLink();
        restore(store,a,next);
        check(!next.shared&&mode(store,a,false)==OFF);
        check(change(store,a,a,ALWAYS,true,next)&&next.shared&&mode(store,a,true)==ALWAYS);
        for(String scope:new String[]{null,b,other}){
            FakeLink isolated=new FakeLink();
            restore(store,scope,isolated);
            check(!isolated.shared&&mode(store,scope,false)==OFF);
        }
        FakeLink again=new FakeLink();
        restore(store,key(site,id),again);
        check(again.shared&&mode(store,a,true)==ALWAYS);
        check(!change(store,a,a,ONCE,false,again)&&again.shared&&store.remembered(a));
        check(change(store,a,a,ONCE,true,again)&&again.shared&&!store.remembered(a));
        check(change(store,a,a,OFF,true,again)&&!again.shared&&mode(store,a,false)==OFF);
        check(change(store,a,a,ALWAYS,false,null)&&mode(store,a,false)==ALWAYS);
        check(change(store,a,a,OFF,false,null)&&!store.remembered(a));
        restore(store,a,again);check(!again.shared);
        check(change(store,a,a,ALWAYS,false,again)&&again.shared);
        check(change(store,a,a,OFF,false,again)&&!again.shared);
        again.closed=true;
        check(!change(store,a,a,ONCE,true,again)&&!store.remembered(a));
        check(change(store,a,a,ALWAYS,true,again)&&!again.shared&&mode(store,a,false)==ALWAYS);
        check(!change(store,a,b,OFF,true,again)&&store.remembered(a));
        System.out.println("Android scoped direct consent checks passed: "+checks);
    }
}
