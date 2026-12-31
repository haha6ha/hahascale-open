package link.haha.p2p;

import java.util.*;

public final class RemoteSettingsTest {
    private static void check(boolean ok,String description){if(!ok)throw new AssertionError(description);}
    private static Map<String,Object> used(boolean share){
        Map<String,Object> used=new HashMap<>();
        used.put(RemoteSettings.SHIELDS,false);used.put(RemoteSettings.EXIT,"");used.put(RemoteSettings.PROVIDE,share);
        return used;
    }
    public static void main(String[] args){
        String[] saved={""};
        RemoteSettings.Store store=new RemoteSettings.Store(){
            public String read(){return saved[0];}
            public void write(String text){saved[0]=text;}
        };
        String a="aaaaaaaaaaaaaaaaaaaaaaaa";
        RemoteSettings r=new RemoteSettings(store);
        check(r.due("",used(false),0),"first report");
        r.answered(used(false),"");
        check(!r.due("",used(false),0),"nothing new");
        check(r.due(a,used(false),0),"a request");
        r.answered(used(false),a);
        check(r.take(RemoteSettings.SHIELDS,true,used(false),false),"applies at once");
        check(!r.take(RemoteSettings.SHIELDS,false,used(false),false),"already in use");
        check(!r.take("ssh",true,used(false),false)&&"failed".equals(r.problems().get("ssh")),"not supported here");
        r.done("ssh",null);
        check(!r.take(RemoteSettings.PROVIDE,true,used(false),false)&&RemoteSettings.PROVIDE.equals(r.waiting()),"asks here first");
        check(r.due(a,used(false),0),"the server learns that it waits");
        r=new RemoteSettings(store);
        check(r.waiting()!=null,"a restart keeps the question");
        r.done(RemoteSettings.PROVIDE,"declined");
        check(r.waiting()==null&&"declined".equals(new RemoteSettings(store).problems().get(RemoteSettings.PROVIDE)),"declined");
        // Turned on here: that is the consent, and nothing is open any more.
        check(r.due("",used(true),0)&&r.problems().isEmpty(),"done here");
        check(new RemoteSettings(store).take(RemoteSettings.PROVIDE,true,used(false),false),"asked once only");
        // The networks of a question are kept as well. Another setting has its own answer.
        Map<String,Object> none=used(false);none.put(RemoteSettings.SUBNETS,new ArrayList<String>());
        List<String> nets=Arrays.asList("192.168.1.0/24","10.0.5.0/24");
        check(r.due("",none,0)&&!r.take(RemoteSettings.SUBNETS,nets,none,false),"asks for the subnets");
        r=new RemoteSettings(store);
        check(RemoteSettings.SUBNETS.equals(r.waiting())&&nets.equals(r.asked(RemoteSettings.SUBNETS)),"keeps the subnets");
        r.agree(RemoteSettings.SUBNETS);r.done(RemoteSettings.SUBNETS,null);
        check(r.take(RemoteSettings.SUBNETS,nets,none,false)&&!r.take(RemoteSettings.SUBNETS,new ArrayList<String>(),none,false),"agreed to");
        saved[0]="agreed;ssh:failed";
        check(new RemoteSettings(store).take(RemoteSettings.PROVIDE,true,used(false),false),"the earlier form");
        // Every new entry of a list is asked for, and the question survives a restart.
        String page="[{\"path\":\"/ä;b\"}]";
        none.put("serve","[]");
        check(!r.take("serve",page,none,true)&&page.equals(new RemoteSettings(store).asked("serve")),"asks for a page");
        r.done("serve","declined");
        check(r.waiting()==null&&!saved[0].contains("asked-"),"the question is gone");
        none.put("serve",page);
        check(!r.take("serve",page,none,false)&&r.problems().get("serve")==null&&r.take("serve","[]",none,false),"removing needs no answer");
        // A server without this is left alone for a while.
        r.failed(1000);
        check(!r.due(a,used(false),2000)&&r.due(a,used(false),301000),"pause");
    }
}
