package link.haha.p2p;

import static link.haha.p2p.I18n.*;

public final class PeerPresenceTest {
    private static int checks;
    private static void check(boolean ok){if(!ok)throw new AssertionError("Presence case "+(checks+1));checks++;}
    public static void main(String[] args){
        PeerPresence p=new PeerPresence();
        check(PeerPresence.describe("LAN")==PATH_LAN);
        check(PeerPresence.describe("NOACK")==PATH_NO_ACK);
        check(PeerPresence.describe("WAIT")==PATH_WAIT);
        check(PeerPresence.describe("RELAY")==RELAY);
        check(PeerPresence.describe("FALLBACK")==PATH_FALLBACK);
        check(PeerPresence.describeExit("FALLBACK")==PATH_FALLBACK);
        check(PeerPresence.relayed(PATH_FALLBACK)&&!PeerPresence.direct(PATH_FALLBACK));
        check(PeerPresence.describe("V6")==PATH_V6);
        for(String code:new String[]{"LAN","V6","DIRECT","RELAY","FALLBACK","NOLAN","NOACK","NOADDR","WAIT","NOUDP","NOCTL","PROBE","CHANGED"})
            check(PeerPresence.hint(PeerPresence.describe(code))!=null);
        check(PeerPresence.hint(PATH_CHECKING)==null&&PeerPresence.hint(OFFLINE)==null&&PeerPresence.hint(null)==null);
        check(PeerPresence.describe("UNKNOWN")==PATH_UNCONFIRMED);
        check(PeerPresence.describe(null)==PATH_UNCONFIRMED);
        check(PeerPresence.describe("CHECK")==PATH_CHECKING);
        check(PeerPresence.describe("NOADDR")==PATH_NO_ADDR);
        check(PeerPresence.describeExit("WAIT")==PATH_UNCONFIRMED);
        check(PeerPresence.describeExit("RELAY")==RELAY);
        check(PeerPresence.describeExit("DIRECT")==DIRECT_PATH);
        check(PeerPresence.describeExit("LAN")==PATH_LAN);
        check(PeerPresence.describeExit("V6")==PATH_V6);
        check(PeerPresence.direct(PATH_V6)&&PeerPresence.direct(DIRECT_PATH)&&PeerPresence.direct(PATH_LAN));
        check(!PeerPresence.direct(RELAY)&&!PeerPresence.direct(PATH_UNCONFIRMED));
        check(!PeerPresence.services(null)&&!PeerPresence.services("")&&!PeerPresence.services("none"));
        check(PeerPresence.services("all")&&PeerPresence.services("tcp:443"));
        check(p.path(false,true,true,true,"DIRECT",5)==PATH_CHECKING);
        check(p.reason(true,true,true,true,5)==PING_CHECK);
        p.updated(100);
        // The VPN changes path independently of the authenticated directory.
        check(p.path(false,true,true,true,"RELAY",101)==RELAY);
        check(p.path(false,true,true,true,"DIRECT",102)==DIRECT_PATH);
        check(p.path(false,true,true,true,null,103)==PATH_UNCONFIRMED);
        check(p.path(false,true,true,true,"NOUDP",103)==PATH_NO_UDP);
        for(String code:new String[]{"DIRECT","LAN","V6","RELAY","FALLBACK","NOACK",null}){
            check(p.path(true,true,true,true,code,104)==THIS_DEVICE);
            check(p.path(false,false,true,true,code,105)==OFFLINE);
            check(p.path(false,true,true,false,code,106)==DISCONNECTED);
            check(p.path(false,true,false,true,code,107)==PATH_CHECKING);
            check(p.path(false,true,true,true,code,15101)==PATH_CHECKING);
            check(p.path(false,true,true,true,code,99)==PATH_CHECKING);
        }
        check(p.reason(true,false,true,true,101)==PING_OFFLINE);
        check(p.reason(false,true,true,true,101)==PING_UNAVAILABLE);
        check(p.reason(true,true,true,false,101)==PING_CONNECT);
        check(p.reason(true,true,false,true,101)==PING_CHECK);
        check(p.reason(true,true,true,true,101)==null);
        check(p.begin(101,false,false)==0);
        p.expedite();
        long inFlight=p.begin(102,true,false);
        check(inFlight>0&&p.begin(30000,true,false)==0);
        p.pause();
        check(p.path(false,true,true,true,"DIRECT",110)==PATH_CHECKING);
        check(!p.finish(inFlight,110,true));
        check(p.reason(true,true,true,true,111)==PING_CHECK);
        long retry=p.begin(112,false,false);
        check(p.finish(retry,115,true));
        check(p.reason(true,true,true,true,116)==null);
        check(p.begin(2511,true,false)==0);
        check(!p.finish(p.begin(2512,true,false),2519,false));
        check(p.path(false,true,true,true,"RELAY",2520)==PATH_CHECKING);
        check(p.reason(true,true,true,true,2520)==PING_CHECK);
        check(p.finish(p.begin(6200,false,true),6204,true));
        check(p.reason(true,true,true,true,21205)==PING_CHECK);
        long previous=p.begin(22000,false,false);
        p.updated(22010);
        check(!p.finish(previous,22011,false));
        check(p.reason(true,true,true,true,22012)==null);
        check(p.reason(true,false,true,true,22014)==PING_OFFLINE);
        check(p.reason(true,true,true,true,25000)==null);
        check(PeerPresence.describe("CHANGED")==PATH_KEY_CHANGED&&PeerPresence.describeExit("CHANGED")==PATH_KEY_CHANGED);
        I18n.select("zh",java.util.Locale.US);
        check(PeerPresence.accessLabel("none",true).equals("仅出口节点"));
        check(PeerPresence.accessLabel("all",false).equals("不限服务"));
        check(PeerPresence.accessLabel("tcp:443",true).equals("tcp:443  ·  出口节点"));
        check(PeerPresence.accessLabel("none",false).equals(NO_SERVICES.t()));
        check(CURRENT_PATH.f(DIRECT_PATH.t()).equals("当前路径 · P2P 直连"));
        check(CURRENT_PATH.f(RELAY.t()).equals("当前路径 · VPS 中继"));
        I18n.select("en",java.util.Locale.CHINA);
        check(PeerPresence.accessLabel("none",true).equals("Exit node only"));
        check(PeerPresence.accessLabel("all",false).equals("All services"));
        check(PeerPresence.accessLabel("tcp:443",true).equals("tcp:443  ·  Exit node"));
        check(CURRENT_PATH.f(DIRECT_PATH.t()).equals("Current path · P2P direct"));
        check(CURRENT_PATH.f(RELAY.t()).equals("Current path · VPS relay"));
        System.out.println("Device presence, current paths and offline Ping checks passed: "+checks);
    }
}
