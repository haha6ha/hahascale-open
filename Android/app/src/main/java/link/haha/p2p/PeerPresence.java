package link.haha.p2p;

import static link.haha.p2p.I18n.*;

/** Activity-owned online snapshot. A failed refresh, a pause, and a stale
 * snapshot all close the Ping gate. Old requests cannot re-enable the UI. */
final class PeerPresence {
    private long verifiedAt=-1,lastCheck=-1,epoch;
    private boolean checking;
    static I18n describe(String code){
        if(code==null)return PATH_UNCONFIRMED;
        switch(code){
            case "LAN":return PATH_LAN;
            case "V6":return PATH_V6;
            case "DIRECT":return DIRECT_PATH;
            case "RELAY":return RELAY;
            case "FALLBACK":return PATH_FALLBACK;
            case "NOLAN":return PATH_NO_LAN;
            case "NOACK":return PATH_NO_ACK;
            case "NOADDR":return PATH_NO_ADDR;
            case "WAIT":return PATH_WAIT;
            case "NOUDP":return PATH_NO_UDP;
            case "NOCTL":return PATH_NO_CTL;
            case "PROBE":return PATH_PROBE;
            case "CHANGED":return PATH_KEY_CHANGED;
            case "CHECK":return PATH_CHECKING;
            default:return PATH_UNCONFIRMED;
        }
    }
    /** One line about the path, as in the desktop programs. */
    static I18n hint(I18n path){
        if(path==null)return null;
        switch(path){
            case PATH_LAN:return HINT_LAN;
            case PATH_V6:return HINT_V6;
            case DIRECT_PATH:return HINT_DIRECT;
            case RELAY:return HINT_RELAY;
            case PATH_FALLBACK:return HINT_FALLBACK;
            case PATH_NO_LAN:return HINT_NO_LAN;
            case PATH_NO_ACK:return HINT_NO_ACK;
            case PATH_NO_ADDR:return HINT_NO_ADDR;
            case PATH_WAIT:return HINT_WAIT;
            case PATH_NO_UDP:return HINT_NO_UDP;
            case PATH_NO_CTL:return HINT_NO_CTL;
            case PATH_PROBE:return HINT_PROBE;
            case PATH_KEY_CHANGED:return HINT_KEY;
            default:return null;
        }
    }
    static boolean direct(I18n state){return state==DIRECT_PATH||state==PATH_LAN||state==PATH_V6;}
    static boolean relayed(I18n state){return state==RELAY||state==PATH_FALLBACK;}
    static I18n describeExit(String code){
        return "WAIT".equals(code)?PATH_UNCONFIRMED:describe(code);
    }
    static boolean services(String access){return access!=null&&!access.trim().isEmpty()&&!"none".equals(access);}
    static String accessLabel(String access,boolean exit){
        if(!services(access))return exit?SHARED_EXIT_ONLY.t():NO_SERVICES.t();
        String text="all".equals(access)?SHARED_ALL_SERVICES.t():access;
        return exit?text+"  ·  "+EXIT_TITLE.t():text;
    }

    void updated(long now){epoch++;verifiedAt=lastCheck=now;}
    void pause(){epoch++;verifiedAt=lastCheck=-1;}
    void expedite(){lastCheck=-1;}

    long begin(long now,boolean testing,boolean inspecting){
        int interval=testing?2400:inspecting?3600:7200;
        if(checking||lastCheck>=0&&now-lastCheck<interval)return 0;
        checking=true;lastCheck=now;
        return ++epoch;
    }
    boolean finish(long token,long now,boolean valid){
        if(!checking||token<=0)return false;
        checking=false;
        if(token!=epoch||!valid){
            if(token==epoch)verifiedAt=-1;
            return false;
        }
        verifiedAt=now;
        return true;
    }
    private boolean fresh(boolean foreground,long now){
        return foreground && verifiedAt>=0 && now>=verifiedAt && now-verifiedAt<=15000;
    }
    // A missing direct path is not evidence that a relay packet was sent.
    I18n path(boolean local,boolean online,boolean foreground,boolean connected,String code,long now){
        if(local)return THIS_DEVICE;
        if(!online)return OFFLINE;
        if(!connected)return DISCONNECTED;
        if(!fresh(foreground,now))return PATH_CHECKING;
        return describe(code);
    }
    I18n reason(boolean permitted,boolean online,boolean foreground,boolean connected,long now){
        if(!permitted)return PING_UNAVAILABLE;
        if(!online)return PING_OFFLINE;
        if(!fresh(foreground,now))return PING_CHECK;
        if(!connected)return PING_CONNECT;
        return null;
    }
}
