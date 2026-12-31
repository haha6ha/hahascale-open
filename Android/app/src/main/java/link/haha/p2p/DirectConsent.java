package link.haha.p2p;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** Local consent to advertise availability. Peer grants still come from the controller. */
final class DirectConsent {
    private DirectConsent(){}
    enum Mode { OFF, ONCE, ALWAYS }
    interface Store {
        boolean remembered(String key);
        void save(String key,boolean enabled);
    }
    interface Link { boolean share(boolean enabled); }

    // Called only after binding the authenticated account (including /me on restore).
    // A display name, reusable username or installation identifier is not an account.
    static String key(String origin,String accountId){
        if(accountId==null||!accountId.matches("[0-9a-f]{24}"))return null;
        try{
            String binding=Rules.origin(origin)+"\n"+accountId;
            byte[] digest=MessageDigest.getInstance("SHA-256").digest(binding.getBytes(StandardCharsets.UTF_8));
            StringBuilder out=new StringBuilder(64);
            for(byte b:digest)out.append(Character.forDigit((b>>4)&15,16)).append(Character.forDigit(b&15,16));
            return out.toString();
        }catch(NoSuchAlgorithmException|IllegalArgumentException unavailable){return null;}
    }

    static Mode mode(Store prefs,String key,boolean active){
        if(key==null)return Mode.OFF;
        if(prefs.remembered(key))return Mode.ALWAYS;
        return active?Mode.ONCE:Mode.OFF;
    }
    static void restore(Store prefs,String key,Link link){
        if(key!=null&&prefs.remembered(key))link.share(true);
    }
    static boolean change(Store prefs,String expected,String verified,Mode mode,boolean sameSession,Link live){
        if(expected==null||!expected.equals(verified)||mode==null)return false;
        if(mode==Mode.ONCE){
            if(!sameSession||live==null||!live.share(true))return false;
            prefs.save(expected,false);
        }else{
            // Save OFF even without a live link. ALWAYS may outlive a network
            // where UDP is unavailable, but it never starts a VPN on its own.
            boolean remember=mode==Mode.ALWAYS;
            prefs.save(expected,remember);
            if(live!=null)live.share(remember);
        }
        return true;
    }
}
