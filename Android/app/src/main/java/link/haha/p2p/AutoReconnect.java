package link.haha.p2p;

import android.content.Context;
import android.content.SharedPreferences;

/** Device preference, separate from the per-account choice to manually pause the VPN. */
final class AutoReconnect {
    private AutoReconnect(){}

    private static SharedPreferences preferences(Context context){
        return context.getSharedPreferences("vpn-reconnect",Context.MODE_PRIVATE);
    }

    static int[] intervals(){return ReconnectPolicy.intervals();}

    static boolean enabled(Context context){
        return preferences(context).getBoolean("enabled",true);
    }

    static int seconds(Context context){
        return ReconnectPolicy.seconds(preferences(context).getInt("seconds",ReconnectPolicy.DEFAULT_SECONDS));
    }

    static void save(Context context,boolean enabled,int seconds){
        int delay=ReconnectPolicy.seconds(seconds);
        preferences(context).edit().putBoolean("enabled",enabled).putInt("seconds",delay).apply();
        MeshVpn.reconfigure(context,enabled,delay);
    }
}
