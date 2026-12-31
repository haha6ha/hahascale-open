package link.haha.p2p;

import android.app.Activity;
import android.os.Handler;
import android.webkit.*;
import java.io.*;
import java.util.ArrayDeque;
import org.json.*;
import static link.haha.p2p.Api.obj;

/**
 * Only bundled JS runs in this WebView. No Android object is exposed to JS.
 * Session cookie, room key and picker URIs never enter the renderer.
 */
final class PeerChannel {
    interface Sink {void event(JSONObject e);}
    private final Handler timer=new Handler();
    private final ArrayDeque<JSONObject> queue=new ArrayDeque<>();
    private final Sink sink;
    long sentBytes;
    private WebView view;
    private boolean loaded,running,paused,service;
    private final Runnable tick=()->send(obj("op","poll"));

    PeerChannel(Activity owner, Sink sink) throws IOException {
        this.sink=sink;
        StringBuilder source=new StringBuilder();
        try (BufferedReader in=new BufferedReader(new InputStreamReader(owner.getAssets().open("peer.js"),"UTF-8"))) {
            String line;
            while ((line=in.readLine())!=null) source.append(line).append('\n');
        }
        view=new WebView(owner);
        WebSettings config=view.getSettings();
        config.setAllowFileAccess(false);
        config.setAllowContentAccess(false);
        config.setBlockNetworkLoads(true);
        config.setCacheMode(WebSettings.LOAD_NO_CACHE);
        config.setJavaScriptEnabled(true);
        view.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView v,String url){return true;}
            @Override public void onPageFinished(WebView v,String url) {
                if (view==null || loaded) return;
                loaded=true;
                pump();
            }
        });
        view.loadDataWithBaseURL("https://peer.invalid/",
            "<!doctype html><meta charset=utf-8><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'unsafe-inline'\"><script>"+
            source+"</script>","text/html","UTF-8",null);
    }
    void pause(){paused=true;timer.removeCallbacks(tick);}
    void resume(){paused=false;pump();}
    void send(JSONObject b) {
        if (view==null) return;
        if (queue.size()>=32) {failed();return;}
        if ("start".equals(b.optString("op"))) service=b.optInt("port")>=1024;
        queue.add(b);
        pump();
    }
    private void pump(){
        if (!loaded || paused || running || view==null) return;
        timer.removeCallbacks(tick);
        if (queue.isEmpty()) {timer.postDelayed(tick,service?30:220);return;}
        running=true;
        String b=queue.remove().toString().replace("\u2028","\\u2028").replace("\u2029","\\u2029");
        try {
            view.evaluateJavascript("peerCommand("+b+")",result->{
                if (view==null) return;
                try {
                    Rules.checkEnvelope(result);
                    JSONObject reply=new JSONObject(result);
                    sentBytes=reply.optLong("sentBytes",sentBytes);
                    JSONArray rows=reply.getJSONArray("events");
                    for (int i=0;view!=null && i<rows.length();i++) sink.event(rows.getJSONObject(i));
                    if (reply.optBoolean("more") && queue.isEmpty()) queue.add(obj("op","poll"));
                } catch (JSONException | IllegalArgumentException | IllegalStateException ex) { failed();return; }
                running=false;
                pump();
            });
        } catch (RuntimeException ex) { failed(); }
    }
    private void failed(){sink.event(obj("type","failed"));}
    void close(){
        timer.removeCallbacks(tick);
        queue.clear();
        WebView old=view;
        view=null;
        if (old!=null) old.destroy();
    }
}
