package link.haha.p2p.smoke;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ActivityInfo;
import android.os.Bundle;
import android.os.SystemClock;
import android.view.View;
import android.view.ViewGroup;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.EditText;
import android.widget.TextView;

// Device-only instrumentation. No in-app test hook, external service, or real
// account. The activity should be started on an unlocked test device.
public final class SmokeTest extends Instrumentation {
    private Activity activity;
    private String step;

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        start();
    }

    private View find(View root,String name) {
        if (root.getVisibility()!=View.VISIBLE) return null;
        if (name.equals(root.getContentDescription())) return root;
        if (root instanceof TextView && name.contentEquals(((TextView)root).getText())) return root;
        if (root instanceof ViewGroup) {
            ViewGroup children=(ViewGroup)root;
            for (int i=0;i<children.getChildCount();i++) {
                View match=find(children.getChildAt(i),name);
                if (match!=null) return match;
            }
        }
        return null;
    }

    // Menus and Dialog have their own windows, outside the Activity tree.
    private void windowText(String text,boolean click) {
        step=text;
        long deadline=SystemClock.elapsedRealtime()+5000;
        do {
            waitForIdleSync();
            AccessibilityNodeInfo root=getUiAutomation().getRootInActiveWindow();
            if (root!=null && getTargetContext().getPackageName().equals(root.getPackageName())) {
                for (AccessibilityNodeInfo item:root.findAccessibilityNodeInfosByText(text)) {
                    if (!text.equals(item.getText()) && !text.equals(item.getContentDescription())) continue;
                    if (!click) return;
                    while(item!=null && !item.isClickable()) item=item.getParent();
                    if(item!=null && item.performAction(AccessibilityNodeInfo.ACTION_CLICK))return;
                }
            }
            SystemClock.sleep(60);
        } while (SystemClock.elapsedRealtime()<deadline);
        throw new AssertionError("Missing window item "+text);
    }

    private void navigate(String label,String shortcut) {
        boolean[] hasTab={false};
        runOnMainSync(()->hasTab[0]=find(activity.getWindow().getDecorView(),label)!=null);
        expect(hasTab[0]?label:shortcut,true);
    }

    private void expect(String text,boolean click) {
        step=text;
        boolean[] found={false};
        long deadline=SystemClock.elapsedRealtime()+9000;
        do {
            waitForIdleSync();
            runOnMainSync(()->{
                if (activity.isDestroyed() || activity.isFinishing()) return;
                View view=find(activity.getWindow().getDecorView(),text);
                if (!click) {found[0]=view!=null;return;}
                while (view!=null && !view.isClickable())
                    view=view.getParent() instanceof View?(View)view.getParent():null;
                if (view!=null && view.isAttachedToWindow()) found[0]=view.performClick();
            });
            if (found[0]) return;
            SystemClock.sleep(50);
        } while (SystemClock.elapsedRealtime()<deadline);
        throw new AssertionError("Missing "+text);
    }

    // Debug builds open the offline demo when the globe is held.
    private void hold(String text) {
        expect(text,false);
        boolean[] done={false};
        runOnMainSync(()->{
            View view=find(activity.getWindow().getDecorView(),text);
            done[0]=view!=null && view.performLongClick();
        });
        if (!done[0]) throw new AssertionError("Cannot hold "+text);
    }

    private void orientation(int value) {
        runOnMainSync(()->activity.setRequestedOrientation(value));
        // Multi-window layouts may ignore the hint. The UI must still work.
        SystemClock.sleep(750);
        waitForIdleSync();
        expect("我的工作室",false);
        verifyHeader(true);
    }

    // Offline demo intentionally disables opening an external browser.
    private void verifyHeader(boolean chinese) {
        String label=chinese?"网页控制台，在浏览器中打开设备列表":"Web console, open devices in browser";
        expect(label,false);
        boolean[] valid={false};
        runOnMainSync(()->{
            View root=activity.getWindow().getDecorView();
            View globe=find(root,label);
            if(globe==null||globe.isEnabled()||!globe.isShown()||!(globe.getParent() instanceof ViewGroup))return;
            int min=Math.round(48*activity.getResources().getDisplayMetrics().density);
            if(globe.getWidth()<min||globe.getHeight()<min)return;
            ViewGroup actions=(ViewGroup)globe.getParent();
            int index=actions.indexOfChild(globe);
            if(index<1||actions.getChildAt(index-1)!=find(root,chinese?"刷新":"Refresh"))return;
            View share=find(root,chinese?"分享":"Sharing");
            if(share==null||share.getParent()==actions&&actions.indexOfChild(share)!=index+1)return;
            AccessibilityNodeInfo node=globe.createAccessibilityNodeInfo();
            valid[0]="android.widget.Button".contentEquals(node.getClassName())&&label.contentEquals(node.getContentDescription());
            node.recycle();
        });
        if(!valid[0])throw new AssertionError("Device header layout or accessibility");
    }

    @Override public void onStart() {
        Bundle output=new Bundle();
        int code=Activity.RESULT_CANCELED;
        SharedPreferences prefs=getTargetContext().getSharedPreferences("appearance",0);
        String previous=prefs.getString("language",null);
        SharedPreferences server=getTargetContext().getSharedPreferences("last-server",0);
        String origin=server.getString("origin",null);
        try {
            step="launch";
            prefs.edit().putString("language","en").apply();
            server.edit().remove("origin").apply();
            Intent i=new Intent(Intent.ACTION_MAIN)
                .setClassName(getTargetContext(),"link.haha.p2p.MainActivity")
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
            activity=startActivitySync(i);
            expect("Sign in to your network",false);
            expect("Sign in with browser",false);
            expect("Open website",false);
            expect("简体中文",true);
            expect("登录我的网络",false);
            expect("通过浏览器登录",false);
            expect("注册新账号",true);
            expect("English",true);
            expect("Already registered? Sign in",false);
            expect("简体中文",true);
            expect("已有账号，返回登录",true);
            hold("打开官网");
            expect("我的工作室",false);
            verifyHeader(true);
            expect("筛选设备",true);
            windowText("收藏",true);
            expect("工作室主机",false);
            expect("收藏  ×",true);
            orientation(ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE);
            orientation(ActivityInfo.SCREEN_ORIENTATION_PORTRAIT);
            expect("分享",true);
            expect("我收到的",true);
            expect("设计素材库",false);
            navigate("设置","alex，打开设置");
            expect("退出离线演示",false);
            expect("EN",true);
            expect("Language",false);
            navigate("Devices","Back");
            expect("My studio",false);
            verifyHeader(false);
            expect("Filter devices",true);
            windowText("Favorites",true);
            expect("Favorites  ×",false);
            expect("Studio PC",false);
            expect("Sharing",true);
            expect("Design library",false);
            navigate("Settings","alex, open settings");
            expect("Leave demo",false);
            if (!"en".equals(prefs.getString("language",""))) throw new AssertionError("English was not saved");
            expect("中文",true);
            expect("退出离线演示",true);
            expect("登录我的网络",false);
            output.putString("result","PASS");
            code=Activity.RESULT_OK;
        } catch (Throwable failure) {
            output.putString("failure",step+" "+failure.getClass().getName());
        } finally {
            if (activity!=null) runOnMainSync(()->activity.finish());
            prefs.edit().putString("language",previous).apply();
            SharedPreferences.Editor restore=server.edit().putString("origin",origin);
            restore.apply();
            finish(code,output);
        }
    }
}
