package link.haha.p2p;

import java.util.Locale;
import java.util.TimeZone;
import java.util.regex.Pattern;
import static link.haha.p2p.I18n.*;

public final class LanguageTest {
    private static void check(boolean ok,String message) {
        if (!ok) throw new AssertionError(message);
    }
    public static void main(String[] args) {
        Locale original=Locale.getDefault();
        select("",Locale.TAIWAN);
        check(isChinese(),"Traditional Chinese device defaults to the Chinese interface");
        select(null,Locale.JAPAN);
        check("en".equals(language()),"Other system locales default to English");
        select("en",Locale.CHINA);
        check("Sign in to your network".equals(LOG_IN.t()),"Per-device English override");
        check("No record".equals(Rules.localTime(null,TimeZone.getDefault())),"Missing date");
        check("1 device".equals(devices(1)) && "0 devices".equals(devices(0)),"Device counts");
        check("1 byte".equals(bytesLabel(1)) && "2 bytes".equals(bytesLabel(2)),"Transfer sizes");
        check("My studio".equals(DEMO_NETWORK.t()) && "Sharing".equals(SHARES_TAB.t()),"Demo and tabs");
        check("Android app".equals(serverLabel("Android 客户端")),"Session client");
        check("1 day".equals(loginDuration(1)) && "14 days".equals(loginDuration(14)),"Sign-in days");
        check("1 month".equals(loginDuration(30)) && "12 months".equals(loginDuration(365)),"Sign-in months");
        check("24 months".equals(auditDetail("修改 Android 登录时限","730 天")),"Sign-in audit");
        check("登录控制台".equals(auditDetail("更新设备资料","登录控制台")),"Never translate a device alias");
        check("暂停设备 %s".equals(auditDetail("修改网络显示名","暂停设备 %s")),"Keep network names");
        check(END_SHARE.f("Revoke share","路由器 100%").equals("Revoke share for “路由器 100%”? Access will end."),"Format arguments only");
        check(ENTRY_WARNING.f("TCP",1234,2345).contains("127.0.0.1:2345"),"Entry port");
        check(PING_REPLY.f(31L).contains("31 ms"),"Network latency");
        try { Rules.user("!");throw new AssertionError("Expected invalid user"); }
        catch(IllegalArgumentException e) {check(e.getMessage().startsWith("Use 2"),"Localized input error");}
        Pattern han=Pattern.compile("[\\u4e00-\\u9fff]");
        for(I18n key:values()){
            select("zh",Locale.US);
            String zh=key.t();
            select("en",Locale.CHINA);
            String en=key.t();
            check(!en.isEmpty() && !zh.isEmpty() && !en.equals(zh),key.name()+" missing bilingual text");
            check(!han.matcher(en).find(),key.name()+" untranslated");
            // Every variable string must successfully substitute the same values in both languages.
            if(zh.contains("%") || en.contains("%")){
                String first=key.f(101,102,103);
                select("zh",Locale.US);
                String second=key.f(101,102,103);
                for(String value:new String[]{"101","102","103"})
                    check(first.contains(value)==second.contains(value),key.name()+" inconsistent placeholders");
            }
        }
        select("zh",Locale.US);
        check("登录我的网络".equals(LOG_IN.t()),"Per-device Chinese override");
        check("14 天".equals(loginDuration(14)) && "24 个月".equals(loginDuration(730)),"Chinese sign-in duration");
        check(END_SHARE.f("撤销分享","My NAS").equals("确认对「My NAS」撤销分享？相关授权将失效。"),"Translated placeholder order");
        check(original.equals(Locale.getDefault()),"System locale preserved");
        System.out.println("Android bilingual catalog passed: "+values().length+" labels, locale defaults, format arguments and user data");
    }
}
