package link.haha.p2p;

import static link.haha.p2p.I18n.*;

import android.app.Dialog;
import android.content.*;
import android.content.res.*;
import android.graphics.*;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.os.*;
import android.text.InputType;
import android.view.*;
import android.widget.*;

import org.json.*;
import java.util.concurrent.*;

import static android.view.ViewGroup.LayoutParams.*;
import static link.haha.p2p.Api.obj;

abstract class Shell extends Ui {
    static final int DEVICES=0, SHARES=1, SETTINGS=2;
    final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final Rules.Delivery delivery=new Rules.Delivery();
    private static final I18n[] labels={TAB_DEVICES,SHARES_TAB,SETTINGS_TAB};
    private final String[] icons={"device","share","settings"};
    private FrameLayout screen;
    private ProgressBar progress;
    // The app only talks to the official service. There is no address setting.
    private static final String server=Rules.DEFAULT_SERVER;
    private String username="";
    private boolean registering,agreed;
    private boolean restoring;
    private BrowserLogin browser;
    private String resumeError="";
    private long lastRefresh;
    private String error="";
    String account,role,network,mode;
    int tab=DEVICES,filter,shareOffset;
    String query="",selected="";
    boolean incoming;
    Api api;
    JSONObject page;
    // The last settings read during this sign-in, shown while the server is unreachable.
    private JSONObject preferences;
    private volatile int calls;
    final MeshHome mesh=new MeshHome(this);
    final UpdateNotice updates=new UpdateNotice(this);
    boolean tunnelEnabled;
    private Api permissionOwner;
    private static final int VPN_CONSENT=902;

    // Keep references to post-Lollipop classes out of the activity verifier.
    private static final class Api30 {
        static void bars(Window w,boolean dark) {
            int light=WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS|WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
            WindowInsetsController c=w.getInsetsController();
            if (c!=null) c.setSystemBarsAppearance(dark?0:light,light);
        }
        static void insets(Window window,View screen) {
            window.setDecorFitsSystemWindows(false);
            screen.setOnApplyWindowInsetsListener((v,i)->{
                Insets safe=i.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                v.setPadding(safe.left,safe.top,safe.right,safe.bottom);
                return i;
            });
        }
    }
    // The XML theme follows the device. Match the window and system bar icons to the chosen theme.
    void systemBars() {
        Window w=getWindow();
        w.setBackgroundDrawable(new ColorDrawable(bg));
        if (Build.VERSION.SDK_INT>=27) w.setNavigationBarColor(bg);
        if (Build.VERSION.SDK_INT>=30) Api30.bars(w,dark);
        else if (Build.VERSION.SDK_INT>=23) {
            View d=w.getDecorView();
            int light=View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR|(Build.VERSION.SDK_INT>=26?View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR:0);
            int flags=d.getSystemUiVisibility();
            d.setSystemUiVisibility(dark?flags&~light:flags|light);
        }
    }
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        I18n.select(languagePreference(),getResources().getConfiguration().locale);
        metrics();
        screen=new FrameLayout(this);
        if (Build.VERSION.SDK_INT>=30) Api30.insets(getWindow(),screen);
        // Before support for dark system icons, a pale system bar obscures them.
        if (Build.VERSION.SDK_INT<23) getWindow().setStatusBarColor(0xFF27232F);
        if (Build.VERSION.SDK_INT<27) getWindow().setNavigationBarColor(0xFF27232F);
        setContentView(screen);
        systemBars();
        screen.requestApplyInsets();
        MeshVpn.Profile running=MeshVpn.profile();
        if(running!=null){
            api=running.api;username=account=running.account;role=running.role;
            mode=running.mode;network=running.network;tunnelEnabled=true;
            reload();
        }else{
            SharedPreferences preferences=getSharedPreferences("last-server",MODE_PRIVATE);
            String saved=preferences.getString("origin","");
            SessionVault vault=new SessionVault(this);
            // Older versions could sign in to another server. That login cannot be used here.
            if(!server.equals(Rules.initialServer(saved)))vault.clear();
            if(vault.present())restoreLogin(vault);else render();
        }
    }
    private void restoreLogin(SessionVault vault) {
        if(busy||isFinishing()||isDestroyed()||worker.isShutdown())return;
        restoring=true;resumeError="";loading(true,true);render();
        Api target=new Api(server);
        api=target;
        worker.execute(()->{
            try{
                JSONObject data=target.resume(vault);
                runOnUiThread(()->delivery.submit(()->{
                    if(isFinishing()||isDestroyed()||api!=target)return;
                    loading(false);restoring=false;
                    if(!vault.present()){reset(SESSION_EXPIRED.t());return;}
                    finishLogin(data,false,true,AutoReconnect.enabled(this)&&vault.reconnect());
                }));
            }catch(Exception failure){
                String reason=failureMessage(failure);
                runOnUiThread(()->delivery.submit(()->{
                    if(isFinishing()||isDestroyed()||api!=target)return;
                    loading(false);
                    if(target.expired){reset(SESSION_EXPIRED.t());return;}
                    // A failed network request does not end the user's login.
                    resumeError=reason;render();
                }));
            }
        });
    }
    private View restoreView(){
        LinearLayout body=col();body.setGravity(Gravity.CENTER);
        pad(body,28,24);body.addView(logo(),dp(62),dp(62));gap(body,20);
        body.addView(centered(busy?CHECKING_ACCOUNT.t():SESSION_RETRY.t(),22,ink,true));
        gap(body,8);body.addView(centered(server,13,muted,false));gap(body,18);
        if(!busy){
            body.addView(centered(resumeError,14,muted,false));gap(body,18);
            body.addView(button(RETRY.t(),true,()->restoreLogin(new SessionVault(this))));
            gap(body,10);body.addView(button(SIGN_OUT.t(),false,()->reset(LOCAL_LOGOUT.t())));gap(body,10);
        }
        body.addView(button(SETTINGS_TAB.t(),false,this::localSettings));
        ScrollView view=scroll(body);view.setFillViewport(true);return view;
    }
    // Everything stored on this device works before the account is confirmed.
    private void localSettings(){
        sheet(SETTINGS_TAB.t(),body->{
            option(body,LANGUAGE.t(),I18n.nameOf(languagePreference()),this::languageSettings);
            option(body,THEME.t(),themeName(themePreference()),this::themeSettings);
            mesh.reconnectOptions(body);
        });
    }
    @Override protected void onPostResume() {
        super.onPostResume();
        if (!isFinishing() && !isDestroyed()) {delivery.resume();mesh.resume();updates.resume();}
    }
    @Override public void onWindowFocusChanged(boolean focused){
        super.onWindowFocusChanged(focused);
    }
    @Override protected void onPause() {mesh.pause();delivery.pause();super.onPause();}
    @Override protected void onDestroy() {
        browser=null;
        updates.destroy();delivery.destroy();close();worker.shutdownNow();super.onDestroy();
    }
    @Override public void onConfigurationChanged(Configuration config) {
        super.onConfigurationChanged(config);
        boolean wasDark=dark, wasChinese=I18n.isChinese();
        metrics();
        systemBars();
        I18n.select(languagePreference(),config.locale);
        if (wasChinese!=I18n.isChinese()) MeshVpn.refreshNotice(this);
        if ((wasDark!=dark || wasChinese!=I18n.isChinese()) && modal!=null) close();
        if (modal!=null) sizeDialog(modal.getWindow());
        if (screen==null || isFinishing() || isDestroyed()) return;
        render();
    }
    @Override public void onBackPressed() {
        if(browser!=null){browser.cancel();return;}
        if (blocked()) return;
        if (account!=null && tab!=DEVICES) route(DEVICES);
        else if (account!=null && (filter!=0 || !query.isEmpty())) {filter=0;query="";render();}
        else if (account==null && registering) {registering=false;render();}
        else super.onBackPressed();
    }
    abstract void body(LinearLayout parent);
    boolean awaitingVpn(){return permissionOwner!=null;}

    void vpnToggle(){
        if(api==null||account==null)return;
        if(MeshVpn.systemManaged(api)){mesh.systemSettings();return;}
        if(MeshVpn.active(api)){MeshVpn.disconnect(this,api);mesh.update();return;}
        if(api.demo||!tunnelEnabled){mesh.details();return;}
        try{
            Intent prompt=android.net.VpnService.prepare(this);
            permissionOwner=api;
            if(prompt!=null)startActivityForResult(prompt,VPN_CONSENT);
            else onActivityResult(VPN_CONSENT,RESULT_OK,null);
        }catch(RuntimeException unavailable){
            permissionOwner=null;notifyUser(VPN_POLICY.t());
        }
    }
    private static final class Api33 {
        static void notifyPermission(Shell ui){
            String p="android.permission.POST_NOTIFICATIONS";
            if(ui.checkSelfPermission(p)!=android.content.pm.PackageManager.PERMISSION_GRANTED &&
                !ui.getSharedPreferences("last-server",MODE_PRIVATE).getBoolean("notifyAsked",false)){
                ui.getSharedPreferences("last-server",MODE_PRIVATE).edit().putBoolean("notifyAsked",true).apply();
                ui.requestPermissions(new String[]{p},903);
            }
        }
    }
    @Override protected void onActivityResult(int request,int result,Intent data){
        if(request!=VPN_CONSENT){super.onActivityResult(request,result,data);return;}
        Api owner=permissionOwner;permissionOwner=null;
        if(api==null||api!=owner||!tunnelEnabled||api.demo)return;
        if(result!=RESULT_OK){notifyUser(VPN_CANCELLED.t());mesh.update();return;}
        if(!MeshVpn.connect(this,new MeshVpn.Profile(api,account,mode,network,role)))notifyUser(VPN_UNAVAILABLE.t());
        else if(Build.VERSION.SDK_INT>=33){
            try{Api33.notifyPermission(this);}
            catch(RuntimeException ignored){notifyUser(ENABLE_NOTICES.t());}
        }
        mesh.update();
    }

    private void loading(boolean state) {loading(state,false);}
    private void loading(boolean state,boolean read) {
        busy=state;reading=state&&read;
        if (modal!=null) modal.setCancelable(!blocked());
        if (progress!=null) progress.setVisibility(state?View.VISIBLE:View.GONE);
    }

    void request(String path,JSONObject payload,Result<JSONObject> done) {
        // A change made by the user replaces a read that is still waiting.
        if (busy && (blocked() || payload==null)) return;
        if (api==null || isFinishing() || isDestroyed() || worker.isShutdown()) return;
        loading(true,payload==null);
        Api target=api;
        Dialog opened=modal;
        int id=++calls;
        worker.execute(()->{
            if (id!=calls) return;
            try {
                JSONObject data=payload!=null&&payload.has("password")?target.signIn(path,payload):target.call(path,payload);
                runOnUiThread(()->delivery.submit(()->{
                    if (isFinishing() || isDestroyed() || api!=target || id!=calls) return;
                    loading(false);
                    // Keep a sheet that was opened while a read was waiting.
                    if (modal==opened) close();
                    done.accept(data);
                }));
            } catch (Exception error) {
                int status=error instanceof Api.Problem?((Api.Problem)error).status:0;
                String message=failureMessage(error);
                runOnUiThread(()->delivery.submit(()->{
                    if (isFinishing() || isDestroyed() || api!=target || id!=calls) return;
                    loading(false);
                    if (path.equals("logout")) reset(LOCAL_LOGOUT.t());
                    else if (status==401 && account!=null) reset(SESSION_EXPIRED.t());
                    else if (payload==null && account!=null) {
                        unavailable(message);
                    } else {
                        if (path.equals("login") || path.equals("register")) {
                            api=null;
                            if(!target.demo && (status==0 || status==200 || status>=500)) {
                                sheet(path.equals("login")?NET_AUTH_ERROR.t():NET_REGISTER_ERROR.t(),panel->{
                                    panel.addView(small(target.origin));gap(panel,14);
                                    panel.addView(txt(message,16,ink,false));gap(panel,18);
                                    panel.addView(button(NET_TEST.t(),true,this::diagnostics));
                                });
                                return;
                            }
                        }
                        notifyUser(message + (account!=null && (status==0 || status>=500)?CHECK_RESULT.t():""));
                    }
                }));
            }
        });
    }
    // Settings stay usable offline. Other pages have nothing to show without their data.
    private void unavailable(String message) {
        if (tab==SETTINGS) {render();notifyUser(message);return;}
        error=message;page=null;render();
    }
    private String failureMessage(Exception error) {
        if (error instanceof Api.Problem) return error.getMessage();
        if (error instanceof JSONException) return BAD_SERVER_DATA.t();
        return Transport.classify(error,false).t();
    }

    private boolean checking;
    private void diagnostics() {
        if(checking){notifyUser(NET_CONNECTING.t());return;}
        if(busy || account!=null || isFinishing() || isDestroyed())return;
        final String site=server;
        sheet(NET_TEST.t(),panel->{
            panel.addView(small(site));gap(panel,16);
            TextView heading=txt(NET_CONNECTING.t(),17,ink,true);
            TextView detail=small(NET_HELP.t());
            panel.addView(heading);gap(panel,9);panel.addView(detail);gap(panel,20);
            ProgressBar spinner=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);
            spinner.setIndeterminate(true);panel.addView(spinner,MATCH_PARENT,dp(5));
            TextView again=button(RETRY.t(),true,this::diagnostics);
            again.setVisibility(View.GONE);panel.addView(again);
            checking=true;
            new Thread(()->{
                long start=SystemClock.elapsedRealtime();
                boolean health=false;
                String result,explanation;
                try {
                    Transport test=new Transport(site);
                    boolean capable=Api.checkServer(test,false);
                    health=true;
                    runOnUiThread(()->{if(heading.isAttachedToWindow())heading.setText(NET_READY_CHECK.t());});
                    Api.checkServer(test,true);
                    result=NET_RESULT.f(SystemClock.elapsedRealtime()-start);
                    explanation=capable?NET_TUNNEL_OK.t():NET_TUNNEL_UNKNOWN.t();
                } catch(Exception failure) {
                    result=health?"/api/ready":"/api/health";
                    explanation=failureMessage(failure);
                }
                String summary=result,note=explanation;
                runOnUiThread(()->{
                    checking=false;
                    if(isDestroyed()||isFinishing()||!heading.isAttachedToWindow())return;
                    spinner.setVisibility(View.GONE);
                    heading.setText(summary);detail.setText(note);
                    again.setVisibility(View.VISIBLE);
                });
            },"haha-connection-check").start();
        });
    }
    void save(String path, JSONObject body, String message) {
        request(path,body,data->{notifyUser(message);reload();});
    }
    void route(int next) {
        if (blocked()) return;
        if (busy) {calls++;loading(false);}
        hideKeyboard();close();
        tab=next;shareOffset=0;error="";page=next==SETTINGS?preferences:null;
        reload();
    }
    void reload() {
        reload(null);
    }
    void reload(Runnable onRefreshed) {
        if (busy || account==null) return;
        hideKeyboard();
        String path=tab==DEVICES?"devices":tab==SHARES?(incoming?"received":"shares"):"settings";
        if (tab==SETTINGS) error="";
        else if (page==null) {error="";render();}
        request(path,null,data->{
            String required=tab==DEVICES?"devices":tab==SHARES?"shares":null;
            if ((required!=null && data.optJSONArray(required)==null) ||
                (tab==SETTINGS && !data.has("receiveInvites"))) {
                unavailable(INCOMPLETE_DATA.t());return;
            }
            error="";page=data;lastRefresh=System.currentTimeMillis();
            if(tab==SETTINGS) {preferences=data;network=data.optString("networkName");}
            render();
            if(onRefreshed!=null&&tab==DEVICES)onRefreshed.run();
        });
        if (tab==SETTINGS) render();
    }
    void reset(String text) {
        permissionOwner=null;
        restoring=false;resumeError="";
        MeshVpn.signOut(this,api);MeshVpn.forget(api);tunnelEnabled=false;mesh.reset();
        close();account=null;api=null;network=null;role=null;mode=null;
        tab=DEVICES;shareOffset=0;incoming=false;filter=0;query="";selected="";registering=false;
        page=preferences=null;error="";render();notifyUser(text);
    }
    void signOut() {
        if (api.demo) {reset(DEMO_CLEARED.t());return;}
        confirm(SIGN_OUT.t(),SIGN_OUT_PROMPT.f(account),SIGN_OUT.t(),()->{
            MeshVpn.signOut(this,api);
            request("logout",obj(),data->reset(SIGNED_OUT.t()));
        });
    }

    private void signIn(boolean demo,EditText name,EditText pass,EditText invite) {
        if (busy || account!=null) return;
        if (BuildFlags.RELEASE && demo) return;
        JSONObject args=obj();
        hideKeyboard();
        try {
            if (!demo) {
                username=value(name);
                Rules.user(username);
                String password=pass.getText().toString();
                if (password.length()<6) throw new IllegalArgumentException(SHORT_PASSWORD.t());
                if (registering && !agreed) throw new IllegalArgumentException(TERMS_REQUIRED.t());
                args=obj("username",username,"password",password,"code",invite==null?"":value(invite));
            }
            api=new Api(demo?null:server);
            if(!demo)api.keepSession(new SessionVault(this));
        } catch (IllegalArgumentException e) {notifyUser(e.getMessage());return;}
        if (pass!=null) pass.setText("");
        if (invite!=null) invite.setText("");
        request(!demo && registering?"register":"login",args,data->finishLogin(data,demo,false,true));
    }
    private void finishLogin(JSONObject data,boolean demo,boolean resumed,boolean connect){
            JSONObject user=data.optJSONObject("user");
            if (user==null || user.optString("username").isEmpty()) {reset(MISSING_ACCOUNT.t());return;}
            account=user.optString("username");
            if(!demo)username=account;
            MeshVpn.Profile live=MeshVpn.profile();
            if(resumed&&live!=null&&api.directScope()!=null&&api.directScope().equals(live.api.directScope())){
                api=live.api;connect=false;
            }
            role=user.optString("role");
            mode=data.optBoolean("peerOnly")?"peer":data.optString("mode");
            network=data.optString("networkName");
            registering=false;
            tunnelEnabled=!demo&&data.optInt("tunnelVersion",0)==1;
            if(!demo)getSharedPreferences("last-server",MODE_PRIVATE).edit().putString("origin",server).apply();
            if(!demo&&!api.saved())notifyUser(SESSION_NOT_SAVED.t());
            route(DEVICES);
            if(!tunnelEnabled||!connect)return;
            if(!resumed){vpnToggle();return;}
            // Only restore an existing OS grant, never prompt for a new one.
            // An explicit Always on choice is checked against the new tunnel identity.
            try{
                if(android.net.VpnService.prepare(this)==null){
                    if(!MeshVpn.connect(this,new MeshVpn.Profile(api,account,mode,network,role)))
                        notifyUser(VPN_UNAVAILABLE.t());
                    mesh.update();
                }else api.autoConnect(false);
            }catch(RuntimeException unavailable){notifyUser(VPN_POLICY.t());}
    }
    String languagePreference() {
        return getSharedPreferences(I18n.PREFS,MODE_PRIVATE).getString(I18n.KEY,"");
    }
    void languageSettings() {
        sheet(LANGUAGE.t(),body->{
            String preference=languagePreference();
            for (String code:new String[]{"","zh","en"}) {
                gap(body,10);
                body.addView(button(I18n.nameOf(code),code.equals(preference),()->switchLanguage(code,null,null)));
            }
        });
    }
    static String themeName(String code) {
        return "light".equals(code)?THEME_LIGHT.t():"dark".equals(code)?THEME_DARK.t():THEME_SYSTEM.t();
    }
    void themeSettings() {
        sheet(THEME.t(),body->{
            String preference=themePreference();
            for (String code:new String[]{"","light","dark"}) {
                gap(body,10);
                body.addView(button(themeName(code),code.equals(preference),()->switchTheme(code)));
            }
        });
    }
    private void switchTheme(String code) {
        if (blocked()) return;
        close();
        getSharedPreferences(I18n.PREFS,MODE_PRIVATE).edit().putString(I18n.THEME_KEY,code).apply();
        metrics();systemBars();
        render();
    }
    private void switchLanguage(String code, EditText pass, EditText invite) {
        if (blocked()) return;
        hideKeyboard();close();
        getSharedPreferences(I18n.PREFS,MODE_PRIVATE).edit().putString(I18n.KEY,code).apply();
        I18n.select(code,getResources().getConfiguration().locale);
        MeshVpn.refreshNotice(this);
        if (api!=null && api.demo) {
            network=api.refreshDemoLanguage();
            page=preferences=null;reload();
        } else {
            // Copy in-memory credentials directly to the new fields. Do not
            // write them to preferences, saved instance state or a log.
            error=I18n.serverLabel(error);resumeError=I18n.serverLabel(resumeError);
            render(pass,invite);
        }
    }
    private View languageButton(boolean compact,EditText pass,EditText invite) {
        String next=I18n.isChinese()?"en":"zh";
        String label=compact?(I18n.isChinese()?"EN":"中文"):I18n.nameOf(next);
        TextView toggle=button(label,false,()->switchLanguage(next,pass,invite));
        toggle.setTextSize(14);
        toggle.setMinWidth(dp(48));
        pad(toggle,compact?6:10,5);
        toggle.setContentDescription(I18n.isChinese()?SWITCH_TO_ENGLISH.t():SWITCH_TO_CHINESE.t());
        return toggle;
    }
    private void loginBar(LinearLayout bar,EditText pass,EditText code) {
        bar.addView(logo(),dp(30),dp(30));gap(bar,9);
        flex(bar,single("hahascale",18,ink,true));
        bar.addView(languageButton(false,pass,code));
        View site=iconButton("globe",OPEN_SITE.t(),PURPLE,()->launchBrowser(server+"/"));
        if (!BuildFlags.RELEASE)site.setOnLongClickListener(v->{
            // Debug builds only: hold the globe for the offline demo.
            if (busy || account!=null) return true;
            signIn(true,null,pass,code);
            return true;
        });
        bar.addView(site,dp(48),dp(48));
    }
    private TextView centered(String text,int size,int color,boolean emphasis) {
        TextView v=txt(text,size,color,emphasis);v.setGravity(Gravity.CENTER);return v;
    }
    private EditText loginField(LinearLayout body,String name,String hint,String initial,int size,boolean secret) {
        EditText input=field(body,name,hint,initial,size,secret);
        ((TextView)body.getChildAt(body.indexOfChild(input)-2)).setTextColor(muted);
        return input;
    }
    private View login(EditText previousPassword,EditText previousCode) {
        LinearLayout shell=col(),bar=row(),body=col();
        shell.setGravity(Gravity.CENTER_HORIZONTAL);
        shell.setFocusableInTouchMode(true);shell.requestFocus();
        bar.setPadding(dp(18),dp(8),dp(6),dp(8));
        shell.addView(bar,MATCH_PARENT,WRAP_CONTENT);
        ScrollView scroll=scroll(shell);scroll.setFillViewport(true);
        LinearLayout.LayoutParams width=new LinearLayout.LayoutParams(limitedWidth(414,48),WRAP_CONTENT);
        flex(shell,new Space(this));
        shell.addView(body,width);
        flex(shell,new Space(this));
        updates.place(shell);
        if(browser!=null){
            browser.draw(body);
            return scroll;
        }
        gap(body,15);
        body.addView(txt(registering?CREATE_ACCOUNT.t():LOG_IN.t(),27,ink,true));
        gap(body,8);
        body.addView(txt(LOGIN_HINT.t(),15,muted,false));
        gap(body,6);
        EditText user=loginField(body,USERNAME.t(),USERNAME_HINT.t(),username,24,false);
        user.addTextChangedListener(watcher(text->username=text));
        EditText pass=loginField(body,PASSWORD.t(),"","",8192,true);
        EditText code=registering?loginField(body,SIGN_UP_CODE.t(),OPTIONAL_CODE.t(),"",256,true):null;
        if (previousPassword!=null) {pass.setText(previousPassword.getText());previousPassword.setText("");}
        if (previousCode!=null && code!=null) {code.setText(previousCode.getText());previousCode.setText("");}
        loginBar(bar,pass,code);
        if(registering){
            gap(body,12);
            CheckBox agree=new CheckBox(this);
            agree.setText(AGREE_TERMS.t());agree.setTextColor(ink);agree.setTextSize(14);agree.setMinHeight(dp(48));
            agree.setChecked(agreed);agree.setOnCheckedChangeListener((box,on)->agreed=on);
            body.addView(agree);
            TextView terms=txt(READ_TERMS.t(),15,accent,true);
            terms.setGravity(Gravity.CENTER);terms.setMinHeight(dp(48));
            tap(terms,0,12,0,this::openTerms);
            body.addView(terms);
        }
        gap(body,24);
        Runnable submit=()->signIn(false,user,pass,code);
        EditText last=code==null?pass:code;
        last.setImeOptions((last.getImeOptions() & ~android.view.inputmethod.EditorInfo.IME_MASK_ACTION)
                | android.view.inputmethod.EditorInfo.IME_ACTION_DONE);
        last.setOnEditorActionListener((v,id,event)->{
            if(id!=android.view.inputmethod.EditorInfo.IME_ACTION_DONE)return false;
            if(v.isAttachedToWindow())submit.run();return true;
        });
        body.addView(button(registering?SIGN_UP.t():CONNECT_ACCOUNT.t(),true,submit));
        if(!registering){
            gap(body,10);
            body.addView(button(DEVICE_SIGN_IN.t(),false,()->{
                if(browser!=null||busy)return;
                hideKeyboard();username=value(user);pass.setText("");
                browser=new BrowserLogin();
                render();
                browser.requestCode();
            }));
        }
        gap(body,5);
        TextView switcher=txt(registering?BACK_TO_LOGIN.t():REGISTER.t(),15,accent,true);
        switcher.setGravity(Gravity.CENTER);switcher.setMinHeight(dp(48));
        tap(switcher,0,12,0,()->{hideKeyboard();username=value(user);registering=!registering;agreed=false;render();});
        body.addView(switcher);gap(body,28);
        return scroll;
    }
    private final class BrowserLogin {
        final Api target=new Api(server);
        final String destination=target.origin+"/user/#/device";
        final long started=SystemClock.elapsedRealtime();
        String deviceCode, userCode;
        long expires;
        final Runnable poll=()->{
            if(browser!=this)return;
            if(SystemClock.elapsedRealtime()>=expires){fail(DEVICE_SIGN_IN_EXPIRED);return;}
            worker.execute(()->{
                try{
                    JSONObject data=target.call("device-login/poll",obj("deviceCode",deviceCode));
                    runOnUiThread(()->{
                        if(browser!=this)return;
                        switch(data.optString("status")){
                            case "pending":schedule();break;
                            case "approved":delivery.submit(()->accept(data));break;
                            case "denied":fail(DEVICE_SIGN_IN_DENIED);break;
                            case "expired":fail(DEVICE_SIGN_IN_EXPIRED);break;
                            default:fail(DEVICE_SIGN_IN_ERROR);
                        }
                    });
                }catch(Exception failed){runOnUiThread(()->fail(DEVICE_SIGN_IN_ERROR));}
            });
        };
        void schedule(){screen.postDelayed(poll,3000);}
        void requestCode(){
            worker.execute(()->{
                try{
                    String name=Build.MODEL==null?"":Build.MODEL.replaceAll("[\\p{Cc}\\p{Cf}]","").trim();
                    if(name.isEmpty()||name.length()>60)name="Android";
                    JSONObject data=target.call("device-login/start",obj("deviceName",name));
                    String secret=data.getString("deviceCode"),code=data.getString("userCode");
                    int seconds=data.getInt("expiresIn");
                    if(!secret.matches("[0-9a-f]{64}")||!code.matches("[A-Z0-9]{4}-[A-Z0-9]{4}")
                            ||seconds<1||seconds>300||data.getInt("interval")!=3)throw new IllegalArgumentException();
                    runOnUiThread(()->{
                        deviceCode=secret;
                        if(browser!=this){revoke();return;}
                        userCode=code;
                        expires=started+seconds*1000L;
                        render();schedule();
                    });
                }catch(Exception failed){runOnUiThread(()->fail(DEVICE_SIGN_IN_ERROR));}
            });
        }
        void accept(JSONObject data){
            if(browser!=this)return;
            browser=null;
            api=target;
            loading(true);
            worker.execute(()->{
                target.saveBrowserSession(new SessionVault(Shell.this));
                runOnUiThread(()->delivery.submit(()->{
                    loading(false);
                    finishLogin(data,false,false,true);
                }));
            });
        }
        void fail(I18n message){
            if(browser!=this)return;
            delivery.submit(()->{
                if(browser!=this)return;
                browser=null;render();notifyUser(message.t());
            });
        }
        void revoke(){
            if(deviceCode==null||worker.isShutdown())return;
            worker.execute(()->{
                try{
                    if(target.directScope()!=null)target.call("logout",obj());
                    else target.call("device-login/cancel",obj("deviceCode",deviceCode));
                }catch(Exception ignored){} // Never persist or reuse this transport.
            });
        }
        void cancel(){
            if(browser!=this)return;
            browser=null;
            screen.removeCallbacks(poll);
            render();revoke();
        }
        void draw(LinearLayout body){
            body.addView(centered(DEVICE_SIGN_IN.t(),24,ink,true));gap(body,18);
            if(userCode==null)body.addView(centered(DEVICE_SIGN_IN_WAIT.t(),15,muted,false));
            else{
                body.addView(centered(userCode,30,accent,true));gap(body,16);
                body.addView(centered(DEVICE_SIGN_IN_HINT.t(),15,muted,false));gap(body,12);
                TextView url=centered(destination,15,ink,true);
                url.setTextIsSelectable(true);
                body.addView(url);gap(body,18);
                body.addView(button(DEVICE_SIGN_IN_OPEN.t(),true,()->{
                    if(browser!=this)return;
                    copy(userCode,true,true);
                    launchBrowser(destination);
                }));
            }
            gap(body,12);body.addView(button(CANCEL.t(),false,this::cancel));
        }
    }
    void openWeb(String path) {
        openBrowser(api.origin+path);
    }
    void openTerms(){launchBrowser(server+"/terms.html");}
    void openDownloads(){launchBrowser(ReleaseCheck.DOWNLOADS);}
    private void openBrowser(String destination) {
        if (api==null||api.demo||account==null) return;
        launchBrowser(destination);
    }
    private void launchBrowser(String destination) {
        try {startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(destination)).addCategory(Intent.CATEGORY_BROWSABLE));}
        catch (ActivityNotFoundException | SecurityException e) {notifyUser(CANNOT_OPEN_WEB.t());}
    }
    private void deviceActions(LinearLayout actions,boolean separate){
        View refresh=iconButton("refresh",REFRESH.t(),muted,this::reload);
        View console=iconButton("globe",OPEN_DEVICE_CONSOLE.t(),PURPLE,()->openBrowser(Rules.DEVICE_CONSOLE));
        if(api.demo){console.setEnabled(false);console.setAlpha(.45f);}
        View share=rail?null:iconButton("share",SHARES_TAB.t(),ink,()->route(SHARES));
        for(View action:new View[]{refresh,console,share}){
            if(action==null)continue;
            if(separate)actions.addView(action,new LinearLayout.LayoutParams(0,dp(48),1));
            else actions.addView(action,dp(48),dp(48));
        }
    }
    private View nav() {
        LinearLayout links=box(!rail);
        links.setBackground(fill(card,rail?20:0,rail?line:0));
        pad(links,8,8);
        for (int i=0;i<labels.length;i++) {
            int index=i;
            boolean active=tab==i;
            int color=active?accent:muted;
            LinearLayout item=col();
            item.setGravity(Gravity.CENTER);pad(item,4,6);
            item.addView(glyph(icons[i],color,21));gap(item,3);
            TextView caption=txt(labels[i].t(),13,color,active);caption.setGravity(Gravity.CENTER);item.addView(caption);
            item.setSelected(active);
            tap(item,active?soft:0,14,0,()->{if(tab!=index)route(index);});
            if (rail) {links.addView(item,dp(wide?80:70),WRAP_CONTENT);gap(links,6);}
            else flex(links,item);
        }
        return links;
    }
    private View app() {
        LinearLayout root=col();
        LinearLayout bar=row();pad(bar,16,7);
        boolean separate=false;
        if(tab==DEVICES) {
            mesh.header(bar);
            Configuration config=getResources().getConfiguration();
            int available=config.screenWidthDp;
            if(screen.getWidth()>0){
                int width=screen.getWidth()-screen.getPaddingLeft()-screen.getPaddingRight();
                available=Math.min(available,(int)(width/getResources().getDisplayMetrics().density));
            }
            separate=Rules.splitHeader(available,config.fontScale,rail);
            if(!separate)deviceActions(bar,false);
        } else {
            if(!rail)bar.addView(iconButton("back",GO_BACK.t(),ink,()->route(DEVICES)));
            flex(bar,single(labels[tab].t(),20,ink,true));
            bar.addView(languageButton(true,null,null));
            bar.addView(iconButton("refresh",REFRESH.t(),muted,this::reload));
        }
        if(tab!=SETTINGS) {
            TextView avatar=txt(account.substring(0,1).toUpperCase(java.util.Locale.ROOT),16,accent,true);
            avatar.setGravity(Gravity.CENTER);
            avatar.setContentDescription(account+OPEN_SETTINGS.t());
            tap(avatar,soft,20,0,()->route(SETTINGS));
            gap(bar,4);bar.addView(avatar,dp(40),dp(40));
        }
        root.addView(bar);
        if(separate){
            LinearLayout actions=row();pad(actions,12,0);
            deviceActions(actions,true);root.addView(actions,MATCH_PARENT,WRAP_CONTENT);
        }
        if(tab==DEVICES&&!api.demo&&tunnelEnabled)mesh.exitRow(root);
        LinearLayout box=row();box.setGravity(Gravity.TOP);
        flex(root,box);
        if (rail) {gap(box,wide?14:6);box.addView(scroll(nav()),WRAP_CONTENT,MATCH_PARENT);}
        LinearLayout body=col();pad(body,16,4);
        box.addView(body,new LinearLayout.LayoutParams(0,MATCH_PARENT,1));
        if (!error.isEmpty()) {
            LinearLayout message=col();
            gap(message,26);message.addView(title(SYNC_FAILED.t()));gap(message,12);
            message.addView(small(error));gap(message,18);message.addView(button(RETRY.t(),true,this::reload));
            gap(message,12);message.addView(button(SIGN_OUT.t(),false,this::signOut));
            flex(body,scroll(message));
        } else if (page!=null || tab==SETTINGS) {
            body(body);
        }
        if(tab==DEVICES||tab==SETTINGS)updates.place(root);
        return root;
    }

    void render() {render(null,null);}
    private void render(EditText pass,EditText code) {
        screen.removeAllViews();
        screen.setBackgroundColor(bg);
        screen.addView(restoring?restoreView():account==null?login(pass,code):app(),MATCH_PARENT,MATCH_PARENT);
        progress=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);
        progress.setIndeterminate(true);
        progress.setVisibility(busy?View.VISIBLE:View.GONE);
        screen.addView(progress,new FrameLayout.LayoutParams(MATCH_PARENT,dp(5),Gravity.TOP));
    }
}
