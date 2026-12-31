package link.haha.p2p;

import static link.haha.p2p.I18n.*;

import android.content.*;
import android.view.*;
import android.widget.*;
import org.json.*;
import java.util.Locale;
import static android.view.ViewGroup.LayoutParams.*;
import static link.haha.p2p.Api.obj;

public final class MainActivity extends PeerPanel {
    private ScrollView settingsView;
    @Override void body(LinearLayout parent) {
        ScrollView previous=settingsView;settingsView=null;
        if(tab==DEVICES) {devices(parent);return;}
        LinearLayout center=col();
        center.setGravity(Gravity.CENTER_HORIZONTAL);
        LinearLayout group=col();
        center.addView(group,wide?limitedWidth(660,162):MATCH_PARENT,WRAP_CONTENT);
        gap(group,10);
        if(tab==SHARES) shares(group);
        else settings(group);
        gap(group,14);
        ScrollView view=scroll(center);
        if(tab==SETTINGS) {
            settingsView=view;
            // Saving a setting rebuilds the page. Return to the same place before it is drawn.
            if(previous!=null) view.addOnLayoutChangeListener(new View.OnLayoutChangeListener() {
                @Override public void onLayoutChange(View v,int l,int t,int r,int b,int ol,int ot,int or,int ob) {
                    v.removeOnLayoutChangeListener(this);v.scrollTo(0,previous.getScrollY());
                }
            });
        }
        flex(parent,view);
    }

    private LinearLayout panel(LinearLayout host) {
        LinearLayout group=col();pad(group,16,12);
        group.setBackground(fill(card,16,line));host.addView(group);gap(host,12);
        return group;
    }

    private void pagination(LinearLayout group,int start,int count,Result<Integer> move) {
        if (count<=20) return;
        LinearLayout controls=row();
        if (start>0) flex(controls,button(PREVIOUS.t(),false,()->move.accept(start-20)));
        TextView label=small((start/20+1)+" / "+((count+19)/20));
        label.setGravity(Gravity.CENTER);flex(controls,label);
        if (start+20<count) flex(controls,button(NEXT_PAGE.t(),false,()->move.accept(start+20)));
        group.addView(controls);gap(group,8);
    }

    private void shares(LinearLayout group) {
        if (!api.demo) {
            group.addView(button(SHARE_TRANSFER.t(),false,this::transfer));
            gap(group,12);
        }
        LinearLayout tabs=row();
        flex(tabs,chip(SENT.t(),!incoming,()->{if(incoming){incoming=false;route(SHARES);}}));
        gap(tabs,8);
        flex(tabs,chip(RECEIVED.t(),incoming,()->{if(!incoming){incoming=true;route(SHARES);}}));
        group.addView(tabs);gap(group,12);
        group.addView(button(REDEEM.t(),true,this::redeem));gap(group,10);
        group.addView(small(incoming?INVITE_TAB_HINT.t():mode.equals("peer")?SAME_ACCOUNT_SHARING.t():SHARE_TAB_HINT.t()));
        gap(group,14);
        JSONArray shares=page.optJSONArray("shares");
        if (shares.length()==0) {
            LinearLayout empty=panel(group);
            empty.addView(txt(incoming?NO_INCOMING.t():NO_OUTGOING.t(),15,muted,false));
        }
        shareOffset=Rules.pageStart(shareOffset,shares.length());
        pagination(group,shareOffset,shares.length(),n->{shareOffset=n;render();});
        for (int i=shareOffset;i<Math.min(shareOffset+20,shares.length());i++) {
            JSONObject s=shares.optJSONObject(i);
            if (s==null || !s.optString("id").matches("[a-zA-Z0-9-]+")) continue;
            String state=s.optString("state"), name=s.optString("deviceName");
            boolean accepted=state.equals("accepted"),pending=state.equals("pending"),suspended=s.optBoolean("suspended");
            LinearLayout card=panel(group),headline=row();
            flex(headline,single(name,17,ink,true));
            headline.addView(txt(accepted?(suspended?SUSPENDED.t():ACCEPTED.t()):pending?UNCLAIMED.t():state.equals("expired")?EXPIRED.t():REVOKED.t(),
                13,accepted?(suspended?orange:green):pending?accent:muted,true));
            card.addView(headline);gap(card,6);
            String other=s.optString(incoming?"owner":"recipient");
            info(card,incoming?FROM.t():SHARED_WITH.t(),other.isEmpty()?LINK_RECIPIENT.t():other);
            info(card,ACCESS_PORTS.t(),serviceAccess(s));
            if(Boolean.TRUE.equals(s.opt("exitNode")))info(card,EXIT_TITLE.t(),EXIT_GRANTED.t());
            if(accepted&&!s.isNull("accessUntil"))info(card,EXPIRES_AT.t(),date(s.optString("accessUntil")));
            if (pending) info(card,CLAIM_BY.t(),date(s.optString("expiresAt")));
            if (pending || accepted) {
                LinearLayout actions=row();
                if (!incoming) {
                    flex(actions,button(EDIT_PORTS.t(),false,()->editPorts(s)));
                    gap(actions,9);
                }
                String verb=incoming?LEAVE_SHARE.t():REVOKE_SHARE.t();
                String path="shares/"+s.optString("id")+(incoming?"/leave":"/revoke");
                TextView revoke=button(verb,false,()->confirm(verb,
                    END_SHARE.f(verb,name),CONFIRM.t(),()->save(path,obj(),SHARE_ENDED.t())));
                revoke.setTextColor(red);
                flex(actions,revoke);gap(card,6);card.addView(actions);
            }
        }
    }

    private EditText access(LinearLayout body,String initial) {
        EditText ports=field(body,PORTS_ALLOWED.t(),"tcp:443",initial,300,false);
        gap(body,7);body.addView(small(PORTS_HINT.t()));
        return ports;
    }
    private String portValue(EditText ports) {
        String text=value(ports).toLowerCase(Locale.ROOT);
        Rules.ports(text);
        return text;
    }
    private void editPorts(JSONObject share) {
        sheet(EDIT_PORTS.t(),body->{
            body.addView(small(share.optString("deviceName")+" → "+share.optString("recipient")));
            EditText ports=access(body,share.optString("access"));
            gap(body,20);
            body.addView(button(SAVE_PORTS.t(),true,()->{
                try {
                    save("shares/"+share.optString("id")+"/edit",obj("access",portValue(ports)),PORTS_UPDATED.t());
                } catch (IllegalArgumentException e){ports.setError(e.getMessage());}
            }));
        });
    }
    @Override void createInvitation(JSONObject device) {
        sheet(SHARE_DEVICE.t(),body->{
            body.addView(small(device.optString("name")+" · "+device.optString("ip")));
            EditText recipient=field(body,RECIPIENT.t(),RECIPIENT_HINT.t(),"",24,false);
            EditText ports=access(body,"");
            gap(body,14);body.addView(txt(INVITE_EXPIRY.t(),13,ink,true));
            RadioGroup ttl=new RadioGroup(this);ttl.setOrientation(RadioGroup.HORIZONTAL);
            int[] options={1,24,168};
            for (int n:options) {
                RadioButton choice=new RadioButton(this);
                choice.setId(View.generateViewId());choice.setTag(n);
                choice.setText(n==168?SEVEN_DAYS.t():HOURS.f(n));choice.setTextSize(13);choice.setTextColor(ink);
                ttl.addView(choice,new RadioGroup.LayoutParams(0,WRAP_CONTENT,1));
                if (n==24) ttl.check(choice.getId());
            }
            body.addView(ttl);
            body.addView(small(EXPIRY_HINT.t()));gap(body,20);
            body.addView(button(api.demo?DEMO_INVITE.t():CREATE_INVITE.t(),true,()->{
                String to=value(recipient);
                try {Rules.user(to);} catch (IllegalArgumentException e) {recipient.setError(e.getMessage());return;}
                if (account.equalsIgnoreCase(to)) {recipient.setError(OTHER_ACCOUNT.t());return;}
                String p;
                try {p=portValue(ports);} catch (IllegalArgumentException e) {ports.setError(e.getMessage());return;}
                View choice=ttl.findViewById(ttl.getCheckedRadioButtonId());
                if (choice==null || !(choice.getTag() instanceof Integer)) {notifyUser(CHOOSE_EXPIRY.t());return;}
                int hours=(Integer)choice.getTag();
                request("shares",obj("deviceId",device.optString("id"),"recipient",to,"access",p,"ttlHours",hours),data->{
                    if (api.demo) {notifyUser(DEMO_INVITE_INSERTED.t());incoming=false;route(SHARES);return;}
                    String link=data.optString("url");
                    try {
                        if (!link.startsWith(api.origin+"/#/invite/")) throw new IllegalArgumentException();
                        Rules.invitation(api.origin,link);
                    } catch (IllegalArgumentException e) {
                        notifyUser(INVITE_URL_FAILED.t());incoming=false;route(SHARES);return;
                    }
                    sheet(INVITE_READY.t(),panel->{
                        panel.addView(txt(RECIPIENT_SUMMARY.f(to,p),15,ink,true));gap(panel,10);
                        panel.addView(small(INVITE_PRIVACY.t()+
                            (android.os.Build.VERSION.SDK_INT<29?OLD_CLIPBOARD.t():"")));
                        gap(panel,18);
                        panel.addView(button(COPY_INVITE.t(),true,()->copy(link,true)));
                        gap(panel,8);panel.addView(button(SHOW_SENT.t(),false,()->{incoming=false;route(SHARES);}));
                    });
                });
            }));
        });
    }
    private void redeem() {
        sheet(REDEEM.t(),body->{
            EditText token=field(body,LINK_OR_CODE.t(),PASTE_LINK.t(),api.demo?"DEMO":"",512,true);
            gap(body,8);
            body.addView(small(api.demo?DEMO_PRESET.t():PREVIEW_HINT.t()));
            gap(body,16);
            body.addView(button(PREVIEW_INVITE.t(),true,()->{
                String code;
                try {code=api.demo?value(token):Rules.invitation(api.origin,value(token));}
                catch (IllegalArgumentException e) {token.setError(e.getMessage());return;}
                JSONObject args=obj("token",code);
                request("invitations/preview",args,data->{
                    if ((!account.equalsIgnoreCase(data.optString("recipient"))&&!"".equals(data.opt("recipient"))) || data.optString("owner").isEmpty() ||
                        data.optString("deviceName").isEmpty() || data.optString("access").isEmpty()) {
                        notifyUser(WRONG_INVITE.t());return;
                    }
                    sheet(CONFIRM_RECEIVE.t(),group->{
                        info(group,DEVICE.t(),data.optString("deviceName"));info(group,FROM.t(),data.optString("owner"));
                        info(group,RECIPIENT_ACCOUNT.t(),account);info(group,ACCESS_PORTS.t(),serviceAccess(data));
                        if(Boolean.TRUE.equals(data.opt("exitNode"))){
                            info(group,EXIT_TITLE.t(),EXIT_GRANTED.t());
                            group.addView(small(EXIT_INVITE_NOTE.t()));
                        }
                        info(group,CLAIM_BY.t(),date(data.optString("expiresAt")));
                        gap(group,14);
                        group.addView(button(ACCEPT_SHARE.t(),true,()->request("invitations/accept",args,result->{
                            incoming=true;route(SHARES);notifyUser(SHARE_ACCEPTED.t());
                        })));
                    });
                });
            }));
        });
    }

    private void settings(LinearLayout group) {
        LinearLayout profile=panel(group);
        profile.addView(txt(account,20,ink,true));
        gap(profile,4);
        profile.addView(small(api.demo?DEMO_LOCAL.t():(role.equals("admin")?ADMIN.t():MEMBER.t())+" · "+api.origin));
        gap(profile,6);
        info(profile,SCOPE.t(),api.demo?SAMPLE_DEVICES.t():mode.equals("headscale")?HEADSCALE_DEVICES.t():
            mode.equals("peer")?PEER_DIRECTORY.t():LOCAL_DIRECTORY.t());
        option(profile,PRIVATE_NETWORK.t(),MeshVpn.active(api)?NETWORK_STATUS.t():NETWORK_HELP.t(),mesh::details);
        if(!api.demo&&tunnelEnabled)mesh.reconnectOptions(profile);
        if(tunnelEnabled&&api.directScope()!=null)
            option(profile,SHARE_DIRECT.t(),mesh.sharingLabel(),()->mesh.sharingOptions(this::render));
        LinearLayout prefs=panel(group);
        option(prefs,LANGUAGE.t(),I18n.nameOf(languagePreference()),this::languageSettings);
        option(prefs,THEME.t(),themeName(themePreference()),this::themeSettings);
        if(!api.demo)updates.option(prefs);
        if(page==null) {
            // These belong to the account. The rest of this page works without the server.
            String missing=busy?SETTINGS_SYNCING.t():SETTINGS_RETRY.t();
            for(I18n name:new I18n[]{NETWORK_NAME,RECEIVE_INVITES,LOGIN_DURATION})option(prefs,name.t(),missing,this::reload);
        } else accountSettings(prefs);
        if (!api.demo) {
            LinearLayout activities=panel(group);
            option(activities,TRANSFER.t(),TRANSFER_HINT.t(),this::transfer);
            option(activities,SESSIONS.t(),MANAGE_SESSIONS.t(),this::sessions);
            option(activities,RECENT_ACTIVITY.t(),ACTIVITY_LIMIT.t(),this::logs);
            option(activities,WEB_CONSOLE.t(),BROWSER_SIGN_IN.t(),()->openWeb("/user/"));
            if ("admin".equals(role)) option(activities,ADMIN_CONSOLE.t(),ADMIN_SIGN_IN.t(),()->openWeb("/admin/"));
            option(activities,TERMS.t(),TERMS_HINT.t(),this::openTerms);
            option(activities,UPDATE_CHECK.t(),UPDATE_INSTALLED.f(ReleaseCheck.CURRENT),()->updates.check(true));
        }
        TextView exit=button(api.demo?EXIT_DEMO.t():SIGN_OUT.t(),false,this::signOut);exit.setTextColor(red);
        group.addView(exit);gap(group,16);
        TextView version=small("hahascale   ·   Android "+ReleaseCheck.CURRENT+(BuildFlags.RELEASE?"":" · Debug"));version.setGravity(Gravity.CENTER);group.addView(version);
    }
    private void accountSettings(LinearLayout prefs) {
        option(prefs,NETWORK_NAME.t(),network.isEmpty()?DEFAULT_NAME.t():network,()->sheet(NETWORK_NAME.t(),body->{
            EditText field=field(body,DISPLAY_NAME.t(),USE_DEFAULT.t(),network,36,false);gap(body,16);
            body.addView(button(SAVE.t(),true,()->save("settings/general",obj("networkName",value(field)),NAME_UPDATED.t())));
        }));
        boolean receive=page.optBoolean("receiveInvites");
        option(prefs,RECEIVE_INVITES.t(),receive?ON_LABEL.t():OFF_LABEL.t(),()->confirm(receive?DISABLE_INVITES.t():ENABLE_INVITES.t(),
            receive?DISABLE_EXPLAIN.t():ENABLE_EXPLAIN.t(),CONFIRM.t(),
            ()->save("settings/general",obj("receiveInvites",!receive),INVITES_UPDATED.t())));
        if(page.has("sessionLoginDays")) {
            int days=page.optInt("sessionLoginDays",14);
            option(prefs,LOGIN_DURATION.t(),loginDuration(days),()->sheet(LOGIN_DURATION.t(),body->{
                body.addView(small(ANDROID_RENEWAL.t()));
                for (int n:new int[]{1,3,7,14,30,90,180,365,730}) {
                    gap(body,8);
                    body.addView(button(loginDuration(n)+(days==n?CURRENT.t():""),days==n,
                        ()->save("settings/general",obj("sessionLoginDays",n),DURATION_UPDATED.t())));
                }
            }));
        }
    }
    private void sessions() {
        request("sessions",null,data->sessionPage(data.optJSONArray("sessions"),0));
    }
    private void sessionPage(JSONArray array,int start) {
        sheet(SESSIONS.t(),group->{
            if (array==null || array.length()==0) {group.addView(small(NO_SESSIONS.t()));return;}
            pagination(group,start,array.length(),n->sessionPage(array,n));
            for (int i=start;i<Math.min(start+20,array.length());i++) {
                JSONObject item=array.optJSONObject(i);if (item==null) continue;
                boolean current=item.optBoolean("current");
                String name=I18n.serverLabel(item.optString("client")), expiry=date(item.optString("expiresAt")),id=item.optString("id");
                if (current) {
                    gap(group,12);group.addView(txt(name+CURRENT_SESSION.t(),15,accent,true));gap(group,4);
                    group.addView(small(EXPIRES_ON.f(expiry)));gap(group,10);
                } else if (id.matches("[0-9a-f]{24}")) {
                    option(group,name,EXPIRES_ON.f(expiry),()->confirm(REVOKE_SESSION.t(),REVOKE_PROMPT.f(name),REVOKE.t(),
                        ()->request("sessions/"+id+"/revoke",obj(),x->sessions())));
                }
            }
            if (array.length()>1) {
                gap(group,14);group.addView(button(REVOKE_ALL.t(),false,()->confirm(REVOKE_OTHERS.t(),
                    REVOKE_MESSAGE.t(),CONFIRM_LOGOUT.t(),
                    ()->request("sessions/revoke-others",obj(),x->sessions()))));
            }
        });
    }
    private void logs() {
        request("logs",null,data->sheet(RECENT_ACTIVITY.t(),group->{
            JSONArray list=data.optJSONArray("logs");
            if (list==null || list.length()==0) {group.addView(small(EMPTY_LOG.t()));return;}
            for (int i=0;i<Math.min(30,list.length());i++) {
                JSONObject item=list.optJSONObject(i);if (item==null) continue;
                String action=item.optString("action");
                gap(group,14);group.addView(txt(I18n.serverLabel(action),15,ink,true));gap(group,4);
                group.addView(small(date(item.optString("at"))+" · "+I18n.auditDetail(action,item.optString("detail"))));
            }
        }));
    }
}
