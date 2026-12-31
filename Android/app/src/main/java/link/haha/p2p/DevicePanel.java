package link.haha.p2p;

import static link.haha.p2p.I18n.*;
import static android.system.OsConstants.AF_INET;
import static android.system.OsConstants.AF_INET6;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.os.Build;
import android.os.SystemClock;
import android.system.Os;
import android.text.*;
import android.text.style.ForegroundColorSpan;
import android.view.*;
import android.view.inputmethod.EditorInfo;
import android.widget.*;
import org.json.*;

import java.util.*;
import java.util.regex.Pattern;
import static android.view.ViewGroup.LayoutParams.*;
import static link.haha.p2p.Api.obj;

abstract class DevicePanel extends Shell {
    private static final I18n[] FILTERS={ALL,ONLINE,FAVORITES,MINE,SHARED};
    private static final Pattern DEVICE_ID=Pattern.compile("[A-Za-z0-9_.:-]{1,180}");
    private Directory visible;
    private java.lang.ref.WeakReference<JSONObject> snapshot=new java.lang.ref.WeakReference<>(null);
    private final PeerPresence presence=new PeerPresence();
    private Runnable menuChanged,detailChanged,pingChanged;

    abstract void createInvitation(JSONObject device);

    static String serviceAccess(JSONObject data){
        String access=data.optString("access");
        return "none".equals(access)?NO_SERVICES.t():"all".equals(access)?ALL_SERVICES.t():access;
    }

    private static boolean restricted(JSONObject d) {
        return d.optBoolean("blocked") || d.optBoolean("pendingApproval") ||
            d.optBoolean("adminBlocked") || d.optBoolean("accountDisabled") || d.optBoolean("ownerBlocked");
    }
    private static I18n status(JSONObject d) {
        if (d.optBoolean("adminBlocked")) return ADMIN_PAUSED;
        if (d.optBoolean("accountDisabled")||d.optBoolean("ownerBlocked")) return DISABLED_ACCOUNT;
        if (d.optBoolean("pendingApproval")) return PENDING;
        if (d.optBoolean("blocked")) return PAUSED;
        return d.optBoolean("online")?ONLINE:OFFLINE;
    }
    private static String state(JSONObject d){return status(d).t();}
    private int color(JSONObject d) {
        if (restricted(d)) return orange;
        return d.optBoolean("online")?green:muted;
    }
    private String currentAddress() {
        return MeshVpn.active(api)?MeshVpn.address():"";
    }
    private static boolean isCurrent(JSONObject d,String address) {
        return !address.isEmpty() && d.optBoolean("tunnel") && !d.optBoolean("shared") &&
            address.equals(d.optString("ip"));
    }
    private boolean pingTarget(JSONObject d) {
        return api!=null && !api.demo && tunnelEnabled &&
            (d.optBoolean("shared")?d.optBoolean("tunnel"):MeshVpn.allowedPeer(d,account)) &&
            !restricted(d) && MeshPackets.slot(d.optString("ip"))!=0 &&
            !isCurrent(d,currentAddress());
    }
    // A menu or dialog can outlive the row that opened it. Always resolve its
    // original identity AND IP in the most recent authenticated directory.
    private JSONObject currentPeer(JSONObject target){
        if(visible==null||tab!=DEVICES||account==null||api==null||api.expired)return null;
        JSONObject d=visible.byId.get(target.optString("id"));
        return d!=null&&d.optString("ip").equals(target.optString("ip"))&&
            d.optString("owner").equals(target.optString("owner"))&&
            d.optBoolean("shared")==target.optBoolean("shared")?d:null;
    }
    static boolean hasExit(JSONObject d){
        return d.optBoolean("shared")&&Boolean.TRUE.equals(d.opt("exitNode"));
    }
    private static String access(JSONObject d){
        return d.opt("access") instanceof String?d.optString("access"):"";
    }
    private static boolean exitOnly(JSONObject d){
        return hasExit(d)&&!PeerPresence.services(access(d));
    }
    private static boolean mixed(JSONObject d){
        return hasExit(d)&&PeerPresence.services(access(d));
    }
    private I18n pathState(JSONObject target,boolean exit){
        JSONObject d=currentPeer(target);
        if(d==null)return PATH_UNAVAILABLE;
        if(restricted(d))return status(d);
        if(api.demo||!tunnelEnabled||!d.optBoolean("tunnel"))return null;
        int slot=MeshPackets.slot(d.optString("ip"));
        if(slot==0)return PATH_UNAVAILABLE;
        if(d.optBoolean("shared")){
            if(exit&&!hasExit(d))return PATH_UNAVAILABLE;
            if(!exit&&!PeerPresence.services(access(d)))return NO_SERVICES;
        }else if(!MeshVpn.allowedPeer(d,account))return PATH_UNAVAILABLE;
        MeshLink link=MeshVpn.session(api);
        boolean local=isCurrent(d,currentAddress()),online=Boolean.TRUE.equals(d.opt("online"));
        String code=local||!online||link==null?null:exit?link.exitStatus(slot):link.status(slot);
        I18n state=presence.path(local,online,
            mesh.inForeground(),link!=null,code,SystemClock.elapsedRealtime());
        return exit&&state==PATH_WAIT?PATH_UNCONFIRMED:state;
    }
    private void badge(TextView view,I18n state,I18n format){
        if(state==null){view.setVisibility(View.GONE);return;}
        view.setVisibility(View.VISIBLE);
        String label=format==null?state.t():format.f(state.t());
        if(label.contentEquals(view.getText()))return;
        int tint=PeerPresence.direct(state)?green:PeerPresence.relayed(state)?accent:
            state==ADMIN_PAUSED||state==DISABLED_ACCOUNT||state==PENDING||state==PAUSED||state==PATH_KEY_CHANGED?orange:muted;
        view.setTextColor(tint);
        view.setText(label);
    }
    void refreshPath(TextView view,JSONObject target){
        I18n state=pathState(target,exitOnly(target));
        boolean split=mixed(target)&&target.optBoolean("online")&&!restricted(target)&&state!=PATH_UNAVAILABLE;
        badge(view,state,split?SERVICE_PATH:PeerPresence.hint(state)!=null?CURRENT_PATH:null);
    }
    I18n pathHint(JSONObject target){return PeerPresence.hint(pathState(target,false));}
    I18n pingDisabled(JSONObject target){
        JSONObject d=currentPeer(target);
        I18n reason=presence.reason(d!=null&&pingTarget(d),d!=null&&Boolean.TRUE.equals(d.opt("online")),
            mesh.inForeground(),MeshVpn.pings(api)!=null,SystemClock.elapsedRealtime());
        if(reason!=null||!d.optBoolean("shared"))return reason;
        MeshLink link=MeshVpn.session(api);
        boolean exit=hasExit(d);
        return link!=null&&link.sharedPing(MeshPackets.slot(d.optString("ip")),exit)?null:exit?SHARED_PING_GRANT:SHARED_PING_DIRECT;
    }
    private void pingDevice(JSONObject d) {
        I18n reason=pingDisabled(d);
        if(reason!=null){notifyUser(reason.t());return;}
        PeerPingPanel.show(this,currentPeer(d));
    }
    void watchPing(Runnable changed){pingChanged=changed;presence.expedite();}
    void unwatchPing(Runnable changed){if(pingChanged==changed)pingChanged=null;}
    private void notifyPresence(){
        if(visible!=null)visible.refreshPaths();
        if(menuChanged!=null)menuChanged.run();
        if(detailChanged!=null)detailChanged.run();
        if(pingChanged!=null)pingChanged.run();
    }
    void pausePresence(){
        presence.pause();
        notifyPresence();
    }
    // Foreground refresh uses the existing serialized API worker, without
    // dismissing an open menu, losing the search term or taking input focus.
    void pollPresence(){
        notifyPresence();
        if(tab!=DEVICES||page==null||visible==null||account==null||api==null||api.demo||
            !tunnelEnabled||api.expired||isFinishing()||isDestroyed()||worker.isShutdown()||busy)return;
        long check=presence.begin(SystemClock.elapsedRealtime(),pingChanged!=null,menuChanged!=null||detailChanged!=null);
        if(check==0)return;
        Api origin=api;JSONObject before=page;
        worker.execute(()->{
            JSONObject result=null;
            try{result=origin.call("devices",null);}catch(Exception ignored){}
            final JSONObject fresh=result;
            runOnUiThread(()->{
                if(isFinishing()||isDestroyed()||!mesh.inForeground()||api!=origin||
                    account==null||visible==null||tab!=DEVICES||page!=before||busy){
                    presence.finish(check,SystemClock.elapsedRealtime(),false);
                    return;
                }
                JSONArray rows=fresh==null?null:fresh.optJSONArray("devices");
                if(presence.finish(check,SystemClock.elapsedRealtime(),rows!=null&&!api.expired)){
                    page=fresh;snapshot=new java.lang.ref.WeakReference<>(page);
                    visible.refresh(rows);
                }
                notifyPresence();
            });
        });
    }

    // Parse only literal addresses supplied by the directory. Never resolve a device alias.
    private static boolean validAddress(String value,int family) {
        if (value.isEmpty() || value.length()>45 || value.indexOf('\0')>=0) return false;
        java.net.InetAddress ip=Os.inet_pton(family,value);
        return ip!=null && !ip.isAnyLocalAddress() && !ip.isMulticastAddress() && !ip.isLoopbackAddress();
    }
    private static String ipv6(JSONObject d) {
        Object extra=d.opt("ipv6");
        if (extra instanceof String && validAddress((String)extra,AF_INET6)) return (String)extra;
        String primary=d.optString("ip");
        return primary.contains(":") && validAddress(primary,AF_INET6)?primary:"";
    }
    private static String hostname(JSONObject d) {
        Object field=d.opt("hostname");
        if (!(field instanceof String)) return "";
        String host=((String)field).trim();
        return host.matches("[^\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]{1,256}")?host:"";
    }
    private void copyHostname(String host) {
        try {
            ClipboardManager clipboard=(ClipboardManager)getSystemService(CLIPBOARD_SERVICE);
            if (clipboard==null) {notifyUser(NO_CLIPBOARD.t());return;}
            clipboard.setPrimaryClip(ClipData.newPlainText(HOSTNAME.t(),host));
            if (Build.VERSION.SDK_INT<33) notifyUser(HOSTNAME_COPIED.t());
        } catch (SecurityException denied) {notifyUser(CLIPBOARD_RESTRICTED.t());}
        catch (IllegalStateException unavailable) {notifyUser(CLIPBOARD_BUSY.t());}
    }
    private void toggleFavorite(JSONObject d,I18n feedback) {
        JSONObject latest=currentPeer(d);
        if(latest==null||latest.optBoolean("shared"))return;
        save("devices/"+latest.optString("id")+"/edit",obj("favorite",!latest.optBoolean("favorite")),feedback.t());
    }

    // Build the search index once per server response. Keep it with the list
    // instead of retaining device records on the activity after sign-out.
    private static final class Device {
        final JSONObject raw;
        final boolean current,shared,favorite,online;
        final String id,name,ip,owner,search;
        Device(JSONObject row,String address) {
            raw=row;
            current=isCurrent(row,address);
            id=row.optString("id");name=row.optString("name");ip=row.optString("ip");
            owner=row.optString("owner");
            shared=row.optBoolean("shared");favorite=!shared&&row.optBoolean("favorite");
            online=row.optBoolean("online") && !restricted(row);
            search=(name+" "+ip+" "+owner+" "+row.optString("hostname")+" "+row.optString("os")+" "+
                row.optString("version")+" "+row.optString("note")+" "+row.optString("labels")+" "+
                row.optString("access")+" "+state(row)).toLowerCase(Locale.ROOT);
        }
        boolean matches(int filter,String[] terms) {
            if ((filter==1 && !online) || (filter==2 && !favorite) ||
                (filter==3 && shared) || (filter==4 && !shared)) return false;
            for (String term:terms) if (!search.contains(term)) return false;
            return true;
        }
    }

    void devices(LinearLayout body) {
        if(snapshot.get()!=page){
            snapshot=new java.lang.ref.WeakReference<>(page);
            presence.updated(SystemClock.elapsedRealtime());
        }
        visible=new Directory();
        visible.show(body,page.optJSONArray("devices"));
    }

    private final class Directory extends BaseAdapter {
        final ArrayList<Device> inventory=new ArrayList<>(),results=new ArrayList<>();
        final Map<String,JSONObject> byId=new HashMap<>();
        final View filterIcon=iconButton("filter",FILTER_DEVICES.t(),accent,this::showFilters);
        final TextView clearFilter=button("",false,()->selectFilter(0));
        final ListView list=new ListView(DevicePanel.this);
        final LinearLayout detail=col(),empty=col();
        final TextView emptyLabel=small(""),count=single("",12,muted,false);
        final EditText entry=input(SEARCH_DEVICES.t(),query,120,false);
        String[] terms=new String[0];
        Device shown;

        void index(JSONArray all) {
            inventory.clear();byId.clear();
            // Use one VPN snapshot throughout sorting, even if the tunnel changes mid-refresh.
            String address=currentAddress();
            for (int i=0;i<all.length();i++) {
                JSONObject d=all.optJSONObject(i);
                if (d!=null && DEVICE_ID.matcher(d.optString("id")).matches()){
                    inventory.add(new Device(d,address));byId.put(d.optString("id"),d);
                }
            }
            Collections.sort(inventory,(a,b)->{
                int c=Boolean.compare(b.current,a.current);
                if (c==0) c=Boolean.compare(a.shared,b.shared);
                if (c==0 && a.shared) c=a.owner.compareToIgnoreCase(b.owner);
                if (c==0) c=Boolean.compare(b.favorite,a.favorite);
                if (c==0) c=Boolean.compare(b.online,a.online);
                return c==0?a.name.compareToIgnoreCase(b.name):c;
            });
        }
        void refresh(JSONArray all){
            boolean changed=all.length()!=inventory.size();
            for(int i=0;i<all.length()&&!changed;i++){
                JSONObject row=all.optJSONObject(i);
                JSONObject old=row==null?null:byId.get(row.optString("id"));
                changed=old==null||!row.optString("ip").equals(old.optString("ip"))||
                    !row.optString("name").equals(old.optString("name"))||
                    !row.optString("owner").equals(old.optString("owner"))||
                    !state(row).equals(state(old))||pingTarget(row)!=pingTarget(old)||
                    Boolean.TRUE.equals(row.opt("online"))!=Boolean.TRUE.equals(old.opt("online"))||
                    row.optBoolean("tunnel")!=old.optBoolean("tunnel")||
                    !row.optString("access").equals(old.optString("access"))||
                    row.optBoolean("exitNode")!=old.optBoolean("exitNode")||
                    row.optBoolean("e2ee")!=old.optBoolean("e2ee")||
                    row.optBoolean("favorite")!=old.optBoolean("favorite")||
                    row.optBoolean("shared")!=old.optBoolean("shared");
            }
            if(!changed)return;
            int position=list.getFirstVisiblePosition();
            int offset=list.getChildCount()==0?0:list.getChildAt(0).getTop();
            index(all);applyFilters();
            list.setSelectionFromTop(Math.min(position,results.size()),offset);
        }
        // A direct route can change without any directory row changing. Update
        // only attached badges, leaving search, focus and scroll position alone.
        void refreshPaths(){
            for(int i=0;i<list.getChildCount();i++){
                Object item=list.getChildAt(i).getTag();
                if(item instanceof DeviceRow)((DeviceRow)item).refreshPathLabel();
            }
        }
        void show(LinearLayout body,JSONArray all) {
            index(all);
            list.addOnAttachStateChangeListener(new View.OnAttachStateChangeListener(){
                public void onViewAttachedToWindow(View v){}
                public void onViewDetachedFromWindow(View v){
                    if(visible==Directory.this)visible=null;
                }
            });
            LinearLayout split=row();split.setGravity(Gravity.TOP);
            flex(body,split);
            LinearLayout browser=col();
            split.addView(browser,new LinearLayout.LayoutParams(0,MATCH_PARENT,1.05f));
            if (wide) {
                gap(split,16);
                pad(detail,18,16);detail.setBackground(fill(card,18,line));
                split.addView(scroll(detail),new LinearLayout.LayoutParams(0,MATCH_PARENT,1));
            }
            browser.addView(searchBar());
            list.setItemsCanFocus(true);
            list.setDivider(new ColorDrawable(line));
            list.setDividerHeight(Math.max(1,dp(1)));
            list.setHeaderDividersEnabled(false);
            list.setVerticalScrollBarEnabled(false);
            list.setSelector(new ColorDrawable(0));
            list.addHeaderView(header(),null,false);
            list.setAdapter(this);
            flex(browser,list);
            applyFilters();
        }

        private View searchBar() {
            LinearLayout search=row();
            search.setPadding(dp(16),0,dp(3),0);
            search.setBackground(fill(card,26,line));
            search.addView(glyph("search",muted,20));
            entry.setContentDescription(SEARCH_DEVICES.t());
            entry.setBackground(null);entry.setMinHeight(dp(48));pad(entry,10,0);
            entry.setOnFocusChangeListener((v,focused)->search.setBackground(fill(card,26,focused?PURPLE:line)));
            entry.setSelection(entry.length());
            entry.setImeOptions((entry.getImeOptions() & ~EditorInfo.IME_MASK_ACTION) | EditorInfo.IME_ACTION_SEARCH);
            entry.setOnEditorActionListener((v,id,e)->{hideKeyboard();return true;});
            flex(search,entry);
            View clear=iconButton("close",CLEAR_SEARCH.t(),muted,()->entry.setText(""));
            clear.setVisibility(query.isEmpty()?View.GONE:View.VISIBLE);
            search.addView(clear);
            filterIcon.setAccessibilityDelegate(new View.AccessibilityDelegate(){
                @Override public void onInitializeAccessibilityNodeInfo(View view,android.view.accessibility.AccessibilityNodeInfo info){
                    super.onInitializeAccessibilityNodeInfo(view,info);
                    info.setClassName(Button.class.getName());
                    info.setCanOpenPopup(true);
                }
            });
            search.addView(filterIcon);
            entry.addTextChangedListener(watcher(text->{
                if (!entry.isAttachedToWindow() || page==null || tab!=DEVICES) return;
                query=text;
                clear.setVisibility(query.isEmpty()?View.GONE:View.VISIBLE);
                applyFilters();
            }));
            return search;
        }
        private void showFilters() {
            if (entry.hasFocus()) hideKeyboard();
            PopupMenu popup=new PopupMenu(DevicePanel.this,filterIcon,Gravity.END);
            Menu menu=popup.getMenu();
            for (int i=0;i<FILTERS.length;i++) menu.add(Menu.FIRST,Menu.FIRST+i,i,FILTERS[i].t());
            menu.setGroupCheckable(Menu.FIRST,true,true);
            menu.getItem(filter).setChecked(true);
            popup.setOnMenuItemClickListener(item->{
                selectFilter(item.getItemId()-Menu.FIRST);
                return true;
            });
            popup.show();
        }
        private void selectFilter(int index) {
            if (busy || !filterIcon.isAttachedToWindow() || filter==index) return;
            if (entry.hasFocus()) hideKeyboard();
            if (clearFilter.hasFocus()) filterIcon.requestFocus();
            filter=index;
            applyFilters();
        }
        private View header() {
            LinearLayout header=col();
            LinearLayout title=row();pad(title,3,5);
            title.setMinimumHeight(dp(52));
            flex(title,single(network.isEmpty()?MY_DEVICES.t():network,18,ink,true));
            gap(title,8);title.addView(count);
            clearFilter.setTextSize(14);
            LinearLayout.LayoutParams params=new LinearLayout.LayoutParams(WRAP_CONTENT,WRAP_CONTENT);
            params.setMarginStart(dp(8));
            title.addView(clearFilter,params);
            header.addView(title);
            empty.setGravity(Gravity.CENTER);pad(empty,14,20);
            empty.addView(glyph(inventory.isEmpty()?"device":"search",muted,28));
            gap(empty,10);
            emptyLabel.setGravity(Gravity.CENTER);empty.addView(emptyLabel);
            if (!inventory.isEmpty()) {
                gap(empty,12);
                empty.addView(button(CLEAR_FILTERS.t(),false,()->{
                    hideKeyboard();filter=0;
                    if (entry.length()>0) entry.setText("");else applyFilters();
                }));
            }
            header.addView(empty);
            return header;
        }
        private void applyFilters() {
            if (filterIcon.isSelected()!=(filter!=0)) {
                filterIcon.setSelected(filter!=0);
                tap(filterIcon,filter==0?0:soft,24,0,this::showFilters);
            }
            clearFilter.setVisibility(filter==0?View.GONE:View.VISIBLE);
            if (filter!=0) {
                clearFilter.setText(FILTERS[filter].t()+"  ×");
                clearFilter.setContentDescription(CLEAR_FILTERS.t()+VOICE_DELIMITER.t()+FILTERS[filter].t());
            }
            String q=query.toLowerCase(Locale.ROOT).trim();
            terms=q.isEmpty()?new String[0]:q.split("[\\s　]+");
            int online=0,shared=0;
            Device picked=null;
            results.clear();
            for (Device d:inventory) {
                if (!d.matches(filter,terms)) continue;
                results.add(d);
                if (d.shared) shared++;
                else if (d.online) online++;
                if (d.id.equals(selected)) picked=d;
            }
            if (picked==null && !results.isEmpty()) picked=results.get(0);
            selected=picked==null?"":picked.id;
            count.setText(ONLINE_COUNT.f(online,results.size()-shared)+(shared>0?SHARED_COUNT.f(shared):""));
            emptyLabel.setText(inventory.isEmpty()?EMPTY_DEVICES.t():NO_RESULTS.t());
            empty.setVisibility(results.isEmpty()?View.VISIBLE:View.GONE);
            if (wide) updateDetail(picked);
            notifyDataSetChanged();
            list.setSelection(0);
        }
        private void updateDetail(Device device) {
            if (shown==device && detail.getChildCount()>0) return;
            detail.removeAllViews();
            shown=device;
            if (device!=null) details(detail,device.raw);
            else detail.addView(small(SELECT_DEVICE.t()));
            if (detail.getParent() instanceof ScrollView)
                ((ScrollView)detail.getParent()).scrollTo(0,0);
        }
        private void openDevice(Device d) {
            hideKeyboard();selected=d.id;
            if (wide) {updateDetail(d);notifyDataSetChanged();}
            else sheet(DEVICE_DETAILS.t(),body->details(body,d.raw));
        }
        @Override public int getCount(){return results.size();}
        @Override public Object getItem(int i){return results.get(i);}
        @Override public long getItemId(int i){return i;}
        @Override public View getView(int i,View recycled,ViewGroup parent) {
            DeviceRow r=recycled==null?new DeviceRow():(DeviceRow)recycled.getTag();
            Device d=results.get(i);
            boolean section=d.shared && (i==0 || !results.get(i-1).shared);
            r.bind(d,section);
            return r.root;
        }
        private CharSequence highlight(String value) {
            if (terms.length==0) return value;
            SpannableString text=new SpannableString(value);
            for (String word:terms) {
                if (word.isEmpty()) continue;
                for (int n=0;n+word.length()<=value.length();n++) {
                    if (value.regionMatches(true,n,word,0,word.length())) {
                        text.setSpan(new ForegroundColorSpan(accent),n,n+word.length(),Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                        break;
                    }
                }
            }
            return text;
        }
        private final class DeviceRow {
            final LinearLayout root=col(),rowView=row(),sectionHeader=col();
            final TextView name=single("",16,ink,true),ip=txt("",14,muted,false),
                permission=txt("",13,accent,true),notice=txt("",12,muted,false),exit=txt("",12,muted,false);
            final View dot=new View(DevicePanel.this),star=glyph("star",accent,14),copyIcon;
            Device bound;
            DeviceRow() {
                root.setTag(this);
                sectionHeader.setPadding(dp(3),dp(20),dp(3),dp(8));
                sectionHeader.addView(txt(SHARED_DEVICES.t(),17,ink,true));gap(sectionHeader,6);
                sectionHeader.addView(small(SHARED_NOTE.t()));
                root.addView(sectionHeader);
                rowView.setPadding(dp(6),dp(8),dp(2),dp(8));
                rowView.setMinimumHeight(dp(67));
                rowView.addView(dot,dp(9),dp(9));gap(rowView,11);
                LinearLayout words=col(),heading=row();
                flex(heading,name);
                heading.addView(star);
                words.addView(heading);gap(words,4);
                ip.setTypeface(Typeface.MONOSPACE);ip.setMaxLines(2);ip.setEllipsize(TextUtils.TruncateAt.END);
                words.addView(ip);
                permission.setPadding(0,dp(3),0,0);words.addView(permission);
                flex(rowView,words);
                // Keep the path beside the address when there is enough space.
                boolean beside=list.getWidth()>=dp(330)&&getResources().getConfiguration().fontScale<=1.1f;
                LinearLayout paths=col();
                if(beside){
                    paths.setGravity(Gravity.END);
                    paths.setPadding(dp(4),0,0,0);
                    notice.setMaxWidth(dp(96));exit.setMaxWidth(dp(96));
                    rowView.addView(paths,WRAP_CONTENT,WRAP_CONTENT);
                }else words.addView(paths);
                paths.addView(notice,WRAP_CONTENT,WRAP_CONTENT);
                paths.addView(exit,WRAP_CONTENT,WRAP_CONTENT);
                gap(rowView,5);
                copyIcon=iconButton("copy",COPY_IP.t(),muted,()->copy(bound.ip,false));
                rowView.addView(copyIcon);
                root.addView(rowView);
                rowView.setOnLongClickListener(v->{
                    if (!busy && v.isAttachedToWindow() && !isFinishing() && !isDestroyed()) showActions(bound);
                    return true;
                });
            }
            private void showActions(Device target) {
                if (entry.hasFocus()) hideKeyboard();
                PopupMenu popup=new PopupMenu(DevicePanel.this,rowView,Gravity.END);
                Menu menu=popup.getMenu();
                String v6=ipv6(target.raw),host=hostname(target.raw);
                if(pingTarget(target.raw)){
                    MenuItem test=menu.add("Ping");
                    Runnable update=()->{
                        I18n reason=pingDisabled(target.raw);
                        I18n path=pathState(target.raw,exitOnly(target.raw));
                        String label=reason!=null?"Ping  ·  "+reason.t():path==null?"Ping":"Ping  ·  "+path.t();
                        if(!label.contentEquals(test.getTitle()))test.setTitle(label);
                        boolean enabled=reason==null;
                        if(test.isEnabled()!=enabled)test.setEnabled(enabled);
                    };
                    update.run();menuChanged=update;
                    popup.setOnDismissListener(p->{if(menuChanged==update)menuChanged=null;});
                    test.setOnMenuItemClickListener(item->{
                        if(!busy&&!isFinishing()&&!isDestroyed())pingDevice(target.raw);
                        return true;
                    });
                }
                if (validAddress(target.ip,AF_INET)) action(menu,target,COPY_IPV4.t(),()->copy(target.ip,false));
                if (!v6.isEmpty()) action(menu,target,COPY_IPV6.t(),()->copy(v6,false));
                if (!host.isEmpty()) action(menu,target,COPY_HOSTNAME.t(),()->copyHostname(host));
                if(!target.shared)action(menu,target,target.favorite?UNPIN_DEVICE.t():PIN_DEVICE.t(),()->
                    toggleFavorite(target.raw,target.favorite?DEVICE_UNPINNED:DEVICE_PINNED));
                popup.show();
            }
            private void action(Menu menu,Device target,String title,Runnable task) {
                menu.add(title).setOnMenuItemClickListener(item->{
                    // The list may have refreshed or rebound this row while the menu was open.
                    if (!busy && currentPeer(target.raw)!=null && rowView.isAttachedToWindow() && !isFinishing() && !isDestroyed())
                        task.run();
                    return true;
                });
            }
            void refreshPathLabel(){
                Device d=bound;
                I18n path=pathState(d.raw,exitOnly(d.raw));
                boolean split=mixed(d.raw)&&path!=OFFLINE&&!restricted(d.raw);
                badge(notice,path==THIS_DEVICE?null:path,split?SERVICE_PATH:null);
                badge(exit,split?pathState(d.raw,true):null,EXIT_PATH);
                String extra=path==null||path==status(d.raw)?"":VOICE_DELIMITER.t()+
                    (split?notice.getText()+VOICE_DELIMITER.t()+exit.getText():path.t());
                String spoken=d.name+VOICE_DELIMITER.t()+state(d.raw)+extra+VOICE_DELIMITER.t()+d.ip+
                    (d.favorite?FAVORITE_LABEL.t():"")+(d.shared?SHARED_LABEL.f(d.owner)+
                        VOICE_DELIMITER.t()+permission.getText():"")+DETAILS_LABEL.t();
                if(!TextUtils.equals(rowView.getContentDescription(),spoken))rowView.setContentDescription(spoken);
            }
            void bind(Device d,boolean section) {
                bound=d;
                sectionHeader.setVisibility(section?View.VISIBLE:View.GONE);
                dot.setBackground(fill(color(d.raw),8,0));
                name.setText(highlight(d.name));
                ip.setText(highlight(d.ip+(d.current?"  ·  "+THIS_DEVICE.t():d.shared?"  ·  "+d.owner:"")));
                permission.setVisibility(d.shared?View.VISIBLE:View.GONE);
                if(d.shared)permission.setText(PeerPresence.accessLabel(access(d.raw),hasExit(d.raw)));
                star.setVisibility(d.favorite?View.VISIBLE:View.GONE);
                refreshPathLabel();
                boolean chosen=wide && selected.equals(d.id);
                rowView.setSelected(chosen);
                copyIcon.setContentDescription(COPY_ADDRESS.f(d.ip));
                tap(rowView,chosen?soft:0,12,0,()->openDevice(bound));
            }
        }
    }

    private View symbol(JSONObject d) {
        String os=d.optString("os").toLowerCase(Locale.ROOT);
        String key=(os.contains("android")||os.contains("ios")||os.contains("ipad"))?"mobile":
            os.contains("linux")?"server":"device";
        View icon=glyph(key,accent,24);
        icon.setBackground(fill(soft,14,0));
        return icon;
    }

    private void copyField(LinearLayout group,I18n label,String text) {
        LinearLayout line=row();pad(line,14,11);
        LinearLayout address=col();address.addView(txt(label.t(),12,muted,false));gap(address,4);
        TextView value=txt(text,16,accent,true);value.setTypeface(Typeface.MONOSPACE);
        address.addView(value);flex(line,address);
        line.addView(glyph("copy",accent,20));line.setMinimumHeight(dp(57));
        line.setContentDescription(label==HOSTNAME?COPY_HOSTNAME.t()+VOICE_DELIMITER.t()+text:COPY_DEVICE_IP.f(text));
        tap(line,soft,12,0,()->{if (label==HOSTNAME) copyHostname(text);else copy(text,false);});
        group.addView(line);gap(group,11);
    }

    /** The safety code of a device. The result refreshes it. */
    private Runnable security(LinearLayout group,JSONObject d) {
        LinearLayout box=col();group.addView(box);
        gap(box,14);
        TextView title=txt("",15,ink,true),code=txt("",16,accent,true),note=small("");
        code.setTypeface(Typeface.MONOSPACE);code.setTextIsSelectable(true);
        box.addView(title);gap(box,6);box.addView(code);gap(box,6);box.addView(note);
        LinearLayout act=col();box.addView(act);
        gap(act,8);
        act.addView(button(TRUST_KEY.t(),false,()->confirm(TRUST_KEY.t(),TRUST_CONFIRM.t(),TRUST_KEY.t(),()->{
            JSONObject latest=currentPeer(d);
            MeshLink link=MeshVpn.session(api);
            close();
            if(latest!=null&&link!=null)link.trust(MeshPackets.slot(latest.optString("ip")));
        })));
        return ()->{
            JSONObject latest=currentPeer(d);
            MeshLink link=MeshVpn.session(api);
            boolean local=latest==null||isCurrent(latest,currentAddress());
            MeshLink.Safety safety=local||link==null?null:link.safety(MeshPackets.slot(latest.optString("ip")));
            boolean old=!local&&safety==null&&latest.optBoolean("online")&&Boolean.FALSE.equals(latest.opt("e2ee"));
            box.setVisibility(safety!=null||old?View.VISIBLE:View.GONE);
            title.setVisibility(safety!=null?View.VISIBLE:View.GONE);
            code.setVisibility(safety!=null?View.VISIBLE:View.GONE);
            act.setVisibility(safety!=null&&safety.changed?View.VISIBLE:View.GONE);
            if(old)note.setText(OLD_DEVICE.t());
            if(safety==null)return;
            String shown=SAFETY_CODE.t()+"  "+safety.code;
            if(shown.contentEquals(code.getText())&&title.getTag()==Boolean.valueOf(safety.changed))return;
            title.setTag(safety.changed);
            title.setText((safety.changed?KEY_CHANGED_TITLE:SAFETY_TITLE).t());
            title.setTextColor(safety.changed?orange:ink);
            code.setText(shown);
            note.setText((safety.changed?KEY_CHANGED_NOTE:SAFETY_NOTE).t());
        };
    }

    private void details(LinearLayout group,JSONObject d) {
        String id=d.optString("id"),name=d.optString("name"),ip=d.optString("ip");
        LinearLayout h=row();gap(group,8);
        h.addView(symbol(d),dp(48),dp(48));gap(h,13);
        LinearLayout words=col();
        words.addView(txt(name,20,ink,true));gap(words,5);
        LinearLayout status=row();
        View dot=new View(this);dot.setBackground(fill(color(d),6,0));
        status.addView(dot,dp(8),dp(8));gap(status,6);
        String os=d.optString("os");
        TextView statusText=txt(state(d)+(os.isEmpty()?"":" · "+os),13,color(d),true);
        status.addView(statusText);
        words.addView(status);flex(h,words);
        boolean shared=d.optBoolean("shared");
        TextView path=txt("",15,muted,true),exit=txt("",15,muted,true);
        TextView permission=txt("",14,accent,true);
        TextView openExit=button(VIEW_EXITS.t(),false,mesh::showExits);
        boolean pinned=d.optBoolean("favorite");
        if(!shared)h.addView(iconButton("pin",pinned?UNPIN_DEVICE.t():PIN_DEVICE.t(),pinned?accent:muted,()->
            toggleFavorite(d,pinned?DEVICE_UNPINNED:DEVICE_PINNED)));
        group.addView(h);
        if(d.optBoolean("tunnel")){
            gap(group,10);
            group.addView(path,WRAP_CONTENT,WRAP_CONTENT);
            if(shared){
                group.addView(exit,WRAP_CONTENT,WRAP_CONTENT);
                gap(group,6);group.addView(permission);
                gap(group,6);group.addView(small(SHARED_NOTE.t()));
                gap(group,8);group.addView(openExit);
            }
            Runnable security=security(group,d);
            Runnable update=()->{
                JSONObject latest=currentPeer(d);
                security.run();
                refreshPath(path,latest==null?d:latest);
                if(shared){
                    boolean valid=latest!=null&&!restricted(latest);
                    badge(exit,valid&&mixed(latest)&&latest.optBoolean("online")?pathState(latest,true):null,EXIT_PATH);
                    permission.setText(valid?PeerPresence.accessLabel(access(latest),hasExit(latest)):"");
                    openExit.setVisibility(valid&&hasExit(latest)?View.VISIBLE:View.GONE);
                }
                int tint=latest==null?muted:color(latest);
                String text=latest==null?PING_UNAVAILABLE.t():state(latest)+(os.isEmpty()?"":" · "+os);
                if(!text.contentEquals(statusText.getText())||statusText.getCurrentTextColor()!=tint){
                    dot.setBackground(fill(tint,6,0));
                    statusText.setText(text);statusText.setTextColor(tint);
                }
            };
            update.run();
            statusText.addOnAttachStateChangeListener(new View.OnAttachStateChangeListener(){
                public void onViewAttachedToWindow(View v){detailChanged=update;update.run();}
                public void onViewDetachedFromWindow(View v){if(detailChanged==update)detailChanged=null;}
            });
        }
        gap(group,19);
        String v6=ipv6(d),host=hostname(d);
        if (validAddress(ip,AF_INET)) copyField(group,IP_ADDRESS,ip);
        if (!v6.isEmpty()) copyField(group,IPV6_ADDRESS,v6);
        if (shared&&!d.optBoolean("tunnel")){
            info(group,ALLOWED_PORTS.t(),serviceAccess(d));
            if(Boolean.TRUE.equals(d.opt("exitNode")))info(group,EXIT_TITLE.t(),EXIT_GRANTED.t());
        }
        info(group,OWNER.t(),d.optString("owner"));
        if(d.optBoolean("tunnel")){
            info(group,NETWORK.t(),"haha VPN");
            if(!d.optBoolean("shared"))group.addView(small(USE_IP.t()));
            else group.addView(small(PATH_HINT.t()));
        }else if(tunnelEnabled){
            group.addView(small(OTHER_NETWORK.t()));
        }
        if (!host.isEmpty()) copyField(group,HOSTNAME,host);
        info(group,VERSION.t(),d.optString("version"));
        if (!d.optBoolean("online")) info(group,LAST_SEEN.t(),date(d.optString("lastSeen")));
        else if (!d.isNull("lastSeen")) info(group,RECENT_ACTIVITY.t(),date(d.optString("lastSeen")));
        if (!d.isNull("expiresAt")) info(group,EXPIRES_AT.t(),date(d.optString("expiresAt")));
        JSONArray labels=d.optJSONArray("labels");
        if (labels!=null && labels.length()>0) {
            ArrayList<String> set=new ArrayList<>();
            for(int i=0;i<labels.length();i++) set.add(labels.optString(i));
            info(group,TAGS.t(),TextUtils.join(LABEL_DELIMITER.t(),set));
        }
        info(group,NOTES.t(),d.optString("note"));
        if(shared)return;
        gap(group,14);
        boolean star=d.optBoolean("favorite"),blocked=restricted(d);
        LinearLayout buttons=row();
        flex(buttons,button(star?UNFAVORITE.t():FAVORITE.t(),false,()->
            toggleFavorite(d,star?REMOVED_FAVORITE:ADDED_FAVORITE)));
        group.addView(buttons);
        gap(buttons,8);
        flex(buttons,button(EDIT_DETAILS.t(),false,()->edit(d)));
        if (d.optBoolean("adminBlocked") || d.optBoolean("accountDisabled")) {
            gap(group,12);group.addView(small(CONTACT_ADMIN.t()));return;
        }
        if (!blocked && !d.optBoolean("tunnel")) {
            gap(group,10);
            group.addView(button(SHARE_DEVICE.t(),true,()->createInvitation(d)));
        }
        String action=d.optBoolean("pendingApproval")?APPROVE.t():blocked?RESUME_DEVICE.t():PAUSE_DEVICE.t();
        gap(group,10);
        TextView block=button(ACT_ON_DEVICE.f(action),false,()->confirm(ACT_ON_DEVICE.f(action),
            CONFIRM_DEVICE.f(action,name)+(blocked?RESTORE_ACCESS.t():PAUSE_ACCESS.t()),
            CONFIRM_ACTION.f(action),()->save("devices/"+id+"/block",obj("blocked",!blocked),STATUS_UPDATED.t())));
        if (!blocked) block.setTextColor(red);
        group.addView(block);
    }

    private void edit(JSONObject d) {
        sheet(EDIT_DETAILS.t(),group->{
            EditText alias=field(group,DEVICE_ALIAS.t(),ALIAS_HINT.t(),d.optString("alias"),48,false);
            EditText note=field(group,MY_NOTES.t(),PRIVATE_NOTE.t(),d.optString("note"),240,false);
            JSONArray tags=d.optJSONArray("labels");
            ArrayList<String> existing=new ArrayList<>();
            if (tags!=null) for (int i=0;i<tags.length();i++) existing.add(tags.optString(i));
            EditText labels=field(group,DEVICE_TAGS.t(),TAGS_HINT.t(),TextUtils.join(",",existing),199,false);
            gap(group,18);group.addView(button(SAVE_DETAILS.t(),true,()->{
                JSONArray list=new JSONArray();
                if (!value(labels).isEmpty()) for (String part:value(labels).split("[，,]",-1)) {
                    String tag=part.trim();
                    if (list.length()>=8 || tag.length()>24 || tag.isEmpty()) {
                        labels.setError(INVALID_TAGS.t());return;
                    }
                    list.put(tag);
                }
                save("devices/"+d.optString("id")+"/edit",
                    obj("alias",value(alias),"note",value(note),"labels",list),DETAILS_SAVED.t());
            }));
        });
    }
}
