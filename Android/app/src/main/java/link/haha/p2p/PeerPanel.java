package link.haha.p2p;

import static link.haha.p2p.I18n.*;

import android.app.Dialog;
import android.content.*;
import android.database.Cursor;
import android.net.Uri;
import android.os.Handler;
import android.provider.OpenableColumns;
import android.util.Base64;
import android.view.View;
import android.widget.*;
import java.io.*;
import java.security.GeneralSecurityException;
import java.util.ArrayDeque;
import java.util.Locale;
import org.json.*;
import static link.haha.p2p.Api.obj;
import static android.view.ViewGroup.LayoutParams.MATCH_PARENT;

// A room belongs to one account, one dialog and one activity lifetime.
abstract class PeerPanel extends DevicePanel {
    private static final int OPEN_FILE=751,SAVE_FILE=752;
    private Room room,picker;
    private boolean foreground;
    @Override protected void onPostResume(){
        super.onPostResume();
        foreground=true;
        if (room!=null) room.resume();
    }
    @Override protected void onPause(){
        foreground=false;
        if (room!=null && room.port!=0) close();
        if (room!=null && room.channel!=null) room.channel.pause();
        super.onPause();
    }
    @Override void close(){
        if (room!=null) room.dispose();
        super.close();
    }
    @Override protected void onActivityResult(int request,int result,Intent data) {
        if (request!=OPEN_FILE && request!=SAVE_FILE) {super.onActivityResult(request,result,data);return;}
        Room r=picker;
        picker=null;
        if (r==null || r!=room) return;
        Uri uri=result==RESULT_OK && data!=null?data.getData():null;
        if (uri==null || !"content".equals(uri.getScheme())) return;
        r.post(()->{if (request==OPEN_FILE) r.read(uri);else r.save(uri);});
    }
    void transfer(){
        if (api==null || api.demo || picker!=null) return;
        sheet(TRANSFER.t(),body->{
            body.addView(small(PAIR_INSTRUCTIONS.t()));
            CheckBox relay=new CheckBox(this);
            relay.setText(USE_RELAY.t());relay.setTextColor(ink);body.addView(relay);
            body.addView(small(PAIR_WARNING.t()));
            gap(body,16);
            body.addView(button(CREATE_CODE.t(),true,()->startRoom(true,relay.isChecked(),null)));
            EditText input=field(body,JOIN_DEVICE.t(),CODE_HINT.t(),"",24,false);
            gap(body,10);
            body.addView(button(JOIN.t(),false,()->{
                PeerSeal seal=typed(input);
                if (seal!=null) startRoom(false,relay.isChecked(),seal);
            }));
            gap(body,10);
            body.addView(button(TEMPORARY_SERVICE.t(),false,this::serviceSetup));
        });
    }
    private PeerSeal typed(EditText input){
        PeerSeal seal=null;
        try {seal=PeerSeal.join(value(input));} catch (GeneralSecurityException unavailable) {/* Reported below. */}
        if (seal==null) input.setError(CODE_REQUIRED.t());
        return seal;
    }
    private void serviceSetup(){
        sheet(LOCAL_SERVICE.t(),body->{
            body.addView(small(SERVICE_EXPLAIN.t()));
            RadioGroup protocol=new RadioGroup(this);
            protocol.setOrientation(LinearLayout.HORIZONTAL);
            RadioButton tcp=new RadioButton(this),udp=new RadioButton(this);
            tcp.setId(View.generateViewId());udp.setId(View.generateViewId());
            tcp.setText("TCP");udp.setText("UDP");tcp.setTextColor(ink);udp.setTextColor(ink);
            protocol.addView(tcp);protocol.addView(udp);protocol.check(tcp.getId());body.addView(protocol);
            EditText port=field(body,REMOTE_PORT.t(),SAME_PORT.t(),"",5,false);
            port.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
            gap(body,10);
            body.addView(button(HOST_SERVICE.t(),true,()->{
                int number=portNumber(port);
                if (number!=0) confirmService(udp.isChecked(),number,0,null);
            }));
            EditText code=field(body,JOIN_HOST.t(),PAIRING_CODE.t(),"",24,false);
            EditText local=field(body,LOCAL_ENTRY.t(),FREE_PORT.t(),"",5,false);
            local.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
            gap(body,10);
            body.addView(button(JOIN_CLIENT.t(),false,()->{
                int number=portNumber(port),bind=portNumber(local);
                PeerSeal seal=typed(code);
                if (seal!=null && number!=0 && bind!=0) confirmService(udp.isChecked(),number,bind,seal);
            }));
        });
    }
    private int portNumber(EditText input){
        String s=value(input);
        if (s.matches("[1-9][0-9]{3,4}")){
            int n=Integer.parseInt(s);
            if (n>=1024 && n<=65535) return n;
        }
        input.setError(CHECK_PORT.t());return 0;
    }
    private void confirmService(boolean udp,int port,int local,PeerSeal seal){
        boolean host=local==0;
        String type=udp?"UDP":"TCP";
        String detail=host?
            SHARE_WARNING.f(type,port):
            ENTRY_WARNING.f(type,local,port);
        confirm(host?CONFIRM_SERVICE.t():CONFIRM_ENTRY.t(),detail+SERVICE_DURATION.t(),CONNECT_NOW.t(),
            ()->startRoom(host,type.toLowerCase(Locale.ROOT),seal,port,local));
    }
    private void startRoom(boolean host,boolean relay,PeerSeal seal){
        startRoom(host,relay?"relay":"direct",seal,0,0);
    }
    private void startRoom(boolean host,String mode,PeerSeal joined,int port,int local){
        PeerSeal seal=joined;
        try {if (host) seal=PeerSeal.create();}
        catch (GeneralSecurityException unavailable) {notifyUser(CONNECTION_FAILED.t());return;}
        Room r=new Room(host,mode,port,local,seal);
        sheet(port!=0?mode.toUpperCase(Locale.ROOT)+PORT_LABEL.t()+port:r.relay?HTTPS_RELAY.t():DIRECT.t(),r::build);
        if (modal==null) return;
        room=r;
        Dialog dialog=modal;
        dialog.setOnDismissListener(x->{
            if (modal==dialog) modal=null;
            if (room==r) r.dispose();
        });
        String action=host?"create":"join";
        JSONObject args=port==0?obj("action",action,"mode",mode,"sealed",true,"code",seal.room):
            obj("action",action,"mode",mode,"port",port,"sealed",true,"code",seal.room);
        r.call(args,r::paired);
    }

    private final class Room {
        final Api owner=api;
        final boolean host,relay;
        final int port,local;
        final String mode;
        final PeerSeal seal;
        PeerService service;
        final Handler timer=new Handler();
        final ArrayDeque<Runnable> delayed=new ArrayDeque<>();
        String code,key;
        int ack,offset,number;
        boolean joined,open,remote,sending,accepting,reading,discarding;
        JSONArray servers;
        PeerChannel channel;
        TextView state,history,sendFile,receiveHint,accept,decline,selectedFile;
        LinearLayout chat,receive,confirmFile;
        ScrollView scroll;
        EditText draft;
        JSONObject pending;
        byte[] outgoing,incoming;
        String outgoingName;

        Room(boolean host,String mode,int port,int local,PeerSeal seal){
            this.seal=seal;
            this.host=host;this.relay="relay".equals(mode);this.mode=mode;this.port=port;this.local=local;
        }
        void build(LinearLayout body){
            state=txt(PAIRING.t(),16,accent,true);
            body.addView(state);gap(body,8);
            body.addView(small(CLOSE_ROOM.t()));
            if (port!=0){
                body.addView(small(FOREGROUND_ONLY.t()+("udp".equals(mode)?UDP_LIMIT.t():TCP_LIMIT.t())));
                gap(body,14);
                body.addView(button(STOP_CONNECTING.t(),false,PeerPanel.this::close));
                return;
            }
            chat=col();body.addView(chat);chat.setVisibility(View.GONE);
            history=txt("",15,ink,false);
            history.setTextIsSelectable(true);
            scroll=scroll(history);chat.addView(scroll,MATCH_PARENT,dp(118));
            draft=field(chat,SEND_TEXT.t(),TEXT_LIMIT.t(),"",512,false);
            LinearLayout buttons=row();gap(chat,10);chat.addView(buttons);
            flex(buttons,button(SEND_TEXT.t(),true,this::send));
            gap(buttons,8);
            sendFile=button(SELECT_FILE.t(),false,()->choose(true));
            flex(buttons,sendFile);
            confirmFile=col();chat.addView(confirmFile);confirmFile.setVisibility(View.GONE);
            gap(confirmFile,12);selectedFile=small("");confirmFile.addView(selectedFile);gap(confirmFile,8);
            LinearLayout approve=row();confirmFile.addView(approve);
            flex(approve,button(relay?CONFIRM_RELAY.t():CONFIRM_SEND.t(),true,this::sendSelected));
            gap(approve,8);
            flex(approve,button(CANCEL.t(),false,()->sentFile(SEND_CANCELLED.t())));
            receive=col();chat.addView(receive);receive.setVisibility(View.GONE);
            gap(receive,12);receiveHint=small("");receive.addView(receiveHint);gap(receive,6);
            LinearLayout actions=row();receive.addView(actions);
            accept=button(ACCEPT.t(),true,this::accept);decline=button(DECLINE.t(),false,this::decline);
            flex(actions,accept);gap(actions,8);flex(actions,decline);
            gap(body,12);
            body.addView(button(DISCONNECT_CLEAR.t(),false,PeerPanel.this::close));
        }
        void resume(){
            while (room==this && !delayed.isEmpty()) delayed.remove().run();
            if (room==this && channel!=null) channel.resume();
        }
        void post(Runnable task){
            if (room!=this || owner!=api || isFinishing() || isDestroyed()) return;
            if (foreground) task.run(); else delayed.add(task);
        }
        void dispose(){
            room=null;
            delayed.clear();timer.removeCallbacksAndMessages(null);
            if (service!=null) service.close();
            if (channel!=null) channel.close();
            if (key!=null && !worker.isShutdown()) {
                JSONObject b=command("close","sentBytes",channel==null?0L:channel.sentBytes);
                worker.execute(()->{try {owner.call("peer",b);} catch(Exception ignored){}});
            }
            outgoing=null;incoming=null;
            if (history!=null) {history.setText("");draft.setText("");}
            state.setText("");
        }
        void fail(String why){
            if (room!=this) return;
            close();notifyUser(why);
        }
        void line(String s){
            String log=history.getText()+s+"\n";
            history.setText(log.substring(Math.max(0,log.length()-8192)));
            scroll.post(()->scroll.fullScroll(View.FOCUS_DOWN));
        }
        JSONObject command(String action,Object... fields) {
            JSONObject b=obj("action",action,"key",key,"code",code);
            try {
                for (int i=0;i<fields.length;i+=2) b.put((String)fields[i],fields[i+1]);
            } catch (JSONException e) {throw new IllegalArgumentException(e);}
            return b;
        }
        void call(JSONObject b,Result<JSONObject> done){
            if (room!=this || worker.isShutdown()) return;
            worker.execute(()->{
                try {
                    JSONObject data=owner.call("peer",b);
                    runOnUiThread(()->{
                        if (room!=this && ("create".equals(b.optString("action")) || "join".equals(b.optString("action")))) {
                            if (!worker.isShutdown()) worker.execute(()->{
                                try {owner.call("peer",obj("action","close","key",data.optString("key"),"code",data.optString("code")));}
                                catch (Exception ignored){}
                            });
                            return;
                        }
                        post(()->done.accept(data));
                    });
                } catch (Exception e) {
                    int status=e instanceof Api.Problem?((Api.Problem)e).status:0;
                    runOnUiThread(()->post(()->{
                        if (status==401 || status==409) reset(SESSION_ENDED.t());
                        else if ((status==400 || status==413 || status==503) && "upload".equals(b.optString("action"))) {
                            sentFile(e.getMessage());
                        } else fail(status>0?e.getMessage():CONNECTION_FAILED.t());
                    }));
                }
            });
        }
        // Null after an error, which also ends the room.
        String sealed(byte kind,int number,byte[] data){
            try {return Base64.encodeToString(seal.seal(kind,number,data),Base64.NO_WRAP);}
            catch (GeneralSecurityException e) {fail(CONNECTION_FAILED.t());return null;}
        }
        String sealed(byte kind,int number,String text){
            return sealed(kind,number,text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        // Something that the paired device did not make ends the room as well.
        PeerSeal.Item opened(byte kind,String data){
            try {return seal.open(kind,Base64.decode(data,Base64.NO_WRAP));}
            catch (GeneralSecurityException | IllegalArgumentException e) {fail(BAD_PAIR_DATA.t());return null;}
        }
        void paired(JSONObject data){
            code=data.optString("code");key=data.optString("key");servers=new JSONArray();
            JSONArray list=data.optJSONArray("servers");
            if (!relay && list!=null && list.length()==1) servers.put(obj("urls",list.optJSONObject(0).optString("urls")));
            state.setText(host?WAITING_CODE.f(seal.grouped()):CONNECTING_NOW.t());
            poll();
        }
        void poll(){
            call(command("poll","ack",ack,"sentBytes",channel==null?0L:channel.sentBytes),r->{
                if (r.optBoolean("joined") && !joined) {
                    joined=true;
                    if (relay) connected();
                    else {
                        state.setText(PAIRED.t());
                        try {
                            channel=new PeerChannel(PeerPanel.this,e->post(()->event(e)));
                            channel.send(obj("op","start","host",host,"servers",servers,"mode",mode,"port",port));
                        } catch (IOException | RuntimeException ex) {fail(WEBVIEW_FAILED.t());return;}
                        timer.postDelayed(()->post(()->{if (!open) fail(DIRECT_TIMEOUT.t());}),30000);
                        if (port!=0) timer.postDelayed(()->fail(CONNECTION_EXPIRED.t()),600000);
                    }
                }
                if (!relay && channel!=null) channel.send(obj("op","limit","bps",r.optInt("directBps",0)));
                if (!relay && channel!=null && !remote && !r.isNull("sdp")) {
                    remote=true;
                    PeerSeal.Item path=opened(PeerSeal.PATH,r.optString("sdp"));
                    if (path==null) return;
                    channel.send(obj("op","remote","sdp",path.text()));
                }
                if (relay && open) {
                    JSONArray rows=r.optJSONArray("messages");
                    for (int i=0;i<rows.length();i++){
                        JSONObject m=rows.optJSONObject(i);
                        PeerSeal.Item text=opened(PeerSeal.TEXT,m.optString("message"));
                        if (text==null) return;
                        if (!Rules.peerText(text.text())) {fail(BAD_MESSAGE.t());return;}
                        ack=m.optInt("id");line(PEER_PREFIX.t()+text.text());
                    }
                    if (pending==null && !r.isNull("file")) {
                        JSONObject file=r.optJSONObject("file");
                        PeerSeal.Item name=opened(PeerSeal.NAME,file.optString("name"));
                        if (name==null) return;
                        if (!Rules.fileName(name.text())) {fail(BAD_FILE.t());return;}
                        number=name.number;
                        offer(obj("id",file.optString("id"),"name",name.text(),"size",file.optInt("size")-PeerSeal.OVERHEAD));
                    }
                }
                if (room==this) timer.postDelayed(()->post(this::poll),open&&!relay?5000:1500);
            });
        }
        void connected(){
            if (open) return;
            if (port!=0){
                open=true;
                service=new PeerService(host,"udp".equals(mode),host?port:local,(op,id,data)->{
                    String encoded=Base64.encodeToString(data,Base64.NO_WRAP);
                    runOnUiThread(()->post(()->{
                        if ("started".equals(op)) state.setText(host?HOST_ENDPOINT.t()+port:LOCAL_ENDPOINT.t()+local);
                        else if ("error".equals(op)) fail(SERVICE_LOST.t());
                        else channel.send(obj("op",op,"id",id,"data",encoded));
                    }));
                });
                service.start();
                return;
            }
            open=true;chat.setVisibility(View.VISIBLE);
            state.setText(relay?RELAY_ACTIVE.t():DIRECT_ACTIVE.t());
        }
        void send(){
            if (sending || !open) return;
            String s=draft.getText().toString();
            if (!Rules.peerText(s)) {draft.setError(TEXT_REQUIRED.t());return;}
            sending=true;
            if (relay) {
                String message=sealed(PeerSeal.TEXT,seal.next(),s);
                if (message!=null) call(command("send","message",message),r->sent(s));
            }
            else channel.send(obj("op","text","value",s));
        }
        void sent(String s){
            sending=false;
            if (s.equals(draft.getText().toString())) draft.setText("");
            line(SELF_PREFIX.t()+s);
        }
        void choose(boolean read){
            if (picker!=null || (read && (outgoing!=null || reading))) return;
            Intent intent=new Intent(read?Intent.ACTION_OPEN_DOCUMENT:Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
            if (!read) intent.setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE,pending.optString("name"));
            try {
                picker=this;
                startActivityForResult(intent,read?OPEN_FILE:SAVE_FILE);
            } catch (ActivityNotFoundException | SecurityException e) {
                picker=null;notifyUser(NO_PICKER.t());
            }
        }
        void read(Uri uri){
            reading=true;
            sendFile.setText(READING.t());
            worker.execute(()->{
                try {
                    String name;
                    try (Cursor c=getContentResolver().query(uri,new String[]{OpenableColumns.DISPLAY_NAME},null,null,null)) {
                        if (c==null || !c.moveToFirst()) throw new IOException();
                        name=c.getString(0);
                        if (!Rules.fileName(name)) throw new IOException();
                    }
                    ByteArrayOutputStream bytes=new ByteArrayOutputStream();
                    try (InputStream in=getContentResolver().openInputStream(uri)) {
                        if (in==null) throw new IOException();
                        byte[] buf=new byte[16384];int n;
                        while ((n=in.read(buf))!=-1) {
                            if (n<=0 || bytes.size()+n>Rules.FILE_LIMIT) throw new IOException();
                            bytes.write(buf,0,n);
                        }
                    }
                    if (bytes.size()<1) throw new IOException();
                    byte[] data=bytes.toByteArray();
                    runOnUiThread(()->post(()->{
                        reading=false;outgoing=data;outgoingName=name;sendFile.setText(SELECTED.t());
                        selectedFile.setText(name+" · "+I18n.bytesLabel(data.length)+(relay?FILE_PRIVACY.t():""));
                        confirmFile.setVisibility(View.VISIBLE);
                    }));
                } catch(IOException | RuntimeException e) {
                    runOnUiThread(()->post(()->sentFile(CANNOT_READ.t())));
                }
            });
        }
        void sendSelected(){
            if (outgoing==null || confirmFile.getVisibility()!=View.VISIBLE) return;
            confirmFile.setVisibility(View.GONE);
            if (relay) {
                sendFile.setText(UPLOADING.t());
                int next=seal.next();
                String name=sealed(PeerSeal.NAME,next,outgoingName);
                String data=name==null?null:sealed(PeerSeal.FILE,next,outgoing);
                if (data!=null) call(command("upload","name",name,"data",data),
                    r->sentFile(RELAY_PENDING.t()+outgoingName));
            } else {
                sendFile.setText(WAITING.t());
                line(AWAIT_ACCEPT.t()+outgoingName);
                channel.send(obj("op","offer","name",outgoingName,"size",outgoing.length));
            }
        }
        void sentFile(String result){
            selectedFile.setText("");confirmFile.setVisibility(View.GONE);
            reading=false;outgoing=null;outgoingName=null;sendFile.setText(SELECT_FILE.t());line(result);
        }
        void offer(JSONObject file){
            if (pending!=null || !Rules.fileName(file.optString("name")) || file.optInt("size")<1 || file.optInt("size")>Rules.FILE_LIMIT){
                if (!relay) channel.send(obj("op","decline"));
                return;
            }
            pending=file;offset=0;incoming=null;accepting=false;discarding=false;
            receiveHint.setText(RECEIVED_FILE.t()+file.optString("name")+" · "+I18n.bytesLabel(file.optInt("size")));
            accept.setText(ACCEPT.t());decline.setText(DECLINE.t());
            receive.setVisibility(View.VISIBLE);
        }
        void accept(){
            if (pending==null || accepting || discarding) return;
            if (incoming!=null) {choose(false);return;}
            accepting=true;
            accept.setText(RECEIVING.t());
            if (relay) {
                call(command("download","id",pending.optString("id")),f->{
                    PeerSeal.Item file=opened(PeerSeal.FILE,f.optString("data"));
                    if (file==null) return;
                    if (file.number!=number || file.data.length!=pending.optInt("size")) {fail(BAD_FILE.t());return;}
                    incoming=file.data;
                    ready();
                });
            } else {
                incoming=new byte[pending.optInt("size")];
                channel.send(obj("op","accept"));
            }
        }
        void ready(){
            accepting=false;accept.setText(SAVE_AS.t());decline.setText(DISCARD.t());
            choose(false);
        }
        void decline(){
            if (pending==null || accepting || discarding) return;
            if (!relay && incoming==null) channel.send(obj("op","decline"));
            discard();
        }
        void discard(){
            discarding=true;receive.setVisibility(View.GONE);
            incoming=null;
            if (relay) call(command("discard","id",pending.optString("id")),r->pending=null);
            else pending=null;
        }
        void save(Uri uri){
            if (pending==null || incoming==null || accepting || discarding) return;
            accepting=true;
            byte[] bytes=incoming;
            String name=pending.optString("name");
            worker.execute(()->{
                try {
                    // Only a fresh document returned by the system CREATE_DOCUMENT picker.
                    try (OutputStream out=getContentResolver().openOutputStream(uri,"w")) {
                        if (out==null) throw new IOException();
                        out.write(bytes);
                    }
                    runOnUiThread(()->post(()->{accepting=false;line(SAVED.t()+name);discard();}));
                } catch(IOException | RuntimeException e) {
                    runOnUiThread(()->post(()->{accepting=false;line(SAVE_FAILED.t());}));
                }
            });
        }
        void event(JSONObject e){
            String s=e.optString("value");
            if (port!=0 && service!=null) {
                int id=e.optInt("id",-1);
                switch (e.optString("type")) {
                    case "stream": service.ready(id);return;
                    case "drop": service.drop(id);return;
                    case "packet": service.receive(id,Base64.decode(e.optString("data"),Base64.NO_WRAP));return;
                    case "ack": service.ack();return;
                }
            }
            if (port!=0 && !e.optString("type").matches("signal|open")) {fail(SERVICE_ENDED.t());return;}
            switch (e.optString("type")){
                case "signal":
                    String path=sealed(PeerSeal.PATH,seal.next(),e.optString("sdp"));
                    if (path!=null) call(command("signal","sdp",path),r->{});
                    break;
                case "open": connected();break;
                case "message": if (Rules.peerText(s)) line(PEER_PREFIX.t()+s);break;
                case "sent": sent(s);break;
                case "offer": offer(e);break;
                case "declined": sentFile(FILE_DECLINED.t());break;
                case "finished": sentFile(SENT_FILE.t()+outgoingName);break;
                case "next":
                    int start=e.optInt("offset",-1);
                    if (outgoing==null || start<0 || start>=outgoing.length) {fail(BAD_PROGRESS.t());break;}
                    int count=Math.min(16384,outgoing.length-start);
                    sendFile.setText(SENDING.t()+((start+count)*100/outgoing.length)+"%");
                    channel.send(obj("op","chunk","offset",start,"data",Base64.encodeToString(outgoing,start,count,Base64.NO_WRAP)));
                    break;
                case "ready":
                    if (!accepting || incoming==null) {fail(NOT_ACCEPTED.t());break;}
                    channel.send(obj("op","read"));break;
                case "data":
                    try {
                        byte[] raw=Base64.decode(e.optString("data"),Base64.NO_WRAP);
                        if (!accepting || incoming==null || e.optInt("offset",-1)!=offset ||
                            raw.length==0 || raw.length>16384 || raw.length+offset>incoming.length) throw new IllegalArgumentException();
                        System.arraycopy(raw,0,incoming,offset,raw.length);
                        offset+=raw.length;
                        if (offset==incoming.length) ready(); else channel.send(obj("op","read"));
                    } catch (IllegalArgumentException error){fail(INVALID_CHUNK.t());}
                    break;
                default: fail(DIRECT_LOST.t());
            }
        }
    }
}
