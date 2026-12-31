package link.haha.p2p;

import java.util.*;

/** Settings that were asked for in the user center. This device decides: some need an
 * answer here first, and the server only learns what is in use. */
final class RemoteSettings {
    static final String SHIELDS="shields-up",EXIT="exit-node",PROVIDE="advertise-exit-node",UPDATES="update-check",
        NAMES="accept-dns",ROUTES="accept-routes",SUBNETS="advertise-routes",CONNECTOR="advertise-connector";
    // These open this device to others. The first time is confirmed here.
    private static final List<String> OPENING=Arrays.asList(PROVIDE,SUBNETS,CONNECTOR);
    /** The engine keeps these. Their values are JSON text with one spelling. */
    static final List<String> OFFERS=Arrays.asList(CONNECTOR,"cert","drive","serve");
    /** After an answer that says nothing, for example from a server without this feature. */
    private static final long PAUSE=300000;
    interface Store {
        String read();
        void write(String text);
    }
    private final Store store;
    private final Set<String> agreed=new TreeSet<>();
    /** What the open questions are about. Networks are joined. */
    private final Map<String,String> asked=new TreeMap<>();
    /** Why a request is not in use: waiting, declined or failed. */
    private final Map<String,String> problems=new TreeMap<>();
    private String revision="",said;
    private long quiet;

    RemoteSettings(Store store){
        this.store=store;
        for(String line:store.read().split(";")){
            if(line.equals("agreed"))agreed.add(PROVIDE);
            else if(line.startsWith("agreed="))agreed.add(line.substring(7));
            else if(line.startsWith("asked="))asked.put(SUBNETS,line.substring(6));
            else if(line.startsWith("asked-"))try{
                asked.put(line.substring(6,line.indexOf('=')),java.net.URLDecoder.decode(line.substring(line.indexOf('=')+1),"UTF-8"));
            }catch(java.io.UnsupportedEncodingException impossible){throw new AssertionError(impossible);}
            else if(line.matches("[a-z-]+:(waiting|declined|failed)"))
                problems.put(line.substring(0,line.indexOf(':')),line.substring(line.indexOf(':')+1));
        }
    }
    private void save(){
        StringBuilder text=new StringBuilder();
        for(String name:agreed)text.append(";agreed=").append(name);
        for(Map.Entry<String,String> a:asked.entrySet())try{
            if(a.getKey().equals(SUBNETS))text.append(";asked=").append(a.getValue());
            else text.append(";asked-").append(a.getKey()).append('=').append(java.net.URLEncoder.encode(a.getValue(),"UTF-8"));
        }catch(java.io.UnsupportedEncodingException impossible){throw new AssertionError(impossible);}
        for(Map.Entry<String,String> p:problems.entrySet())text.append(';').append(p.getKey()).append(':').append(p.getValue());
        store.write(text.toString());
    }
    static String join(List<String> list){
        StringBuilder text=new StringBuilder();
        for(String v:list)text.append(text.length()==0?"":",").append(v);
        return text.toString();
    }
    static List<String> networks(String text){return text.isEmpty()?new ArrayList<>():new ArrayList<>(Arrays.asList(text.split(",")));}
    private static boolean on(Object value){
        return value!=null&&!Boolean.FALSE.equals(value)&&!"".equals(value)&&!"[]".equals(value)&&!"\"\"".equals(value)&&!(value instanceof Collection&&((Collection<?>)value).isEmpty());
    }
    synchronized String revision(){return revision;}
    synchronized Map<String,Object> problems(){return new TreeMap<>(problems);}

    /** Whether the server has something to say or does not know this yet.
     * `asked` is the revision in the own row of the list, or empty. */
    synchronized boolean due(String asked,Map<String,Object> used,long now){
        boolean changed=false;
        for(String name:OPENING)if(on(used.get(name)))changed|=agreed.add(name);
        // Done here in the meantime. The engine's settings only change from the user center.
        for(Iterator<String> names=problems.keySet().iterator();names.hasNext();){
            String name=names.next();
            if(!OFFERS.contains(name)&&on(used.get(name))){names.remove();changed=true;}
        }
        if(changed)save();
        return now>=quiet&&(!asked.isEmpty()&&!asked.equals(revision)||!state(used).equals(said));
    }
    private String state(Map<String,Object> used){return revision+new TreeMap<>(used)+problems;}
    synchronized void failed(long now){quiet=now+PAUSE;}
    synchronized void answered(Map<String,Object> used,String next){said=state(used);revision=next;}

    /** Whether to apply it now. Otherwise the next report already says why not.
     * `opens`: it adds something that is asked every time. */
    synchronized boolean take(String name,Object value,Map<String,Object> used,boolean opens){
        if(value.equals(used.get(name)))done(name,null);
        else if(!used.containsKey(name))done(name,"failed");
        else if(opens||OPENING.contains(name)&&on(value)&&!agreed.contains(name)){
            if(name.equals(SUBNETS)){
                List<String> list=new ArrayList<>();
                for(Object v:(Collection<?>)value)list.add(String.valueOf(v));
                asked.put(name,join(list));
            }else if(OFFERS.contains(name))asked.put(name,String.valueOf(value));
            done(name,"waiting");
        }
        else return true;
        return false;
    }
    synchronized void done(String name,String problem){
        if(problem==null)problems.remove(name);else problems.put(name,problem);
        if(!"waiting".equals(problem))asked.remove(name);
        save();
    }
    /** The first setting that needs an answer here, or null. */
    synchronized String waiting(){
        for(Map.Entry<String,String> p:problems.entrySet())if("waiting".equals(p.getValue()))return p.getKey();
        return null;
    }
    /** What it asks for. */
    synchronized Object asked(String name){
        String value=asked.get(name);
        return name.equals(SUBNETS)?networks(value==null?"":value):value==null?Boolean.TRUE:value;
    }
    synchronized void agree(String name){agreed.add(name);save();}
}
