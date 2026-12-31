package link.haha.p2p;

import java.nio.charset.StandardCharsets;

/** The only JNI surface. Never pass logins or cookies. Only proof() gets a password. */
final class NativeMesh {
    private NativeMesh() {}
    static { System.loadLibrary("hahascale_net"); }
    static native long open();
    static native void close(long id);
    private static native byte[] call(long id,byte[] line);
    static native byte[] proof(byte[] password,byte[] salt);
    private static native byte[] run(long id);
    private static native byte[] directory(long id,int link);
    static native boolean feed(long id,int link,byte[] data,int length);
    static native int output(long id,int link,byte[] data);

    private static String text(byte[] value){
        return value==null?null:new String(value,StandardCharsets.UTF_8);
    }
    /** One request and its answer. Null when it was refused or the run has ended. */
    static String ask(long id,Object... fields){
        StringBuilder line=new StringBuilder();
        for(Object field:fields){
            if(line.length()>0)line.append('\t');
            line.append(field);
        }
        return text(call(id,line.toString().getBytes(StandardCharsets.UTF_8)));
    }
    /** Moves packets until the service has something to do. Null ends the connection. */
    static String event(long id){return text(run(id));}
    /** Waits until a directory is due. Null ends the connection. */
    static String due(long id,int link){return text(directory(id,link));}
}
