package link.haha.p2p;

import java.security.GeneralSecurityException;
import java.util.Arrays;

/** Host-only. The fixed example is also in Native/src/pair.rs. */
public final class PeerSealTest {
    private static void check(boolean ok,String what){if(!ok)throw new AssertionError(what);}
    private interface Attempt {void run()throws Exception;}
    private static void rejects(Attempt attempt,String what)throws Exception{
        try{attempt.run();}catch(GeneralSecurityException expected){return;}
        throw new AssertionError(what);
    }
    public static void main(String[] args)throws Exception{
        String hex="000102030405060708090a0b4a6e75e45068f5505641e1ab8f9ee7ca00fad8d72c0e9092e447";
        byte[] example=new byte[hex.length()/2];
        for(int i=0;i<example.length;i++)example[i]=(byte)Integer.parseInt(hex.substring(2*i,2*i+2),16);
        PeerSeal fixed=PeerSeal.join("ABCDEFGHJKLMNPQR");
        check("c3d40ecd0beb".equals(fixed.room),"room");
        PeerSeal.Item item=fixed.open(PeerSeal.TEXT,example);
        check(item.number==7&&"你好".equals(item.text()),"example of the other platforms");
        rejects(()->fixed.open(PeerSeal.TEXT,example),"repeated");

        PeerSeal a=PeerSeal.create(),b=PeerSeal.join(" "+a.grouped().toLowerCase()+" ");
        check(a.grouped().matches("([A-Z2-9]{4}-){3}[A-Z2-9]{4}")&&a.room.equals(b.room),"typed code");
        byte[] data=new byte[Rules.FILE_LIMIT];data[9]=7;
        int number=a.next();
        byte[] name=a.seal(PeerSeal.NAME,number,"a.txt".getBytes("UTF-8")),file=a.seal(PeerSeal.FILE,number,data);
        check(file.length==data.length+PeerSeal.OVERHEAD,"length");
        check(b.open(PeerSeal.NAME,name).number==b.open(PeerSeal.FILE,file).number,"one number");
        check(Arrays.equals(data,b.open(PeerSeal.FILE,file).data),"file");
        rejects(()->a.open(PeerSeal.FILE,file),"returned to the sender");
        rejects(()->b.open(PeerSeal.PATH,file),"other kind");
        rejects(()->PeerSeal.create().open(PeerSeal.FILE,file),"other code");
        file[40]^=1;
        rejects(()->b.open(PeerSeal.FILE,file),"changed");
        rejects(()->b.open(PeerSeal.FILE,new byte[31]),"short");
        for(String bad:new String[]{"","0123456789ab","ABCD-EFGH-JKLM-NPQ0","ABCD-EFGH-JKLM-NPQRS"})
            check(PeerSeal.join(bad)==null,bad);
        System.out.println("Android pairing encryption passed.");
    }
}
