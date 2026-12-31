package link.haha.p2p;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Encrypts one pairing with a code that the controller never gets. It only knows
 * a hash of the code. The format is that of Native/src/pair.rs. */
final class PeerSeal {
    static final byte TEXT=1,NAME=2,FILE=3,PATH=4;
    static final int OVERHEAD=32;
    private static final String LETTERS="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    static final class Item {
        final int number;
        final byte[] data;
        Item(int number,byte[] data){this.number=number;this.data=data;}
        String text(){return new String(data,StandardCharsets.UTF_8);}
    }
    final String code,room;
    private final SecretKeySpec key;
    private final byte side;
    private final SecureRandom random=new SecureRandom();
    private int sent,text,name;

    private PeerSeal(String code,boolean host)throws GeneralSecurityException{
        this.code=code;side=(byte)(host?1:0);
        StringBuilder id=new StringBuilder();
        for(byte b:Arrays.copyOf(hash("room",code),6))
            id.append(Character.forDigit((b>>4)&15,16)).append(Character.forDigit(b&15,16));
        room=id.toString();
        key=new SecretKeySpec(hash("key",code),"AES");
    }
    private static byte[] hash(String use,String code)throws GeneralSecurityException{
        return MessageDigest.getInstance("SHA-256").digest(
            ("hahascale pair "+use+" v1\n"+code).getBytes(StandardCharsets.UTF_8));
    }
    static PeerSeal create()throws GeneralSecurityException{
        byte[] bytes=new byte[16];
        new SecureRandom().nextBytes(bytes);
        StringBuilder code=new StringBuilder();
        for(byte b:bytes)code.append(LETTERS.charAt(b&31));
        return new PeerSeal(code.toString(),true);
    }
    /** The code as a person typed it, or null. */
    static PeerSeal join(String typed)throws GeneralSecurityException{
        String code=typed.replaceAll("[ -]","").toUpperCase(Locale.ROOT);
        return code.matches("[A-HJ-NP-Z2-9]{16}")?new PeerSeal(code,false):null;
    }
    /** For people: groups of four. */
    String grouped(){return code.replaceAll("(.{4})(?!$)","$1-");}

    /** A name and its file share one number. Everything else gets the next one. */
    int next(){return ++sent;}
    byte[] seal(byte kind,int number,byte[] data)throws GeneralSecurityException{
        byte[] nonce=new byte[12];
        random.nextBytes(nonce);
        Cipher cipher=cipher(Cipher.ENCRYPT_MODE,side,kind,nonce);
        ByteArrayOutputStream out=new ByteArrayOutputStream(data.length+OVERHEAD);
        out.write(nonce,0,12);
        byte[] plain=ByteBuffer.allocate(4+data.length).putInt(number).put(data).array();
        byte[] sealed=cipher.doFinal(plain);
        out.write(sealed,0,sealed.length);
        return out.toByteArray();
    }
    private Cipher cipher(int mode,int from,byte kind,byte[] nonce)throws GeneralSecurityException{
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode,key,new GCMParameterSpec(128,nonce));
        cipher.updateAAD(new byte[]{(byte)from,kind});
        return cipher;
    }
    /** Fails unless the other device made exactly this. */
    Item open(byte kind,byte[] sealed)throws GeneralSecurityException{
        if(sealed.length<OVERHEAD)throw new GeneralSecurityException();
        byte[] plain=cipher(Cipher.DECRYPT_MODE,1-side,kind,Arrays.copyOf(sealed,12))
            .doFinal(sealed,12,sealed.length-12);
        Item item=new Item(ByteBuffer.wrap(plain).getInt(),Arrays.copyOfRange(plain,4,plain.length));
        // The controller must not repeat something old.
        if(kind==TEXT||kind==NAME){
            if(item.number<=(kind==TEXT?text:name))throw new GeneralSecurityException();
            if(kind==TEXT)text=item.number;else name=item.number;
        }
        return item;
    }
}
