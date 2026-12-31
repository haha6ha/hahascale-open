package link.haha.p2p;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.KeyPairGeneratorSpec;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.io.IOException;
import java.math.BigInteger;
import java.security.*;
import java.util.Arrays;
import java.util.Calendar;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.security.auth.x500.X500Principal;

/** A single device-local, origin-bound session. Android backup is disabled.
 * Decryption and key generation only happen on the sign-in worker. */
final class SessionVault {
    private static final String PREFS="mesh-login-v1", RECORD="record", RESUME="resume";
    private static final String PROVIDER="AndroidKeyStore", LEGACY="mesh.login.rsa.1", AES="mesh.login.aes.1";
    private final Context app;
    private final SharedPreferences prefs;
    private volatile String owned;

    SessionVault(Context context) {
        app=context.getApplicationContext();
        prefs=app.getSharedPreferences(PREFS,Context.MODE_PRIVATE);
        owned=prefs.getString(RECORD,null);
    }
    boolean present(){return owned!=null;}
    boolean sameLogin(SessionVault other){
        synchronized(SessionVault.class){
            return other!=null&&current()&&owned.equals(other.owned);
        }
    }
    private boolean current(){return owned!=null&&owned.equals(prefs.getString(RECORD,null));}
    boolean reconnect(){return current()&&prefs.getBoolean(RESUME,false);}
    // This is a selection only. Its lifetime cannot exceed the saved sign-in.
    String exitPreference(){
        synchronized(SessionVault.class){
            return current()?prefs.getString("exit-v1",null):null;
        }
    }
    boolean exitPreference(String value){
        synchronized(SessionVault.class){
            if(!current())return value==null;
            SharedPreferences.Editor change=prefs.edit();
            if(value==null)change.remove("exit-v1");
            else change.putString("exit-v1",value);
            change.apply();
            return true;
        }
    }
    void reconnect(boolean desired){
        synchronized(SessionVault.class){
            if(current()){
                SharedPreferences.Editor edit=prefs.edit().putBoolean(RESUME,desired);
                if(!desired)edit.remove("exit-v1");
                edit.apply();
            }
        }
    }
    void clear(){
        synchronized(SessionVault.class){
            if(current())prefs.edit().clear().commit();
            owned=null;
        }
    }
    void save(Transport transport) {
        byte[] record=null;
        try{
            record=transport.sessionRecord();
            KeyStore keys=store();
            boolean modern=Build.VERSION.SDK_INT>=23;
            byte[] encrypted=modern?Api23.seal(record,keys):legacy(record,keys,true);
            String next=(modern?"A":"R")+Base64.encodeToString(encrypted,Base64.NO_WRAP);
            synchronized(SessionVault.class){
                if(owned!=null?!current():prefs.contains(RECORD))return;
                owned=next;
                if(!prefs.edit().clear().putString(RECORD,next).commit())clear();
            }
        }catch(Exception unavailable){clear();}
        finally{if(record!=null)Arrays.fill(record,(byte)0);}
    }
    void restore(Transport transport) throws Exception {
        String saved=owned;
        if(saved==null||saved.length()<2||saved.length()>1024||!current())throw new IOException();
        byte[] encrypted=Base64.decode(saved.substring(1),Base64.NO_WRAP);
        KeyStore keys=store();
        byte[] record;
        if(saved.startsWith("A")&&Build.VERSION.SDK_INT>=23)record=Api23.open(encrypted,keys);
        else if(saved.startsWith("R")&&encrypted.length==256)record=legacy(encrypted,keys,false);
        else throw new IOException();
        try{
            if(!current())throw new IOException();
            transport.restoreRecord(record);
        }finally{Arrays.fill(record,(byte)0);}
    }
    private static KeyStore store() throws Exception {
        KeyStore keys=KeyStore.getInstance(PROVIDER);keys.load(null);return keys;
    }
    // API 21 and 22 support RSA key pairs in AndroidKeyStore but not AES.
    // The fixed-size record is small enough for one RSA operation.
    @SuppressWarnings("deprecation")
    private byte[] legacy(byte[] input,KeyStore keys,boolean seal)throws Exception {
        if(seal&&!keys.containsAlias(LEGACY)){
            Calendar from=Calendar.getInstance(),to=Calendar.getInstance();
            from.add(Calendar.DAY_OF_YEAR,-1);to.add(Calendar.YEAR,25);
            KeyPairGenerator generator=KeyPairGenerator.getInstance("RSA",PROVIDER);
            generator.initialize(new KeyPairGeneratorSpec.Builder(app).setAlias(LEGACY)
                    .setSubject(new X500Principal("CN=Local session")).setKeySize(2048)
                    .setSerialNumber(BigInteger.ONE).setStartDate(from.getTime()).setEndDate(to.getTime()).build());
            generator.generateKeyPair();
        }
        Cipher cipher=Cipher.getInstance("RSA/ECB/PKCS1Padding");
        if(seal)cipher.init(Cipher.ENCRYPT_MODE,keys.getCertificate(LEGACY).getPublicKey());
        else cipher.init(Cipher.DECRYPT_MODE,keys.getKey(LEGACY,null));
        return cipher.doFinal(input);
    }
    private static final class Api23 {
        static byte[] seal(byte[] record,KeyStore keys)throws Exception {
            if(!keys.containsAlias(AES)){
                KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,PROVIDER);
                generator.init(new KeyGenParameterSpec.Builder(AES,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256).build());
                generator.generateKey();
            }
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE,keys.getKey(AES,null));
            byte[] iv=cipher.getIV(),ciphertext=cipher.doFinal(record);
            if(iv.length!=12)throw new IOException();
            byte[] packed=Arrays.copyOf(iv,12+ciphertext.length);
            System.arraycopy(ciphertext,0,packed,12,ciphertext.length);
            return packed;
        }
        static byte[] open(byte[] packed,KeyStore keys)throws Exception {
            if(packed.length<28)throw new IOException();
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE,keys.getKey(AES,null),new GCMParameterSpec(128,packed,0,12));
            return cipher.doFinal(packed,12,packed.length-12);
        }
    }
}
