package demo;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.net.ssl.SSLContext;

public class Vulnerable {
    public void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(3072);
        Signature sig = Signature.getInstance("SHA256withECDSA");
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        Cipher des = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        SSLContext ctx = SSLContext.getInstance("TLSv1.1");
        KeyPairGenerator kem = KeyPairGenerator.getInstance("ML-KEM-768");
        KeyPairGenerator dsa = KeyPairGenerator.getInstance("ML-DSA-87");
        MessageDigest good = MessageDigest.getInstance("SHA-384");
    }
}
