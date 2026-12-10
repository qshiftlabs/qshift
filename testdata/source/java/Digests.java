import java.security.MessageDigest;
import com.google.common.hash.Hashing;
import org.apache.commons.codec.digest.DigestUtils;

class Digests {
    MessageDigest a() { return FBUtilities.newMessageDigest("MD5"); }
    long b(byte[] k) { return Hashing.md5().hashBytes(k).asLong(); }
    String c(byte[] k) { return DigestUtils.sha1Hex(k); }
    long d(byte[] k) { return Hashing.sha256().hashBytes(k).asLong(); }
    long e(byte[] k) { return Hashing.murmur3_128().hashBytes(k).asLong(); }
    MessageDigest f() { return FBUtilities.newMessageDigest("SHA-384"); }
}
