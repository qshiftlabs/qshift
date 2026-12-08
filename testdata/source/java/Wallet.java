import com.sparrowwallet.drongo.crypto.ECKey;
import org.web3j.crypto.Keys;
import org.web3j.crypto.Sign;

class Wallet {
    ECKey load(byte[] priv, byte[] pub) {
        ECKey k = ECKey.fromPrivate(priv);
        ECKey p = ECKey.fromPublicOnly(pub);
        return k;
    }

    void eth() throws Exception {
        var pair = Keys.createEcKeyPair();
        var sig = Sign.signPrefixedMessage("hi".getBytes(), pair);
    }
}
