using NBitcoin;
using NBitcoin.Secp256k1;

class Wallet
{
    void Run(byte[] priv, Mnemonic mnemonic)
    {
        var key = new Key();
        var master = mnemonic.DeriveExtKey();
        ECPrivKey.TryCreate(priv, out var ec);
        var sig = key.SignCompact(uint256.One);
        var other = new KeyValuePair<int, int>(1, 2);
    }
}
