using System.Security.Authentication;
using System.Security.Cryptography;

public class Vulnerable
{
    public void Run()
    {
        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ecdh = ECDiffieHellman.Create();
        using var md5 = MD5.Create();
        var sha1 = SHA1.HashData(new byte[] { 1 });
        using var des = TripleDES.Create();
        var protocols = SslProtocols.Tls11 | SslProtocols.Tls12;
        using var legacy = new RSACryptoServiceProvider(1024);
        //var dsa = DSA.Create();
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        using var kem2 = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
        var modern = SslProtocols.Tls13 | SslProtocols.Tls12;
        var hash = SHA384.HashData(new byte[] { 1 });
    }
}
