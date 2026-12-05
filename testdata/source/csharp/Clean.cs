using System.Security.Cryptography;

public class Clean
{
    public byte[] Hash(byte[] data)
    {
        using var aes = new AesGcm(new byte[32], 16);
        return SHA512.HashData(data);
    }
}
