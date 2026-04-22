using System.Security.Cryptography;
using System.Text;

namespace SecureFileVault.Services;


public class CryptoService
{
    private readonly byte[] _aesKey;
    private readonly byte[] _hmacKey;

    public CryptoService(IConfiguration config)
    {
        // why: keys must be consistent across restarts → use config/env
        _aesKey = Encoding.UTF8.GetBytes(config["Crypto:AesKey"]);
        _hmacKey = Encoding.UTF8.GetBytes(config["Crypto:HmacKey"]);
    }

    public byte[] Encrypt(byte[] data)
    {
        using var aes = Aes.Create();
        aes.Key = _aesKey;
        aes.GenerateIV();

        using var encryptor = aes.CreateEncryptor();
        var cipher = encryptor.TransformFinalBlock(data, 0, data.Length);

        return aes.IV.Concat(cipher).ToArray();
    }

    public byte[] Decrypt(byte[] data)
    {
        using var aes = Aes.Create();
        aes.Key = _aesKey;

        var iv = data.Take(16).ToArray();
        var cipher = data.Skip(16).ToArray();

        aes.IV = iv;

        using var decryptor = aes.CreateDecryptor();
        return decryptor.TransformFinalBlock(cipher, 0, cipher.Length);
    }

    public byte[] ComputeHmac(byte[] data)
    {
        using var hmac = new HMACSHA256(_hmacKey);
        return hmac.ComputeHash(data);
    }

    public bool VerifyHmac(byte[] expected, byte[] actual)
    {
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }
}
