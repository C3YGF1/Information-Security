using System.Security.Cryptography;
using System.Text;

internal static class Crypto
{
    private const int Iterations = 100_000;

    public static string RandomToken() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    public static string NewSalt() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));

    public static byte[] PasswordKey(string password, string salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, Convert.FromBase64String(salt),
            Iterations, HashAlgorithmName.SHA256, 32);

    public static ECDiffieHellman CreateDh() => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

    public static string PublicKey(ECDiffieHellman dh) =>
        Convert.ToBase64String(dh.ExportSubjectPublicKeyInfo());

    public static byte[] SharedKey(ECDiffieHellman dh, string publicKey)
    {
        byte[] encoded = Convert.FromBase64String(publicKey);
        using var peer = ECDiffieHellman.Create();
        peer.ImportSubjectPublicKeyInfo(encoded, out int consumed);
        if (consumed != encoded.Length || peer.KeySize != 256)
            throw new CryptographicException("Некоректний відкритий ключ.");
        return dh.DeriveKeyFromHash(peer.PublicKey, HashAlgorithmName.SHA256);
    }

    // Одноразове підтвердження пароля, прив'язане до DH-сеансу.
    public static string Proof(byte[] passwordKey, byte[] sessionKey, string nonce, string role)
    {
        byte[] challenge = Encoding.UTF8.GetBytes(role + ":" + nonce + ":" +
            Convert.ToBase64String(sessionKey));
        return Convert.ToBase64String(HMACSHA256.HashData(passwordKey, challenge));
    }

    public static bool Verify(string expected, string actual) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected),
            Encoding.UTF8.GetBytes(actual));

    // Нові паролі додатково захищаємо AES-GCM із ключем DH.
    // Усі мережеві повідомлення незалежно від цього мають зсув +7 і CRC16.
    public static string ProtectPassword(string password, byte[] key)
    {
        byte[] plain = Encoding.UTF8.GetBytes(password);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] cipher = new byte[plain.Length];
        byte[] tag = new byte[16];
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, plain, cipher, tag);
        return Convert.ToBase64String(nonce.Concat(tag).Concat(cipher).ToArray());
    }

    public static string OpenPassword(string payload, byte[] key)
    {
        byte[] data = Convert.FromBase64String(payload);
        if (data.Length < 28 || data.Length > 4096)
            throw new CryptographicException("Некоректні дані пароля.");
        byte[] plain = new byte[data.Length - 28];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(data.AsSpan(0, 12), data.AsSpan(28),
            data.AsSpan(12, 16), plain);
        return Encoding.UTF8.GetString(plain);
    }
}
