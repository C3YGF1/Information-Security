using System.Security.Cryptography;
using System.Text;

internal sealed class ServerIdentity : IDisposable
{
    private readonly ECDsa key;
    private readonly object gate = new();

    public string PublicKey { get; }
    public string Fingerprint { get; }

    public ServerIdentity(string path)
    {
        key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (File.Exists(path))
        {
            byte[] data = File.ReadAllBytes(path);
            key.ImportPkcs8PrivateKey(data, out int read);
            if (read != data.Length || key.KeySize != 256)
                throw new CryptographicException("Некоректний ключ сервера.");
        }
        else
        {
            File.WriteAllBytes(path, key.ExportPkcs8PrivateKey());
        }

        PublicKey = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        Fingerprint = FingerprintOf(PublicKey);
    }

    public string Sign(string text)
    {
        lock (gate)
            return Convert.ToBase64String(key.SignData(Encoding.UTF8.GetBytes(text),
                HashAlgorithmName.SHA256));
    }

    public static string FingerprintOf(string publicKey) =>
        Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(publicKey)));

    public static bool Verify(string publicKey, string fingerprint, string text, string proof)
    {
        if (!string.Equals(FingerprintOf(publicKey), fingerprint, StringComparison.OrdinalIgnoreCase))
            return false;
        using var verifier = ECDsa.Create();
        byte[] raw = Convert.FromBase64String(publicKey);
        verifier.ImportSubjectPublicKeyInfo(raw, out int read);
        return read == raw.Length && verifier.KeySize == 256 &&
               verifier.VerifyData(Encoding.UTF8.GetBytes(text),
                   Convert.FromBase64String(proof), HashAlgorithmName.SHA256);
    }

    public static string DiscoveryText(string nonce) => $"Lab5:SERVER:{Protocol.Port}:{nonce}";
    public static string HandshakeText(string clientKey, string serverKey) =>
        $"Lab5:HELLO:{clientKey}:{serverKey}";

    public void Dispose() => key.Dispose();
}
