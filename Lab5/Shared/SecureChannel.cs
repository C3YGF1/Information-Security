using System.Buffers.Binary;
using System.Globalization;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

internal sealed class SecureChannel
{
    private readonly Socket socket;
    private readonly byte[] sendKey, receiveKey;
    private ulong sendSequence, receiveSequence;

    public SecureChannel(Socket socket, byte[] sessionKey, bool server)
    {
        this.socket = socket;
        byte[] c2s = HMACSHA256.HashData(sessionKey, Encoding.UTF8.GetBytes("Lab5:client-to-server"));
        byte[] s2c = HMACSHA256.HashData(sessionKey, Encoding.UTF8.GetBytes("Lab5:server-to-client"));
        sendKey = server ? s2c : c2s;
        receiveKey = server ? c2s : s2c;
    }

    private static byte[] Nonce(ulong sequence)
    {
        // Окремі ключі напрямків: лічильник не повторюється в межах ключа.
        byte[] nonce = new byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), sequence);
        return nonce;
    }

    private static byte[] AssociatedData(string sequence) =>
        Encoding.UTF8.GetBytes("Lab5:SECURE:" + sequence);

    public void Send(Message message)
    {
        string sequence = sendSequence.ToString(CultureInfo.InvariantCulture);
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(message);
        byte[] encrypted = new byte[plain.Length];
        byte[] tag = new byte[16];
        using var aes = new AesGcm(sendKey, 16);
        aes.Encrypt(Nonce(sendSequence), plain, encrypted, tag, AssociatedData(sequence));
        Protocol.Send(socket, new Message("SECURE", Name: sequence,
            Data: Convert.ToBase64String(tag.Concat(encrypted).ToArray())));
        sendSequence = checked(sendSequence + 1);
    }

    public Message Receive()
    {
        Message envelope = Protocol.Receive(socket);
        string sequence = receiveSequence.ToString(CultureInfo.InvariantCulture);
        if (envelope.Command != "SECURE" || envelope.Name != sequence)
            throw new InvalidDataException("Незахищений, повторний або позачерговий пакет.");
        byte[] data = Convert.FromBase64String(envelope.Data);
        if (data.Length < 17 || data.Length > Protocol.MaxPacketSize)
            throw new InvalidDataException("Некоректний захищений пакет.");
        byte[] plain = new byte[data.Length - 16];
        using var aes = new AesGcm(receiveKey, 16);
        aes.Decrypt(Nonce(receiveSequence), data.AsSpan(16), data.AsSpan(0, 16), plain,
            AssociatedData(sequence));
        Message message = JsonSerializer.Deserialize<Message>(plain)
            ?? throw new InvalidDataException("Порожнє повідомлення.");
        if (string.IsNullOrEmpty(message.Command) || message.Name is null ||
            message.Data is null || message.Salt is null || message.Nonce is null || message.Proof is null)
            throw new InvalidDataException("Некоректне повідомлення.");
        receiveSequence = checked(receiveSequence + 1);
        return message;
    }
}
