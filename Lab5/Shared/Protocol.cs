using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

internal record Message(string Command, string Name = "", string Data = "",
    string Salt = "", string Nonce = "", string Proof = "", bool FirstLogin = false);

internal static class Protocol
{
    public const int Port = 7700;
    public const int MaxPacketSize = 1024 * 1024;

    // CRC16/CCITT-FALSE: 0x1021, початкове значення 0xFFFF.
    public static ushort Crc16(ReadOnlySpan<byte> data)
    {
        ushort crc = 0xFFFF;
        foreach (byte value in data)
        {
            crc ^= (ushort)(value << 8);
            for (int bit = 0; bit < 8; bit++)
                crc = (ushort)((crc & 0x8000) != 0
                    ? (crc << 1) ^ 0x1021
                    : crc << 1);
        }
        return crc;
    }

    // JSON (UTF-8) + CRC16 (2 байти), після чого зсув кожного байта на 7.
    public static byte[] Encode(Message message)
    {
        byte[] text = JsonSerializer.SerializeToUtf8Bytes(message);
        if (text.Length > MaxPacketSize - 2)
            throw new InvalidDataException("Пакет надто великий.");

        byte[] packet = new byte[text.Length + 2];
        text.CopyTo(packet, 0);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(text.Length), Crc16(text));
        for (int i = 0; i < packet.Length; i++)
            packet[i] = unchecked((byte)(packet[i] + 7));
        return packet;
    }

    public static Message Decode(byte[] packet)
    {
        if (packet.Length < 3 || packet.Length > MaxPacketSize)
            throw new InvalidDataException("Некоректний розмір пакета.");

        byte[] data = new byte[packet.Length];
        for (int i = 0; i < packet.Length; i++)
            data[i] = unchecked((byte)(packet[i] - 7));

        int textLength = data.Length - 2;
        ushort receivedCrc = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(textLength));
        if (Crc16(data.AsSpan(0, textLength)) != receivedCrc)
            throw new InvalidDataException("Помилка CRC16.");

        Message? message = JsonSerializer.Deserialize<Message>(data.AsSpan(0, textLength));
        if (message is null || string.IsNullOrEmpty(message.Command) ||
            message.Name is null || message.Data is null || message.Salt is null ||
            message.Nonce is null || message.Proof is null)
            throw new InvalidDataException("Некоректне повідомлення.");
        return message;
    }

    // TCP: 4 байти довжини (big-endian) + закодований пакет.
    public static void Send(Socket socket, Message message)
    {
        byte[] packet = Encode(message);
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, packet.Length);
        SendAll(socket, header);
        SendAll(socket, packet);
    }

    public static Message Receive(Socket socket)
    {
        byte[] header = new byte[4];
        ReceiveAll(socket, header);
        int length = BinaryPrimitives.ReadInt32BigEndian(header);
        if (length < 3 || length > MaxPacketSize)
            throw new InvalidDataException("Некоректна довжина пакета.");
        byte[] packet = new byte[length];
        ReceiveAll(socket, packet);
        return Decode(packet);
    }

    private static void SendAll(Socket socket, byte[] data)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            int sent = socket.Send(data, offset, data.Length - offset, SocketFlags.None);
            if (sent == 0) throw new IOException("З'єднання закрито.");
            offset += sent;
        }
    }

    private static void ReceiveAll(Socket socket, byte[] data)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            int received = socket.Receive(data, offset, data.Length - offset, SocketFlags.None);
            if (received == 0) throw new IOException("З'єднання закрито.");
            offset += received;
        }
    }

    public static IPEndPoint Discover(string fingerprint)
    {
        using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        udp.ReceiveTimeout = 3000;
        string nonce = Crypto.RandomToken();
        // Локальна мережа для навчального запуску на одному ПК.
        udp.SendTo(Encode(new Message("DISCOVER", Nonce: nonce)),
            new IPEndPoint(IPAddress.Loopback, Port));

        EndPoint sender = new IPEndPoint(IPAddress.Any, 0);
        byte[] buffer = new byte[4096];
        int length = udp.ReceiveFrom(buffer, ref sender);
        Message answer = Decode(buffer[..length]);
        if (answer.Command != "SERVER" || answer.Nonce != nonce ||
            sender is not IPEndPoint endpoint || !IPAddress.IsLoopback(endpoint.Address) || endpoint.Port != Port)
            throw new InvalidDataException("Некоректна відповідь пошуку сервера.");
        if (answer.Data != "Lab5" || !ServerIdentity.Verify(answer.Salt, fingerprint,
                ServerIdentity.DiscoveryText(nonce), answer.Proof))
            throw new InvalidDataException("Підпис UDP-відповіді не підтверджено. Можлива підміна сервера.");
        return new IPEndPoint(endpoint.Address, Port);
    }
}
