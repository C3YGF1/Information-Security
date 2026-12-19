using System.Buffers.Binary;
using System.Text.Json;

internal record Message(string Command, string Name = "", string Data = "",
    string Salt = "", string Nonce = "", string Proof = "", bool FirstLogin = false);

internal static class Protocol
{
    public const int Port = 80;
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

}
