using System.Buffers.Binary;
using System.Net.Sockets;
using System.Text;

internal static class Protocol
{
    public const int Port = 9999;
    public const int MaxTextBytes = 16 * 1024 * 1024;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    // Формат повідомлення: код (1 байт), довжина UTF-8 тексту
    // (4 байти, big-endian), текст (зазначена кількість байтів).
    // Запит: код завдання 1 або 2. Відповідь: 0 — успіх, 1 — помилка.
    public static void Send(Socket socket, byte code, string text)
    {
        byte[] data = Utf8.GetBytes(text);
        if (data.Length > MaxTextBytes)
            throw new InvalidDataException("Текст перевищує 16 МіБ.");

        byte[] header = new byte[5];
        header[0] = code;
        BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(1), data.Length);

        SendAll(socket, header);
        SendAll(socket, data);
    }

    public static (byte Code, string Text) Receive(Socket socket)
    {
        byte[] header = new byte[5];
        ReceiveAll(socket, header);

        int length = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(1));
        if (length < 0 || length > MaxTextBytes)
            throw new InvalidDataException("Некоректна довжина повідомлення.");

        byte[] data = new byte[length];
        ReceiveAll(socket, data);

        return (header[0], Utf8.GetString(data));
    }

    private static void SendAll(Socket socket, byte[] data)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            int sent = socket.Send(data, offset, data.Length - offset, SocketFlags.None);
            if (sent == 0)
                throw new IOException("З'єднання закрито під час надсилання.");
            offset += sent;
        }
    }

    private static void ReceiveAll(Socket socket, byte[] data)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            int received = socket.Receive(data, offset, data.Length - offset, SocketFlags.None);
            if (received == 0)
                throw new IOException("З'єднання закрито до отримання всього повідомлення.");
            offset += received;
        }
    }
}
