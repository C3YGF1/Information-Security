using System.Buffers.Binary;
using System.Text;

internal static class PipeProtocol
{
    public const string Name = "InformationSecurityLab6";

    public static bool ValidId(string id) => id.Length == 64 && id.All(Uri.IsHexDigit);

    public static void WriteId(Stream stream, string id)
    {
        if (!ValidId(id)) throw new InvalidDataException("Некоректний ідентифікатор сеансу.");
        stream.Write(Encoding.ASCII.GetBytes(id));
    }

    public static string ReadId(Stream stream)
    {
        byte[] bytes = new byte[64];
        stream.ReadExactly(bytes);
        string id = Encoding.ASCII.GetString(bytes);
        if (!ValidId(id)) throw new InvalidDataException("Некоректний ідентифікатор сеансу.");
        return id;
    }

    public static byte[] ReadPacket(Stream stream)
    {
        byte[] header = new byte[4];
        stream.ReadExactly(header);
        int size = BinaryPrimitives.ReadInt32BigEndian(header);
        if (size is < 3 or > Protocol.MaxPacketSize)
            throw new InvalidDataException("Некоректна довжина пакета.");
        byte[] packet = new byte[size];
        stream.ReadExactly(packet);
        return packet;
    }

    public static void WritePacket(Stream stream, byte[] packet)
    {
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, packet.Length);
        stream.Write(header);
        stream.Write(packet);
        stream.Flush();
    }
}
