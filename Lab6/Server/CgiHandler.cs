using System.Globalization;
using System.IO.Pipes;
using System.Text;

internal static class CgiHandler
{
    public static void Run()
    {
        try
        {
            if (Environment.GetEnvironmentVariable("REQUEST_METHOD") != "POST")
            {
                Respond("405 Method Not Allowed", "text/plain; charset=utf-8",
                    Encoding.UTF8.GetBytes("Lab6: POST required."));
                return;
            }

            string id = Environment.GetEnvironmentVariable("HTTP_X_LAB_SESSION") ?? "";
            if (!PipeProtocol.ValidId(id) ||
                !int.TryParse(Environment.GetEnvironmentVariable("CONTENT_LENGTH"),
                    NumberStyles.None, CultureInfo.InvariantCulture, out int size) ||
                size is < 3 or > Protocol.MaxPacketSize)
            {
                Respond("400 Bad Request", "text/plain; charset=utf-8",
                    Encoding.UTF8.GetBytes("Invalid session or content length."));
                return;
            }

            byte[] packet = new byte[size];
            using Stream input = Console.OpenStandardInput();
            input.ReadExactly(packet);
            using var pipe = new NamedPipeClientStream(".", PipeProtocol.Name, PipeDirection.InOut);
            pipe.Connect(3000);
            PipeProtocol.WriteId(pipe, id);
            PipeProtocol.WritePacket(pipe, packet);
            byte[] reply = PipeProtocol.ReadPacket(pipe);
            Respond("200 OK", "application/octet-stream", reply);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or TimeoutException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine(ex.Message);
            Respond("503 Service Unavailable", "text/plain; charset=utf-8",
                Encoding.UTF8.GetBytes("Lab6 server unavailable."));
        }
    }

    private static void Respond(string status, string type, byte[] body)
    {
        using Stream output = Console.OpenStandardOutput();
        byte[] header = Encoding.ASCII.GetBytes(
            $"Status: {status}\r\nContent-Type: {type}\r\nContent-Length: {body.Length}\r\nCache-Control: no-store\r\n\r\n");
        output.Write(header);
        output.Write(body);
        output.Flush();
    }
}
