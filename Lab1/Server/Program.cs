using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

Console.OutputEncoding = Encoding.UTF8;

try
{
    using var server = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    server.Bind(new IPEndPoint(IPAddress.Loopback, Protocol.Port));
    server.Listen(10);

    Console.WriteLine($"Сервер запущено: 127.0.0.1:{Protocol.Port}");

    while (true)
    {
        using Socket client = server.Accept();
        client.ReceiveTimeout = 30000;
        client.SendTimeout = 30000;
        Console.WriteLine($"Підключився клієнт: {client.RemoteEndPoint}");

        try
        {
            var (variant, text) = Protocol.Receive(client);

            string result;
            switch (variant)
            {
                case 1:
                    result = text.Replace('[', '(').Replace(']', ')');
                    break;
                case 2:
                    result = Regex.Replace(text, " +", " ");
                    break;
                default:
                    Protocol.Send(client, 1, "Невідомий номер варіанта.");
                    Console.WriteLine($"Невідомий варіант: {variant}");
                    continue;
            }

            Protocol.Send(client, 0, result);
            Console.WriteLine($"Варіант {variant}: текст оброблено.");
        }
        catch (Exception ex) when (ex is SocketException or IOException or InvalidDataException or DecoderFallbackException)
        {
            Console.WriteLine($"Помилка обробки запиту: {ex.Message}");
            if (ex is InvalidDataException or DecoderFallbackException)
            {
                try { Protocol.Send(client, 1, "Некоректне повідомлення."); }
                catch (Exception sendError) when (sendError is SocketException or IOException)
                {
                    Console.WriteLine($"Не вдалося надіслати відповідь: {sendError.Message}");
                }
            }
        }
        finally
        {
            Console.WriteLine("З'єднання завершено.");
        }
    }
}
catch (SocketException ex)
{
    Console.WriteLine($"Помилка сервера: {ex.Message}");
}
