using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

// Apache запускає цей самий виконуваний файл як CGI для кожного HTTP-запиту.
if (Environment.GetEnvironmentVariable("REQUEST_METHOD") is not null)
{
    CgiHandler.Run();
    return;
}

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

try
{
    var store = new AccountStore(Path.Combine(AppContext.BaseDirectory, "accounts.json"));
    if (store.Find("ADMIN") is null)
    {
        Console.WriteLine("Перший запуск: створення облікового запису ADMIN.");
        store.Add("ADMIN", ConsoleUi.ConfirmPassword("Задайте пароль ADMIN: "), false);
    }

    using var identity = new ServerIdentity(Path.Combine(AppContext.BaseDirectory, "server-identity.key"));
    var monitor = new SecurityMonitor();
    var server = new SessionServer(store, identity, monitor);
    Console.WriteLine($"Відбиток ключа сервера SHA-256: {identity.Fingerprint}");
    Console.WriteLine($"Сервер ЛР №6: http://127.0.0.1:{Protocol.Port}/service.lab6");
    Console.WriteLine($"Ліміт активних сеансів: {SecurityMonitor.ConnectionLimit}.");

    // Довготривалий процес зберігає стан між окремими CGI-викликами.
    while (true)
    {
        using var pipe = new NamedPipeServerStream(PipeProtocol.Name, PipeDirection.InOut,
            1, PipeTransmissionMode.Byte, PipeOptions.CurrentUserOnly);
        pipe.WaitForConnection();
        try
        {
            string id = PipeProtocol.ReadId(pipe);
            byte[] data = PipeProtocol.ReadPacket(pipe);
            Message reply;
            try
            {
                Message request = Protocol.Decode(data);
                reply = server.Handle(id, request);
                Console.WriteLine($"CGI: {request.Command} -> {reply.Command}");
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or JsonException)
            {
                monitor.Report($"CGI: пакет відхилено. {ex.Message}");
                reply = new Message("ERROR", Data: "Некоректний формат пакета.");
            }
            PipeProtocol.WritePacket(pipe, Protocol.Encode(reply));
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException)
        {
            monitor.Report($"CGI: {ex.Message}");
        }
    }
}
catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or CryptographicException
    or InvalidOperationException or JsonException)
{
    Console.WriteLine($"Помилка сервера: {ex.Message}");
}
