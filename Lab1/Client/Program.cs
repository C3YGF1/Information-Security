using System.Net;
using System.Net.Sockets;
using System.Text;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

while (true)
{
    Console.WriteLine("\n1 — замінити квадратні дужки на круглі");
    Console.WriteLine("2 — замінити послідовності пробілів одним пробілом");
    Console.WriteLine("0 — вихід");
    Console.Write("Варіант: ");

    string? selection = Console.ReadLine();
    if (selection is null or "0")
        break;

    if (!byte.TryParse(selection, out byte variant) || variant is not (1 or 2))
    {
        Console.WriteLine("Оберіть варіант 1 або 2.");
        continue;
    }

    Console.WriteLine("1 — ввести текст з клавіатури");
    Console.WriteLine("2 — прочитати текст із файлу");
    Console.Write("Джерело тексту: ");

    string? source = Console.ReadLine();
    if (source is null)
        break;

    try
    {
        string text;
        switch (source)
        {
            case "1":
                Console.Write("Текст: ");
                string? input = Console.ReadLine();
                if (input is null)
                    return;
                text = input;
                break;
            case "2":
                Console.Write("Шлях до вхідного файлу: ");
                string? path = Console.ReadLine();
                if (path is null)
                    return;
                text = File.ReadAllText(path, Encoding.UTF8);
                break;
            default:
                Console.WriteLine("Невідоме джерело.");
                continue;
        }

        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.ReceiveTimeout = 30000;
        socket.SendTimeout = 30000;
        socket.Connect(IPAddress.Loopback, Protocol.Port);

        Protocol.Send(socket, variant, text);
        var (status, result) = Protocol.Receive(socket);

        if (status != 0)
        {
            Console.WriteLine($"Помилка сервера: {result}");
            continue;
        }

        Console.WriteLine("Результат:");
        Console.WriteLine(result);

        Console.Write("Шлях для збереження результату (Enter — не зберігати): ");
        string? outputPath = Console.ReadLine();
        if (outputPath is null)
            break;

        if (!string.IsNullOrWhiteSpace(outputPath))
        {
            File.WriteAllText(outputPath, result, new UTF8Encoding(false));
            Console.WriteLine("Результат збережено.");
        }
    }
    catch (Exception ex) when (ex is SocketException or IOException or InvalidDataException or UnauthorizedAccessException
                                   or ArgumentException or NotSupportedException)
    {
        Console.WriteLine($"Помилка: {ex.Message}");
    }
}
