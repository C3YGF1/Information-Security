using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

try
{
    Console.WriteLine("Пошук сервера через UDP...");
    IPEndPoint endpoint = Protocol.Discover();
    Console.WriteLine($"Сервер знайдено: {endpoint}");

    using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    socket.ReceiveTimeout = 30000;
    socket.SendTimeout = 30000;
    socket.Connect(endpoint);

    using var dh = Crypto.CreateDh();
    Protocol.Send(socket, new Message("HELLO", Data: Crypto.PublicKey(dh)));
    Message hello = Protocol.Receive(socket);
    if (hello.Command != "HELLO_OK")
        throw new InvalidDataException("Помилка обміну ключами.");
    byte[] sessionKey = Crypto.SharedKey(dh, hello.Data);
    Console.WriteLine("Спільний ключ Діффі — Геллмана (ECDH) отримано.");

    Message? session = Login(socket, sessionKey);
    if (session is null) return;

    Console.WriteLine($"Успішний вхід: {session.Name}. Роль: {session.Data}.");
    if (session.FirstLogin)
    {
        Console.WriteLine("Перший вхід. Необхідно змінити тимчасовий пароль.");
        while (true)
        {
            string password = ConsoleUi.ConfirmPassword("Новий пароль: ");
            Message response = Request(socket, new Message("CHANGE_PASSWORD",
                Data: Crypto.ProtectPassword(password, sessionKey)));
            if (response.Command == "CLOSED") return;
            if (response.Command == "OK") break;
        }
    }

    bool admin = session.Data == "ADMIN";
    while (true)
    {
        Console.WriteLine("\n1 — змінити пароль");
        if (admin)
        {
            Console.WriteLine("2 — додати користувача");
            Console.WriteLine("3 — заблокувати користувача");
        }
        else
        {
            Console.WriteLine("2 — отримати документ");
            Console.WriteLine("3 — список документів");
        }
        Console.WriteLine("4 — довідка");
        Console.WriteLine("0 — завершити сеанс");

        string choice = ConsoleUi.ReadLine("Команда: ");
        Message command;
        switch (choice)
        {
            case "0":
                Request(socket, new Message("QUIT"));
                return;
            case "1":
                command = new Message("CHANGE_PASSWORD", Data: Crypto.ProtectPassword(
                    ConsoleUi.ConfirmPassword("Новий пароль: "), sessionKey));
                break;
            case "2" when admin:
                string name = ConsoleUi.ReadLine("Ім'я нового користувача: ");
                string initialPassword = ConsoleUi.ConfirmPassword("Тимчасовий пароль: ");
                command = new Message("ADD_USER", Name: name,
                    Data: Crypto.ProtectPassword(initialPassword, sessionKey));
                break;
            case "3" when admin:
                command = new Message("BLOCK_USER", Name: ConsoleUi.ReadLine("Ім'я користувача: "));
                break;
            case "2":
                command = new Message("GET_DOCUMENT");
                break;
            case "3":
                command = new Message("RESOURCES");
                break;
            case "4":
                command = new Message("HELP");
                break;
            default:
                Console.WriteLine("Невідома команда.");
                continue;
        }

        Message answer = Request(socket, command);
        if (answer.Command == "CLOSED") return;
        if (answer.Command == "DOCUMENT")
        {
            string path = ConsoleUi.ReadLine("Шлях збереження документа (Enter — пропустити): ");
            if (!string.IsNullOrWhiteSpace(path))
            {
                try
                {
                    File.WriteAllText(path, answer.Data, new UTF8Encoding(false));
                    Console.WriteLine("Документ збережено.");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
                {
                    Console.WriteLine($"Помилка запису: {ex.Message}");
                }
            }
        }
    }
}
catch (Exception ex) when (ex is SocketException or IOException or InvalidDataException
      or CryptographicException or FormatException or JsonException or ArgumentException
      or InvalidOperationException or UnauthorizedAccessException)
{
    Console.WriteLine($"Помилка: {ex.Message}");
}

static Message? Login(Socket socket, byte[] sessionKey)
{
    for (int attempt = 0; attempt < 3; attempt++)
    {
        string user = ConsoleUi.ReadLine("Логін (Enter — вихід): ").Trim();
        if (user == "")
        {
            Request(socket, new Message("QUIT"));
            return null;
        }
        string password = ConsoleUi.ReadPassword("Пароль: ");
        Protocol.Send(socket, new Message("LOGIN", Name: user));
        Message challenge = Protocol.Receive(socket);
        if (challenge.Command != "CHALLENGE")
            throw new InvalidDataException("Не отримано запит підтвердження.");

        byte[] passwordKey = Crypto.PasswordKey(password, challenge.Salt);
        Protocol.Send(socket, new Message("PROOF",
            Proof: Crypto.Proof(passwordKey, sessionKey, challenge.Nonce, "client")));
        Message answer = Protocol.Receive(socket);
        if (answer.Command == "AUTH_OK")
        {
            if (!Crypto.Verify(Crypto.Proof(passwordKey, sessionKey, challenge.Nonce, "server"),
                    answer.Proof))
                throw new CryptographicException("Сервер не підтвердив свою автентичність.");
            return answer;
        }
        Console.WriteLine(answer.Data);
        if (answer.Command == "CLOSED") return null;
        if (answer.Command != "AUTH_FAIL")
            throw new InvalidDataException("Некоректна відповідь авторизації.");
    }
    return null;
}

static Message Request(Socket socket, Message command)
{
    Protocol.Send(socket, command);
    Message reply = Protocol.Receive(socket);
    Console.WriteLine(reply.Data);
    return reply;
}
