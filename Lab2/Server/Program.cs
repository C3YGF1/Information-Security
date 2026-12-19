using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

try
{
    // База створюється при першому запуску. Паролі відкритим текстом не зберігаються.
    var store = new AccountStore(Path.Combine(AppContext.BaseDirectory, "accounts.json"));
    if (store.Find("ADMIN") is null)
    {
        Console.WriteLine("Перший запуск: створення облікового запису ADMIN.");
        store.Add("ADMIN", ConsoleUi.ConfirmPassword("Задайте пароль ADMIN: "), false);
    }

    using var tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    var endpoint = new IPEndPoint(IPAddress.Loopback, Protocol.Port);
    tcp.Bind(endpoint);
    tcp.Listen(10);
    udp.Bind(endpoint);

    Console.WriteLine($"Сервер запущено: {endpoint} (TCP і UDP).");
    _ = Task.Run(() => DiscoveryLoop(udp));

    // Кожне TCP-підключення має власний сеанс та ключ.
    while (true)
    {
        Socket client = tcp.Accept();
        client.ReceiveTimeout = 180000;
        client.SendTimeout = 30000;
        _ = Task.Run(() => HandleClient(client, store));
    }
}
catch (Exception ex) when (ex is SocketException or IOException or InvalidOperationException
                               or InvalidDataException or UnauthorizedAccessException or JsonException)
{
    Console.WriteLine($"Помилка сервера: {ex.Message}");
}

static void DiscoveryLoop(Socket socket)
{
    byte[] buffer = new byte[4096];
    while (true)
    {
        try
        {
            EndPoint sender = new IPEndPoint(IPAddress.Any, 0);
            int length = socket.ReceiveFrom(buffer, ref sender);
            Message request = Protocol.Decode(buffer[..length]);
            if (request.Command != "DISCOVER") continue;
            socket.SendTo(Protocol.Encode(new Message("SERVER", Data: "Lab2",
                Nonce: request.Nonce)), sender);
            Console.WriteLine($"UDP: запит пошуку від {sender}.");
        }
        catch (ObjectDisposedException) { return; }
        catch (Exception ex) when (ex is SocketException or InvalidDataException or JsonException)
        {
            Console.WriteLine($"Помилка UDP: {ex.Message}");
        }
    }
}

static void HandleClient(Socket client, AccountStore store)
{
    using (client)
    {
        Console.WriteLine($"TCP: підключення {client.RemoteEndPoint}.");
        try
        {
            using var dh = Crypto.CreateDh();
            Message hello = Protocol.Receive(client);
            if (hello.Command != "HELLO")
                throw new InvalidDataException("Очікувався обмін ключами.");
            byte[] sessionKey = Crypto.SharedKey(dh, hello.Data);
            Protocol.Send(client, new Message("HELLO_OK", Data: Crypto.PublicKey(dh)));

            Account? user = Authenticate(client, store, sessionKey);
            if (user is null) return;
            Console.WriteLine($"Успішний вхід: {user.Name}.");

            while (true)
            {
                Message request = Protocol.Receive(client);
                Account? current = store.Find(user.Name);
                if (current is null || current.Blocked)
                {
                    Protocol.Send(client, new Message("CLOSED", Data: "Обліковий запис заблоковано."));
                    return;
                }
                Message response = Execute(request, current, store, sessionKey);
                Protocol.Send(client, response);
                Console.WriteLine($"{user.Name}: {request.Command} -> {response.Command}");
                if (response.Command == "BYE") return;
            }
        }
        catch (Exception ex) when (ex is SocketException or IOException or InvalidDataException
              or CryptographicException or JsonException or FormatException or ArgumentException
              or UnauthorizedAccessException)
        {
            Console.WriteLine($"Помилка сеансу: {ex.Message}");
        }
        finally
        {
            Console.WriteLine("TCP: сеанс завершено.");
        }
    }
}

static Account? Authenticate(Socket socket, AccountStore store, byte[] sessionKey)
{
    for (int attempt = 1; attempt <= 3; attempt++)
    {
        Message login = Protocol.Receive(socket);
        if (login.Command == "QUIT")
        {
            Protocol.Send(socket, new Message("BYE", Data: "Сеанс завершено."));
            return null;
        }
        if (login.Command != "LOGIN")
            throw new InvalidDataException("Очікувався запит LOGIN.");

        Account? account = store.Find(login.Name);
        string salt = account?.Salt ?? Crypto.NewSalt();
        string nonce = Crypto.RandomToken();
        Protocol.Send(socket, new Message("CHALLENGE", Salt: salt, Nonce: nonce));

        Message proof = Protocol.Receive(socket);
        if (proof.Command != "PROOF")
            throw new InvalidDataException("Очікувалося підтвердження пароля.");

        if (account is not null && !account.Blocked && store.Find(account.Name) == account)
        {
            byte[] hash = Convert.FromBase64String(account.PasswordHash);
            string expected = Crypto.Proof(hash, sessionKey, nonce, "client");
            if (Crypto.Verify(expected, proof.Proof))
            {
                Protocol.Send(socket, new Message("AUTH_OK", Name: account.Name,
                    Data: account.Name == "ADMIN" ? "ADMIN" : "USER",
                    Proof: Crypto.Proof(hash, sessionKey, nonce, "server"),
                    FirstLogin: account.FirstLogin));
                return account;
            }
        }

        Console.WriteLine($"Невдалий вхід: спроба {attempt}/3.");
        Protocol.Send(socket, new Message(attempt == 3 ? "CLOSED" : "AUTH_FAIL",
            Data: attempt == 3 ? "Три невдалі спроби. Сеанс завершено."
                : $"Невірний логін або пароль. Залишилось спроб: {3 - attempt}."));
    }
    return null;
}

static Message Execute(Message request, Account user, AccountStore store, byte[] key)
{
    bool admin = user.Name == "ADMIN";
    if (request.Command == "QUIT")
        return new Message("BYE", Data: "Сеанс завершено.");
    if (request.Command == "HELP")
        return Ok("Автор: Болтівець В.С.\nЛР №2, варіант 1: UDP-пошук, TCP, шифр зсуву +7, CRC16.");
    if (user.FirstLogin && request.Command != "CHANGE_PASSWORD")
        return Error("Під час першого входу необхідно змінити пароль.");

    switch (request.Command)
    {
        case "CHANGE_PASSWORD":
        {
            string password = Crypto.OpenPassword(request.Data, key);
            if (!ConsoleUi.ValidPassword(password))
                return Error("Пароль має містити від 4 до 128 символів.");
            return store.ChangePassword(user.Name, password)
                ? Ok("Пароль змінено.") : Error("Не вдалося змінити пароль.");
        }
        case "ADD_USER" when admin:
        {
            string name = request.Name.Trim();
            if (name.Length is < 1 or > 32 || name.Any(c => !char.IsLetterOrDigit(c) && c != '_' && c != '-'))
                return Error("Допустимі літери, цифри, дефіс і підкреслення (до 32 символів).");
            string password = Crypto.OpenPassword(request.Data, key);
            if (!ConsoleUi.ValidPassword(password))
                return Error("Некоректна довжина пароля.");
            return store.Add(name, password) ? Ok("Користувача додано.")
                : Error("Таке ім'я вже існує.");
        }
        case "BLOCK_USER" when admin:
            return store.Block(request.Name.Trim()) ? Ok("Користувача заблоковано.")
                : Error("Користувача не знайдено, уже заблоковано або це ADMIN.");
        case "RESOURCES" when !admin:
            return Ok("document.txt — захищений навчальний документ.");
        case "GET_DOCUMENT" when !admin:
            return new Message("DOCUMENT", Name: "document.txt",
                Data: "Захист інформації\nЛабораторна робота №2\nДоступ до документа дозволено авторизованому користувачеві.");
        default:
            return Error("Команда невідома або доступ заборонено для цієї ролі.");
    }
}

static Message Ok(string text) => new("OK", Data: text);
static Message Error(string text) => new("ERROR", Data: text);
