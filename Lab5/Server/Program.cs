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

    var monitor = new SecurityMonitor();
    using var identity = new ServerIdentity(Path.Combine(AppContext.BaseDirectory, "server-identity.key"));
    Console.WriteLine($"Відбиток ключа сервера SHA-256: {identity.Fingerprint}");
    using var slots = new SemaphoreSlim(SecurityMonitor.ConnectionLimit);
    using var tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    var endpoint = new IPEndPoint(IPAddress.Loopback, Protocol.Port);
    tcp.Bind(endpoint);
    tcp.Listen(10);
    udp.Bind(endpoint);

    Console.WriteLine($"Сервер запущено: {endpoint} (TCP і UDP).");
    _ = Task.Run(() => DiscoveryLoop(udp, identity, monitor));

    Console.WriteLine($"Ліміт активних TCP-сеансів: {SecurityMonitor.ConnectionLimit}.");
    while (true)
    {
        Socket client = tcp.Accept();
        client.SendTimeout = 2000;
        if (!slots.Wait(0))
        {
            monitor.Report($"TCP: ліміт активних сеансів; відхилено {client.RemoteEndPoint}.");
            using (client)
            {
                try { Protocol.Send(client, new Message("CLOSED", Data: "Сервер зайнятий: ліміт сеансів.")); }
                catch (Exception ex) when (ex is SocketException or IOException) { }
            }
            continue;
        }
        client.ReceiveTimeout = 30000;
        _ = Task.Run(() =>
        {
            try { HandleClient(client, store, identity, monitor); }
            finally { slots.Release(); }
        });
    }
}
catch (Exception ex) when (ex is SocketException or IOException or InvalidOperationException
                               or InvalidDataException or UnauthorizedAccessException or JsonException or CryptographicException)
{
    Console.WriteLine($"Помилка сервера: {ex.Message}");
}

static void DiscoveryLoop(Socket socket, ServerIdentity identity, SecurityMonitor monitor)
{
    byte[] buffer = new byte[4096];
    while (true)
    {
        try
        {
            EndPoint sender = new IPEndPoint(IPAddress.Any, 0);
            int length = socket.ReceiveFrom(buffer, ref sender);
            Message request = Protocol.Decode(buffer[..length]);
            if (request.Command != "DISCOVER" || request.Nonce.Length is < 1 or > 128)
            {
                monitor.Report("UDP: некоректний запит пошуку.");
                continue;
            }
            if (!monitor.AllowDiscovery())
            {
                monitor.Report("UDP: перевищено частоту запитів пошуку.");
                continue;
            }
            socket.SendTo(Protocol.Encode(new Message("SERVER", Data: "Lab5",
                Salt: identity.PublicKey, Nonce: request.Nonce,
                Proof: identity.Sign(ServerIdentity.DiscoveryText(request.Nonce)))), sender);
            Console.WriteLine($"UDP: запит пошуку від {sender}.");
        }
        catch (ObjectDisposedException) { return; }
        catch (Exception ex) when (ex is SocketException or InvalidDataException or JsonException)
        {
            monitor.Report($"UDP: пакет відхилено. {ex.Message}");
        }
    }
}

static void HandleClient(Socket client, AccountStore store, ServerIdentity identity, SecurityMonitor monitor)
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
            string serverKey = Crypto.PublicKey(dh);
            Protocol.Send(client, new Message("HELLO_OK", Data: serverKey,
                Salt: identity.PublicKey, Proof: identity.Sign(ServerIdentity.HandshakeText(hello.Data, serverKey))));

            Account? user = Authenticate(client, store, sessionKey, monitor);
            if (user is null) return;
            Console.WriteLine($"Успішний вхід: {user.Name}.");
            client.ReceiveTimeout = 180000;
            client.SendTimeout = 30000;
            var channel = new SecureChannel(client, sessionKey, server: true);

            while (true)
            {
                Message request = channel.Receive();
                Account? current = store.Find(user.Name);
                if (current is null || current.Blocked)
                {
                    channel.Send(new Message("CLOSED", Data: "Обліковий запис заблоковано."));
                    return;
                }
                Message response = Execute(request, current, store, sessionKey, monitor);
                channel.Send(response);
                Console.WriteLine($"{user.Name}: {request.Command} -> {response.Command}");
                if (response.Command == "BYE") return;
            }
        }
        catch (Exception ex) when (ex is SocketException or IOException or InvalidDataException
              or CryptographicException or JsonException or FormatException or ArgumentException
              or UnauthorizedAccessException)
        {
            monitor.Report($"TCP: сеанс перервано. {ex.Message}");
        }
        finally
        {
            Console.WriteLine("TCP: сеанс завершено.");
        }
    }
}

static Account? Authenticate(Socket socket, AccountStore store, byte[] sessionKey, SecurityMonitor monitor)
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

        if (login.Name.Length is < 1 or > 32 || login.Name.Any(c => !char.IsLetterOrDigit(c) && c != '_' && c != '-'))
            throw new InvalidDataException("Некоректне ім'я користувача.");
        string? denied = monitor.CheckLogin(login.Name);
        if (denied is not null)
        {
            monitor.Report($"AUTH {login.Name}: {denied}");
            Protocol.Send(socket, new Message("CLOSED", Data: denied));
            return null;
        }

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
                monitor.ClearFailures(account.Name);
                Protocol.Send(socket, new Message("AUTH_OK", Name: account.Name,
                    Data: account.Name == "ADMIN" ? "ADMIN" : "USER",
                    Proof: Crypto.Proof(hash, sessionKey, nonce, "server"),
                    FirstLogin: account.FirstLogin));
                return account;
            }
        }

        bool locked = monitor.RecordFailure(login.Name);
        monitor.Report($"AUTH {login.Name}: невдала спроба {attempt}/3 у сеансі.");
        if (locked)
            monitor.Report($"AUTH {login.Name}: тимчасове обмеження входу.");
        bool close = locked || attempt == 3;
        Protocol.Send(socket, new Message(close ? "CLOSED" : "AUTH_FAIL",
            Data: locked ? "Три невдалі спроби за 30 с. Вхід тимчасово обмежено."
                : close ? "Три невдалі спроби. Сеанс завершено."
                : $"Невірний логін або пароль. Залишилось спроб: {3 - attempt}."));
        if (close) return null;
    }
    return null;
}

static Message Execute(Message request, Account user, AccountStore store, byte[] key, SecurityMonitor monitor)
{
    bool admin = user.Name == "ADMIN";
    if (request.Command == "QUIT")
        return new Message("BYE", Data: "Сеанс завершено.");
    if (request.Command == "HELP")
        return Ok("Автор: Болтівець В.С.\nЛР №5, варіант 1: захист авторизації, ECDSA, AES-GCM, CRC16.");
    if (user.FirstLogin && request.Command != "CHANGE_PASSWORD")
        return Error("Під час першого входу необхідно змінити пароль.");

    switch (request.Command)
    {
        case "SECURITY_LOG" when admin:
            return Ok(monitor.Journal());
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
                Data: "Захист інформації\nЛабораторна робота №5\nДоступ до документа дозволено авторизованому користувачеві.");
        default:
            return Error("Команда невідома або доступ заборонено для цієї ролі.");
    }
}

static Message Ok(string text) => new("OK", Data: text);
static Message Error(string text) => new("ERROR", Data: text);
