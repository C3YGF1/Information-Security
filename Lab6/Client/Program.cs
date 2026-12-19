using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

try
{
    string pinPath = Path.Combine(AppContext.BaseDirectory, "server-pin.txt");
    string fingerprint;
    if (File.Exists(pinPath))
        fingerprint = File.ReadAllText(pinPath).Trim();
    else
    {
        fingerprint = ConsoleUi.ReadLine("Введіть довірений SHA-256 відбиток сервера: ").Trim();
        if (fingerprint.Length != 64 || !fingerprint.All(Uri.IsHexDigit))
            throw new InvalidDataException("Відбиток має містити 64 шістнадцяткові символи.");
    }
    using var transport = new HttpTransport();
    Console.WriteLine("Пошук сервера через HTTP...");
    string nonce = Crypto.RandomToken();
    Message discovery = transport.Exchange(new Message("DISCOVER", Nonce: nonce));
    if (discovery.Command != "SERVER" || discovery.Data != "Lab6" || discovery.Nonce != nonce ||
        !ServerIdentity.Verify(discovery.Salt, fingerprint, ServerIdentity.DiscoveryText(nonce), discovery.Proof))
        throw new CryptographicException("Підпис відповіді пошуку не підтверджено.");
    if (!File.Exists(pinPath)) File.WriteAllText(pinPath, fingerprint);
    Console.WriteLine("Підпис HTTP-відповіді перевірено.");
    Console.WriteLine($"Сервер знайдено: {HttpTransport.Url}");

    using var dh = Crypto.CreateDh();
    string clientKey = Crypto.PublicKey(dh);
    Message hello = transport.Exchange(new Message("HELLO", Data: clientKey));
    if (hello.Command == "CLOSED") { Console.WriteLine(hello.Data); return; }
    if (hello.Command != "HELLO_OK")
        throw new InvalidDataException("Помилка обміну ключами.");
    if (!ServerIdentity.Verify(hello.Salt, fingerprint,
            ServerIdentity.HandshakeText(clientKey, hello.Data), hello.Proof))
        throw new CryptographicException("Підпис ключа ECDH не підтверджено.");
    byte[] sessionKey = Crypto.SharedKey(dh, hello.Data);
    Console.WriteLine("Спільний ключ Діффі — Геллмана (ECDH) отримано.");

    Message? session = Login(transport, sessionKey);
    if (session is null) return;

    Console.WriteLine($"Успішний вхід: {session.Name}. Роль: {session.Data}.");
    var channel = new SecureChannel(sessionKey, server: false);
    Console.WriteLine("Захищений канал AES-GCM активовано.");
    if (session.FirstLogin)
    {
        Console.WriteLine("Перший вхід. Необхідно змінити тимчасовий пароль.");
        while (true)
        {
            string password = ConsoleUi.ConfirmPassword("Новий пароль: ");
            Message response = SecureRequest(transport, channel, new Message("CHANGE_PASSWORD",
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
        if (admin) Console.WriteLine("5 — журнал подій безпеки");
        Console.WriteLine("0 — завершити сеанс");

        string choice = ConsoleUi.ReadLine("Команда: ");
        Message command;
        switch (choice)
        {
            case "0":
                SecureRequest(transport, channel, new Message("QUIT"));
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
            case "5" when admin:
                command = new Message("SECURITY_LOG");
                break;
            case "4":
                command = new Message("HELP");
                break;
            default:
                Console.WriteLine("Невідома команда.");
                continue;
        }

        Message answer = SecureRequest(transport, channel, command);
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
catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or InvalidDataException
      or CryptographicException or FormatException or JsonException or ArgumentException
      or InvalidOperationException or UnauthorizedAccessException)
{
    Console.WriteLine($"Помилка: {ex.Message}");
}

static Message? Login(HttpTransport transport, byte[] sessionKey)
{
    for (int attempt = 0; attempt < 3; attempt++)
    {
        string user = ConsoleUi.ReadLine("Логін (Enter — вихід): ").Trim();
        if (user == "")
        {
            Console.WriteLine(transport.Exchange(new Message("QUIT")).Data);
            return null;
        }
        string password = ConsoleUi.ReadPassword("Пароль: ");
        Message challenge = transport.Exchange(new Message("LOGIN", Name: user));
        if (challenge.Command == "CLOSED") { Console.WriteLine(challenge.Data); return null; }
        if (challenge.Command != "CHALLENGE")
            throw new InvalidDataException("Не отримано запит підтвердження.");

        byte[] passwordKey = Crypto.PasswordKey(password, challenge.Salt);
        Message answer = transport.Exchange(new Message("PROOF",
            Proof: Crypto.Proof(passwordKey, sessionKey, challenge.Nonce, "client")));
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

static Message SecureRequest(HttpTransport transport, SecureChannel channel, Message command)
{
    Message reply = channel.Decrypt(transport.Exchange(channel.Encrypt(command)));
    Console.WriteLine(reply.Data);
    return reply;
}
