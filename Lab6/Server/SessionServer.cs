using System.Security.Cryptography;

internal sealed class SessionServer(AccountStore store, ServerIdentity identity, SecurityMonitor monitor)
{
    private readonly Dictionary<string, Session> sessions = new();

    private sealed class Session(byte[] key)
    {
        public byte[] Key { get; } = key;
        public SecureChannel Channel { get; } = new(key, server: true);
        public string? LoginName { get; set; }
        public string Nonce { get; set; } = "";
        public Account? Candidate { get; set; }
        public string? UserName { get; set; }
        public int Attempts { get; set; }
        public DateTimeOffset LastSeen { get; set; } = DateTimeOffset.UtcNow;
    }

    private void Close(string id)
    {
        if (sessions.Remove(id, out Session? s))
            CryptographicOperations.ZeroMemory(s.Key);
    }

    public Message Handle(string id, Message request)
    {
        foreach (var item in sessions.ToArray())
            if (DateTimeOffset.UtcNow - item.Value.LastSeen > TimeSpan.FromMinutes(3))
                Close(item.Key);

        try
        {
            if (request.Command == "DISCOVER")
            {
                if (request.Nonce.Length is < 1 or > 128 || !monitor.AllowDiscovery())
                    return Closed("Некоректний запит пошуку або перевищено ліміт.");
                return new Message("SERVER", Data: "Lab6", Salt: identity.PublicKey,
                    Nonce: request.Nonce, Proof: identity.Sign(ServerIdentity.DiscoveryText(request.Nonce)));
            }

            if (!sessions.TryGetValue(id, out Session? session))
            {
                if (request.Command != "HELLO")
                    return Closed("Активний сеанс не знайдено.");
                if (sessions.Count >= SecurityMonitor.ConnectionLimit)
                {
                    monitor.Report("HTTP: ліміт активних сеансів.");
                    return Closed("Сервер зайнятий: ліміт сеансів.");
                }

                using var dh = Crypto.CreateDh();
                string serverKey = Crypto.PublicKey(dh);
                sessions.Add(id, new Session(Crypto.SharedKey(dh, request.Data)));
                return new Message("HELLO_OK", Data: serverKey, Salt: identity.PublicKey,
                    Proof: identity.Sign(ServerIdentity.HandshakeText(request.Data, serverKey)));
            }

            session.LastSeen = DateTimeOffset.UtcNow;
            if (session.UserName is not null)
            {
                Message command = session.Channel.Decrypt(request);
                Account? current = store.Find(session.UserName);
                Message answer = current is null || current.Blocked
                    ? Closed("Обліковий запис заблоковано.")
                    : Execute(command, current, store, session.Key, monitor);
                Message encrypted = session.Channel.Encrypt(answer);
                Console.WriteLine($"{session.UserName}: {command.Command} -> {answer.Command}");
                if (answer.Command is "BYE" or "CLOSED") Close(id);
                return encrypted;
            }

            if (request.Command == "QUIT")
            {
                Close(id);
                return new Message("BYE", Data: "Сеанс завершено.");
            }

            if (request.Command == "LOGIN" && session.LoginName is null)
            {
                if (request.Name.Length is < 1 or > 32 ||
                    request.Name.Any(c => !char.IsLetterOrDigit(c) && c != '_' && c != '-'))
                    throw new InvalidDataException("Некоректне ім'я користувача.");
                string? denied = monitor.CheckLogin(request.Name);
                if (denied is not null)
                {
                    monitor.Report($"AUTH {request.Name}: {denied}");
                    Close(id);
                    return Closed(denied);
                }
                session.LoginName = request.Name;
                session.Candidate = store.Find(request.Name);
                session.Nonce = Crypto.RandomToken();
                return new Message("CHALLENGE",
                    Salt: session.Candidate?.Salt ?? Crypto.NewSalt(), Nonce: session.Nonce);
            }

            if (request.Command != "PROOF" || session.LoginName is null)
                throw new InvalidDataException("Некоректна послідовність авторизації.");

            string name = session.LoginName;
            Account? candidate = session.Candidate;
            string nonce = session.Nonce;
            session.LoginName = null;
            session.Candidate = null;
            session.Nonce = "";
            session.Attempts++;
            if (candidate is not null && !candidate.Blocked && store.Find(candidate.Name) == candidate)
            {
                byte[] hash = Convert.FromBase64String(candidate.PasswordHash);
                if (Crypto.Verify(Crypto.Proof(hash, session.Key, nonce, "client"), request.Proof))
                {
                    monitor.ClearFailures(candidate.Name);
                    session.UserName = candidate.Name;
                    Console.WriteLine($"Успішний вхід: {candidate.Name}.");
                    return new Message("AUTH_OK", Name: candidate.Name,
                        Data: candidate.Name == "ADMIN" ? "ADMIN" : "USER",
                        Proof: Crypto.Proof(hash, session.Key, nonce, "server"),
                        FirstLogin: candidate.FirstLogin);
                }
            }

            bool locked = monitor.RecordFailure(name);
            monitor.Report($"AUTH {name}: невдала спроба {session.Attempts}/3.");
            if (locked || session.Attempts >= 3)
            {
                Close(id);
                return Closed("Три невдалі спроби. Сеанс завершено.");
            }
            return new Message("AUTH_FAIL", Data: $"Невірний логін або пароль. Залишилось спроб: {3 - session.Attempts}.");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or CryptographicException or FormatException
            or ArgumentException or System.Text.Json.JsonException or UnauthorizedAccessException)
        {
            monitor.Report($"HTTP: пакет відхилено. {ex.Message}");
            Close(id);
            return Closed("Некоректний запит. Сеанс завершено.");
        }
    }

    private static Message Closed(string text) => new("CLOSED", Data: text);

    private static Message Execute(Message request, Account user, AccountStore store, byte[] key, SecurityMonitor monitor)
    {
        bool admin = user.Name == "ADMIN";
        if (request.Command == "QUIT")
            return new Message("BYE", Data: "Сеанс завершено.");
        if (request.Command == "HELP")
            return Ok("Автор: Болтівець В.С.\nЛР №6, варіант 1: HTTP, CGI, ECDSA, AES-GCM, CRC16.");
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
                    Data: "Захист інформації\nЛабораторна робота №6\nДоступ до документа дозволено авторизованому користувачеві.");
            default:
                return Error("Команда невідома або доступ заборонено для цієї ролі.");
        }
    }

    private static Message Ok(string text) => new("OK", Data: text);
    private static Message Error(string text) => new("ERROR", Data: text);
}
