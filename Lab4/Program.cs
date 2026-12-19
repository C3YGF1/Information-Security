using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

internal static class Program
{
    // Навчальні тести дозволено проводити лише на локальній ЛР №2.
    private static readonly IPEndPoint Target = new(IPAddress.Loopback, Protocol.Port);
    private const string TestUser = "lab4test1";

    private static void Main()
    {
        Console.InputEncoding = Encoding.UTF8;
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine($"ЛР №4. Локальний стенд: {Target}");

        while (true)
        {
            Console.WriteLine("\n1 — формування пакетів та перевірка CRC16");
            Console.WriteLine("2 — імітація перебору тестового пароля");
            Console.WriteLine("3 — повторні запити авторизації (імітація DoS)");
            Console.WriteLine("4 — обмежений тест надлишкових TCP-з'єднань");
            Console.WriteLine("5 — підміна UDP-відповіді: неправильний nonce");
            Console.WriteLine("6 — підміна UDP-відповіді: правильний nonce");
            Console.WriteLine("0 — вихід");
            Console.Write("Команда: ");

            string? choice = Console.ReadLine();
            if (choice is null or "0") return;

            try
            {
                switch (choice)
                {
                    case "1": PacketTest(); break;
                    case "2": PasswordTest(); break;
                    case "3": RepeatedRequests(); break;
                    case "4": ConnectionTest(); break;
                    case "5": FakeDiscovery(false); break;
                    case "6": FakeDiscovery(true); break;
                    default: Console.WriteLine("Оберіть команду від 0 до 6."); break;
                }
            }
            catch (Exception ex) when (ex is SocketException or IOException
                or InvalidDataException or CryptographicException or JsonException
                or FormatException or ArgumentException or OperationCanceledException)
            {
                Console.WriteLine($"Помилка тесту: {ex.Message}");
            }
        }
    }

    private static Socket Connect()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.ReceiveTimeout = 3000;
        socket.SendTimeout = 3000;
        try
        {
            using var timeout = new CancellationTokenSource(2000);
            socket.ConnectAsync(Target, timeout.Token).AsTask().GetAwaiter().GetResult();
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static byte[] ExchangeKeys(Socket socket)
    {
        using var dh = Crypto.CreateDh();
        Protocol.Send(socket, new Message("HELLO", Data: Crypto.PublicKey(dh)));
        Message hello = Protocol.Receive(socket);
        if (hello.Command != "HELLO_OK")
            throw new InvalidDataException("Сервер не підтвердив обмін ключами.");
        return Crypto.SharedKey(dh, hello.Data);
    }

    private static Message Request(Socket socket, Message message)
    {
        Protocol.Send(socket, message);
        return Protocol.Receive(socket);
    }

    private static void PacketTest()
    {
        // Приклад створення пакета за структурою, дослідженою у ЛР №3.
        string nonce = Crypto.RandomToken();
        byte[] valid = Protocol.Encode(new Message("DISCOVER", Nonce: nonce));
        Console.WriteLine($"DISCOVER: {valid.Length} байтів.");
        Console.WriteLine($"HEX: {Convert.ToHexString(valid)}");

        using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        udp.ReceiveTimeout = 1500;
        udp.SendTo(valid, Target);
        EndPoint sender = new IPEndPoint(IPAddress.Any, 0);
        byte[] buffer = new byte[4096];
        int length = udp.ReceiveFrom(buffer, ref sender);
        Message response = Protocol.Decode(buffer[..length]);
        Console.WriteLine($"Коректний пакет: {response.Command}, nonce збігається: {response.Nonce == nonce}.");

        // Одна навмисна зміна байта без перерахунку CRC16.
        byte[] damaged = (byte[])valid.Clone();
        damaged[0] ^= 1;
        udp.SendTo(damaged, Target);
        try
        {
            length = udp.ReceiveFrom(buffer, ref sender);
            Console.WriteLine($"Пошкоджений пакет: отримано відповідь ({length} байтів).");
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut ||
                                         ex.SocketErrorCode == SocketError.WouldBlock)
        {
            Console.WriteLine("Пошкоджений пакет: відповіді немає.");
        }
    }

    private static void PasswordTest()
    {
        // Три фіксовані демонстраційні значення лише для спеціального акаунта.
        // Останнє — заздалегідь відомий навчальний пароль, не пошук чужого пароля.
        string[] candidates = ["DemoWrong1!", "DemoWrong2!", "lab4test"];
        using var socket = Connect();
        byte[] sessionKey = ExchangeKeys(socket);

        for (int i = 0; i < candidates.Length; i++)
        {
            Message challenge = Request(socket, new Message("LOGIN", Name: TestUser));
            if (challenge.Command != "CHALLENGE")
                throw new InvalidDataException("Очікувався CHALLENGE.");

            byte[] passwordKey = Crypto.PasswordKey(candidates[i], challenge.Salt);
            Message answer = Request(socket, new Message("PROOF",
                Proof: Crypto.Proof(passwordKey, sessionKey, challenge.Nonce, "client")));
            Console.WriteLine($"Спроба {i + 1}/3: {answer.Command}");

            if (answer.Command == "AUTH_OK")
            {
                if (!Crypto.Verify(Crypto.Proof(passwordKey, sessionKey, challenge.Nonce, "server"),
                    answer.Proof))
                    throw new CryptographicException("Сервер не підтвердив автентичність.");
                Console.WriteLine("Відомий тестовий пароль підтверджено. Сеанс завершується.");
                Console.WriteLine($"QUIT: {Request(socket, new Message("QUIT")).Command}");
                return;
            }

            if (answer.Command == "CLOSED") return;
            if (answer.Command != "AUTH_FAIL")
                throw new InvalidDataException("Неочікувана відповідь сервера.");
        }
    }

    private static void RepeatedRequests()
    {
        // Два цикли по трьох відомих навчальних іменах, без пошуку паролів.
        // Навмисно неправильне підтвердження, пауза й негайне завершення сеансу.
        string[] users = ["ADMIN", "student", "student2"];
        int replies = 0;
        var watch = Stopwatch.StartNew();

        for (int round = 1; round <= 2; round++)
        {
            foreach (string user in users)
            {
                using var socket = Connect();
                ExchangeKeys(socket);
                Message challenge = Request(socket, new Message("LOGIN", Name: user));
                if (challenge.Command != "CHALLENGE")
                    throw new InvalidDataException("Очікувався CHALLENGE.");
                Message answer = Request(socket, new Message("PROOF", Proof: "DEMO_INVALID_PROOF"));
                Console.WriteLine($"Цикл {round}, {user}: {answer.Command}");
                replies++;
                if (answer.Command == "AUTH_FAIL")
                    Request(socket, new Message("QUIT"));
                Thread.Sleep(250);
            }
        }

        Console.WriteLine($"Отримано {replies}/6 відповідей за {watch.Elapsed.TotalSeconds:F2} с.");
        Console.WriteLine("Тест обмежено шістьма запитами; фактичне перевантаження не створюється.");
    }

    private static void ConnectionTest()
    {
        // Обмежена перевірка одночасних з'єднань: не більше 12, до 2 секунд утримання.
        const int count = 12;
        var sockets = new List<Socket>();
        try
        {
            for (int i = 1; i <= count; i++)
            {
                try
                {
                    sockets.Add(Connect());
                    Console.WriteLine($"З'єднання {i}: встановлено.");
                }
                catch (Exception ex) when (ex is SocketException or OperationCanceledException)
                {
                    Console.WriteLine($"З'єднання {i}: відхилено або тайм-аут.");
                    break;
                }
            }

            Console.WriteLine($"Одночасно відкрито: {sockets.Count}/{count}.");
            Thread.Sleep(2000);
        }
        finally
        {
            foreach (Socket socket in sockets) socket.Dispose();
        }

        Console.WriteLine("Усі тестові з'єднання закрито.");
        Console.WriteLine("Це перевірка обмеження сеансів, а не підтвердження переповнення пам'яті.");
    }

    private static void FakeDiscovery(bool correctNonce)
    {
        // Справжній сервер має бути вимкнено. Імітатор не пересилає трафік,
        // не запитує облікові дані та обробляє лише одне локальне підключення.
        using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        udp.ExclusiveAddressUse = true;
        udp.ReceiveTimeout = 45000;
        udp.Bind(Target);

        using var tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        if (correctNonce)
        {
            tcp.ExclusiveAddressUse = true;
            tcp.Bind(Target);
            tcp.Listen(1);
        }

        Console.WriteLine($"Імітатор готовий: {Target}. Очікування одного UDP-запиту (45 с).");
        Console.WriteLine("Запустіть звичайний Client з ЛР №2.");

        EndPoint sender = new IPEndPoint(IPAddress.Any, 0);
        byte[] buffer = new byte[4096];
        int length = udp.ReceiveFrom(buffer, ref sender);
        Message request = Protocol.Decode(buffer[..length]);
        if (request.Command != "DISCOVER")
            throw new InvalidDataException("Очікувався DISCOVER.");

        string nonce = correctNonce ? request.Nonce : Crypto.RandomToken();
        byte[] response = Protocol.Encode(new Message("SERVER", Data: "Lab4-demo", Nonce: nonce));
        udp.SendTo(response, sender);
        Console.WriteLine($"Підмінена відповідь SERVER надіслана. Nonce збігається: {correctNonce}.");

        if (!correctNonce) return;

        if (!tcp.Poll(15_000_000, SelectMode.SelectRead))
        {
            Console.WriteLine("TCP-підключення не отримано.");
            return;
        }

        using Socket peer = tcp.Accept();
        peer.ReceiveTimeout = 3000;
        peer.SendTimeout = 3000;
        Message hello = Protocol.Receive(peer);
        Console.WriteLine($"Клієнт підключився до імітатора: {hello.Command}.");
        Protocol.Send(peer, new Message("DEMO_REJECT", Data: "Тест підміни сервера завершено."));
        Console.WriteLine("Обмін ключами зупинено до введення облікових даних.");
    }
}
