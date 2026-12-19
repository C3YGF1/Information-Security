internal sealed class SecurityMonitor
{
    public const int ConnectionLimit = 4;
    private const int LoginLimit = 4;
    private const int FailureLimit = 3;
    private static readonly TimeSpan LoginWindow = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan LockWindow = TimeSpan.FromSeconds(30);
    private readonly object gate = new();
    private readonly Queue<DateTimeOffset> loginTimes = new();
    private readonly Queue<DateTimeOffset> discoveryTimes = new();
    private readonly Dictionary<string, Queue<DateTimeOffset>> failures =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<string> events = new();

    public void Report(string text)
    {
        string line = $"[{DateTime.Now:HH:mm:ss}] {text}";
        lock (gate)
        {
            events.Enqueue(line);
            while (events.Count > 32) events.Dequeue();
            Console.WriteLine("[SECURITY] " + line);
        }
    }

    public string Journal()
    {
        lock (gate)
            return events.Count == 0 ? "Подій безпеки немає." : string.Join("\n", events);
    }

    public bool AllowDiscovery()
    {
        lock (gate)
            return Allow(discoveryTimes, 10, LoginWindow);
    }

    public string? CheckLogin(string name)
    {
        lock (gate)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            foreach (string key in failures.Keys.ToArray())
            {
                Trim(failures[key], now, LockWindow);
                if (failures[key].Count == 0) failures.Remove(key);
            }
            if (!Allow(loginTimes, LoginLimit, LoginWindow))
                return "Обмеження частоти авторизації (4 запити за 5 с).";
            if (failures.TryGetValue(name, out var history) && history.Count >= FailureLimit)
                return "Тимчасове обмеження входу (3 невдалі спроби за 30 с).";
            return null;
        }
    }

    public bool RecordFailure(string name)
    {
        lock (gate)
        {
            if (!failures.TryGetValue(name, out var history))
            {
                history = new Queue<DateTimeOffset>();
                failures[name] = history;
            }
            DateTimeOffset now = DateTimeOffset.UtcNow;
            Trim(history, now, LockWindow);
            history.Enqueue(now);
            return history.Count >= FailureLimit;
        }
    }

    public void ClearFailures(string name)
    {
        lock (gate) failures.Remove(name);
    }

    private static bool Allow(Queue<DateTimeOffset> queue, int max, TimeSpan window)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        Trim(queue, now, window);
        if (queue.Count >= max) return false;
        queue.Enqueue(now);
        return true;
    }

    private static void Trim(Queue<DateTimeOffset> queue, DateTimeOffset now, TimeSpan window)
    {
        while (queue.TryPeek(out var time) && now - time >= window)
            queue.Dequeue();
    }
}
