using System.Text.Json;

internal record Account(string Name, string Salt, string PasswordHash,
    bool Blocked = false, bool FirstLogin = true);

internal sealed class AccountStore
{
    private readonly string path;
    private readonly object gate = new();
    private Dictionary<string, Account> accounts = new(StringComparer.OrdinalIgnoreCase);

    public AccountStore(string path)
    {
        this.path = path;
        if (File.Exists(path))
        {
            var loaded = JsonSerializer.Deserialize<Dictionary<string, Account>>(File.ReadAllText(path))
                ?? throw new InvalidDataException("Порожня база користувачів.");
            accounts = new Dictionary<string, Account>(loaded, StringComparer.OrdinalIgnoreCase);
        }
    }

    public Account? Find(string name)
    {
        lock (gate) return accounts.GetValueOrDefault(name);
    }

    public bool Add(string name, string password, bool firstLogin = true)
    {
        lock (gate)
        {
            if (accounts.ContainsKey(name)) return false;
            var updated = Copy();
            updated[name] = NewAccount(name, password, firstLogin);
            Save(updated);
            return true;
        }
    }

    public bool Block(string name)
    {
        lock (gate)
        {
            if (!accounts.TryGetValue(name, out Account? account) ||
                account.Name == "ADMIN" || account.Blocked) return false;
            var updated = Copy();
            updated[name] = account with { Blocked = true };
            Save(updated);
            return true;
        }
    }

    public bool ChangePassword(string name, string password)
    {
        lock (gate)
        {
            if (!accounts.TryGetValue(name, out Account? account) || account.Blocked)
                return false;
            var updated = Copy();
            updated[name] = NewAccount(account.Name, password, false);
            Save(updated);
            return true;
        }
    }

    private static Account NewAccount(string name, string password, bool firstLogin)
    {
        string salt = Crypto.NewSalt();
        string hash = Convert.ToBase64String(Crypto.PasswordKey(password, salt));
        return new Account(name, salt, hash, FirstLogin: firstLogin);
    }

    private Dictionary<string, Account> Copy() => new(accounts, StringComparer.OrdinalIgnoreCase);

    private void Save(Dictionary<string, Account> updated)
    {
        File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(updated,
            new JsonSerializerOptions { WriteIndented = true }));
        File.Move(path + ".tmp", path, overwrite: true);
        accounts = updated;
    }
}
