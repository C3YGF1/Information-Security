using System.Text;

internal static class ConsoleUi
{
    public static string ReadLine(string prompt)
    {
        Console.Write(prompt);
        return Console.ReadLine() ?? throw new EndOfStreamException("Введення завершено.");
    }

    public static string ReadPassword(string prompt)
    {
        Console.Write(prompt);
        var password = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return password.ToString();
            }
            if (key.Key == ConsoleKey.Backspace)
            {
                if (password.Length > 0)
                {
                    password.Length--;
                    Console.Write("\b \b");
                }
            }
            else if (!char.IsControl(key.KeyChar) && password.Length < 128)
            {
                password.Append(key.KeyChar);
                Console.Write('*');
            }
        }
    }

    public static string ConfirmPassword(string prompt)
    {
        while (true)
        {
            string password = ReadPassword(prompt);
            string confirmation = ReadPassword("Повторіть пароль: ");
            if (!ValidPassword(password))
                Console.WriteLine("Довжина пароля має бути від 4 до 128 символів.");
            else if (password != confirmation)
                Console.WriteLine("Паролі не збігаються.");
            else
                return password;
        }
    }

    public static bool ValidPassword(string password) => password.Length is >= 4 and <= 128;
}
