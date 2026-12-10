using System.Text;

namespace BitwardenDecryptor.VaultDecryption;

/// <summary>
/// Reads a secret from the keyboard without echoing it, showing one asterisk per character.
/// </summary>
/// <remarks>
/// This deliberately avoids type converters and other reflection based conversion helpers
/// (Spectre's <c>TextPrompt</c> uses them for <c>string</c> results), which keeps the
/// Native AOT publish free of trim warnings.
/// </remarks>
public static class ConsolePasswordReader
{
    public static string ReadPassword(TextWriter writer)
    {
        StringBuilder password = new();

        while (true)
        {
            ConsoleKeyInfo keyInfo = Console.ReadKey(intercept: true);

            if (keyInfo.Key == ConsoleKey.Enter)
            {
                writer.WriteLine();
                writer.Flush();
                return password.ToString();
            }

            if (keyInfo.Key == ConsoleKey.Backspace)
            {
                if (password.Length > 0)
                {
                    password.Length--;
                    writer.Write("\b \b");
                    writer.Flush();
                }

                continue;
            }

            if (!char.IsControl(keyInfo.KeyChar))
            {
                password.Append(keyInfo.KeyChar);
                writer.Write('*');
                writer.Flush();
            }
        }
    }
}
