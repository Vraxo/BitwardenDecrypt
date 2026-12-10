using BitwardenDecryptor.KeyDerivation;
using BitwardenDecryptor.VaultParsing;
using System.Text.Json;

namespace BitwardenDecryptor.VaultDecryption;

public static class ConsoleExceptionHandler
{
    public static void Handle(ConsoleUserInteractor interactor, Exception ex, string? inputFile = null)
    {
        interactor.WriteLine();

        switch (ex)
        {
            case FileNotFoundException:
                interactor.WriteError($"The input file '{inputFile}' was not found.");
                interactor.WriteLine();
                interactor.WriteLine("Please check the following:");
                interactor.WriteLine($"  1. The file '{inputFile}' actually exists in the current directory.");
                interactor.WriteLine("  2. You have spelled the filename correctly.");
                interactor.WriteLine("  3. If the file is in a different directory, provide the full path to it.");
                interactor.WriteLine("     Example: bitwardendecrypt \"C:\\Users\\YourUser\\Downloads\\data.json\"");
                break;
            case JsonException:
                interactor.WriteError($"The file '{inputFile}' could not be read because it is not valid JSON.");
                interactor.WriteLine("Please ensure it is a proper, unmodified export from Bitwarden.");
                interactor.WriteLine($"Details: {ex.Message}");
                break;
            case VaultFormatException or KeyDerivationException or DecryptionException or InvalidOperationException:
                interactor.WriteError(ex.Message);
                break;
            default:
                interactor.WriteLine("An unexpected error occurred:");
                interactor.WriteError(ex.Message);
                interactor.WriteLine("Please report this issue if you believe it's a bug.");
                break;
        }
    }
}
