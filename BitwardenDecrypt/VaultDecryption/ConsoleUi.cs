using Spectre.Console;

namespace BitwardenDecryptor.VaultDecryption;

/// <summary>
/// Creates the <see cref="IAnsiConsole"/> used for everything that is not decrypted output.
/// </summary>
/// <remarks>
/// The console is bound to a caller supplied writer so that status messages, prompts and errors
/// can be kept off standard output. It is never the global <see cref="AnsiConsole.Console"/>,
/// which would write to stdout.
/// </remarks>
public static class ConsoleUi
{
    public static IAnsiConsole Create(TextWriter writer, bool interactive)
    {
        return AnsiConsole.Create(new AnsiConsoleSettings
        {
            Ansi = AnsiSupport.Detect,
            ColorSystem = ColorSystemSupport.Detect,
            Out = new AnsiConsoleOutput(writer),
            Interactive = interactive ? InteractionSupport.Yes : InteractionSupport.No,
            Enrichment = new ProfileEnrichment
            {
                UseDefaultEnrichers = false
            }
        });
    }
}
