namespace BitwardenDecryptor.VaultDecryption;

/// <summary>
/// The streams the command line tool reads from and writes to, plus how interactivity is decided.
/// </summary>
/// <remarks>
/// Decrypted JSON goes to <see cref="StandardOutput"/>. Everything else (status messages,
/// prompts, errors) goes to <see cref="StandardError"/> so that redirecting stdout yields
/// JSON only.
/// <para>
/// Interaction only needs working input and a usable stderr. Unlike Spectre's default
/// detection, redirecting <see cref="StandardOutput"/> does not disable prompts, which makes
/// <c>bitwardendecrypt data.json &gt; vault.json</c> work interactively.
/// </para>
/// </remarks>
public sealed record ConsoleUiStreams(TextWriter StandardOutput, TextWriter StandardError, TextReader StandardInput)
{
    /// <summary>
    /// Gets a value that forces interactivity on or off. <see langword="null"/> means detect it.
    /// </summary>
    public bool? InteractiveOverride { get; init; }

    public bool IsInteractive => InteractiveOverride
        ?? (!Console.IsInputRedirected && !Console.IsErrorRedirected);

    public static ConsoleUiStreams CreateDefault()
    {
        return new ConsoleUiStreams(Console.Out, Console.Error, Console.In);
    }

    /// <summary>
    /// Creates streams that never prompt, which is what tests and scripted invocations want.
    /// </summary>
    public static ConsoleUiStreams CreateNonInteractive(TextWriter standardOutput, TextWriter standardError, TextReader standardInput)
    {
        return new ConsoleUiStreams(standardOutput, standardError, standardInput)
        {
            InteractiveOverride = false
        };
    }
}
