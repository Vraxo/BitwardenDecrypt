using BitwardenDecryptor.Core.VaultParsing;
using BitwardenDecryptor.Models;
using BitwardenDecryptor.Utils;
using Spectre.Console;

namespace BitwardenDecryptor.Core;

/// <summary>
/// Console implementation of the interactive parts of the tool.
/// </summary>
/// <remarks>
/// Decrypted JSON is written to <see cref="ConsoleUiStreams.StandardOutput"/> verbatim, while
/// status messages, prompts and errors go to <see cref="ConsoleUiStreams.StandardError"/>
/// through Spectre.Console. That keeps <c>bitwardendecrypt data.json &gt; vault.json</c> clean.
/// </remarks>
public class ConsoleUserInteractor : IAccountSelector
{
    private readonly IAnsiConsole _console;

    public ConsoleUiStreams Streams { get; }

    public ConsoleUserInteractor()
        : this(ConsoleUiStreams.CreateDefault())
    {
    }

    public ConsoleUserInteractor(ConsoleUiStreams streams)
    {
        Streams = streams;
        _console = ConsoleUi.Create(streams.StandardError, streams.IsInteractive);
    }

    /// <summary>
    /// Gets a value indicating whether a raw keyboard is available for the password prompt.
    /// </summary>
    public bool CanReadInteractively => Streams.IsInteractive;

    /// <summary>
    /// Gets a value indicating whether Spectre can render an animated prompt. Selection
    /// prompts need ANSI support, so terminals without it get the numbered fallback.
    /// </summary>
    public bool CanRenderPrompt => CanReadInteractively && _console.Profile.Capabilities.Ansi;

    public void PrintOutputHeader(string? outputFile)
    {
        _console.WriteLine();

        if (string.IsNullOrEmpty(outputFile))
        {
            return;
        }

        if (File.Exists(outputFile))
        {
            _console.MarkupLineInterpolated($"[yellow]Saving Output To:[/] {outputFile} [yellow](File Exists, Will Be Overwritten)[/]");
        }
        else
        {
            _console.MarkupLineInterpolated($"[yellow]Saving Output To:[/] {outputFile}");
        }

        _console.WriteLine();
    }

    public string GetPasswordFromUser(VaultMetadata metadata)
    {
        (string label, string detail) = metadata.FileFormat == "EncryptedJSON"
            ? ("Export Password", $"for salt: {metadata.KdfSalt}")
            : ("Master Password", $"for account: {metadata.AccountEmail ?? "unknown"}");

        _console.MarkupInterpolated($"[yellow]Enter {label}[/] [grey]({detail})[/][yellow]:[/] ");

        if (!CanReadInteractively)
        {
            // No raw keyboard available (stderr is redirected): read a line so that
            // `echo "$PASSWORD" | tool` keeps working.
            return Streams.StandardInput.ReadLine() ?? string.Empty;
        }

        return ConsolePasswordReader.ReadPassword(_console.Profile.Out.Writer);
    }

    public void WriteDecryptedJsonToConsole(string decryptedJson)
    {
        Streams.StandardOutput.WriteLine(decryptedJson);
    }

    public void NotifySuccess(string outputFile)
    {
        _console.MarkupLineInterpolated($"[green]Successfully wrote decrypted data to[/] {outputFile}");
    }

    /// <summary>
    /// Runs <paramref name="func"/> behind a spinner. Terminals that cannot animate fall back
    /// to a single plain status line, so the call is safe when stderr is redirected.
    /// </summary>
    public T RunWithStatus<T>(string status, Func<T> func)
    {
        return _console.Status().Start(status, _ => func());
    }

    public AccountInfo? SelectAccount(IReadOnlyList<AccountInfo> accounts, string context)
    {
        if (accounts.Count == 0)
        {
            WriteError($"No Accounts Found In {context}");
            return null;
        }

        if (accounts.Count == 1)
        {
            return accounts[0];
        }

        _console.WriteLine();

        if (CanRenderPrompt)
        {
            string selected = _console.Prompt(
                new SelectionPrompt<string>()
                    .Title($"[yellow]Which Account Would You Like To Decrypt?[/] [grey]({context})[/]")
                    .PageSize(10)
                    // Explicit converter keeps TypeDescriptor (and its trimming annotations)
                    // out of the picture, which matters for the Native AOT build.
                    .UseConverter(email => email)
                    .AddChoices(accounts.Select(account => account.Email)));

            _console.WriteLine();

            return accounts.First(account => account.Email == selected);
        }

        _console.MarkupLine("[yellow]Which Account Would You Like To Decrypt?[/]");

        for (int i = 0; i < accounts.Count; i++)
        {
            _console.MarkupLineInterpolated($" [blue]{i + 1}[/]: {accounts[i].Email}");
        }

        while (true)
        {
            _console.WriteLine();
            _console.MarkupInterpolated($"[yellow]Enter Number (1-{accounts.Count}):[/] ");

            if (int.TryParse(Streams.StandardInput.ReadLine(), out int choice) && choice >= 1 && choice <= accounts.Count)
            {
                _console.WriteLine();
                return accounts[choice - 1];
            }
        }
    }

    /// <summary>
    /// Writes an error line. The message is written as plain text, so untrusted content
    /// (file paths, exception messages) cannot inject Spectre markup.
    /// </summary>
    public void WriteError(string message)
    {
        _console.Markup("[red]ERROR:[/] ");
        _console.WriteLine(message);
    }

    /// <summary>
    /// Writes a plain line to the status stream.
    /// </summary>
    public void WriteLine(string message)
    {
        _console.WriteLine(message);
    }

    public void WriteLine()
    {
        _console.WriteLine();
    }
}
