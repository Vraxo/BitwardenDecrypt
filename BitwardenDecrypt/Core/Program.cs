using BitwardenDecryptor.Core.VaultParsing;
using BitwardenDecryptor.Core.VaultParsing.FormatParsers;
using System.CommandLine;

namespace BitwardenDecryptor.Core;

public static class Program
{
    public static int Main(string[] args)
    {
        return Run(args, ConsoleUiStreams.CreateDefault());
    }

    /// <summary>
    /// Runs the command line tool against the supplied streams. Decrypted JSON is written to
    /// <see cref="ConsoleUiStreams.StandardOutput"/>; everything else goes to
    /// <see cref="ConsoleUiStreams.StandardError"/>.
    /// </summary>
    public static int Run(string[] args, ConsoleUiStreams streams)
    {
        IProtectedKeyDecryptor protectedKeyDecryptor = new ProtectedKeyDecryptor();
        ConsoleUserInteractor userInteractor = new(streams);

        VaultParser vaultParser = new(
        [
            new EncryptedJsonParser(),
            new Format2024Parser(),
            new NewFormatParser(),
            new OldFormatParser(),
        ]);

        DecryptionOrchestrator orchestrator = new(protectedKeyDecryptor, userInteractor, vaultParser);

        return BuildCommandLine(orchestrator).Parse(args).Invoke();
    }

    private static RootCommand BuildCommandLine(DecryptionOrchestrator orchestrator)
    {
        RootCommand rootCommand = new("Decrypts an encrypted Bitwarden data.json file.");

        Argument<string> inputFileArgument = new("inputfile")
        {
            Description = "Path to the Bitwarden data.json file.",
            DefaultValueFactory = _ => "data.json"
        };

        Option<bool> includeSendsOption = new("--includesends")
        {
            Description = "Include Sends in the output."
        };

        Option<string?> outputFileOption = new("--output")
        {
            Description = "Write decrypted output to file. Will overwrite if file exists."
        };

        Option<bool> saveOption = new("--save", "-s")
        {
            Description = "Save the decrypted output to a file with a default name (e.g., 'data.json' becomes 'data.decrypted.json'). This is ignored if --output is used."
        };

        Option<string?> passwordOption = new("--password", "-p")
        {
            Description = "The Master Password or Export Password. If not provided, you will be prompted."
        };

        rootCommand.Add(inputFileArgument);
        rootCommand.Add(includeSendsOption);
        rootCommand.Add(outputFileOption);
        rootCommand.Add(saveOption);
        rootCommand.Add(passwordOption);

        rootCommand.SetAction(parseResult => orchestrator.HandleDecryptionCommand(
            parseResult.GetValue(inputFileArgument)!,
            parseResult.GetValue(includeSendsOption),
            parseResult.GetValue(outputFileOption),
            parseResult.GetValue(saveOption),
            parseResult.GetValue(passwordOption)));

        return rootCommand;
    }
}
