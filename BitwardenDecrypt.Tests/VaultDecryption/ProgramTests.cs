using BitwardenDecryptor.Tests.Core;
using BitwardenDecryptor.VaultDecryption;
using AwesomeAssertions;
using System.Text.Json.Nodes;
using Xunit;

namespace BitwardenDecryptor.Tests.VaultDecryption;

public class ProgramTests
{
    [Fact]
    public void DecryptedJson_GoesToStandardOutput_AndStatusGoesToStandardError()
    {
        using TemporaryDirectory directory = new();
        string exportPath = directory.FilePath("export.json");
        File.WriteAllText(exportPath, CreateEncryptedExport());

        using StringReader input = new(TestData.Password);
        using StringWriter output = new();
        using StringWriter error = new();

        int exitCode = Program.Run([exportPath, "--includesends"], ConsoleUiStreams.CreateNonInteractive(output, error, input));

        exitCode.Should().Be(0);

        JsonNode vault = JsonNode.Parse(output.ToString())!;
        vault["folders"]!.AsArray()[0]!["name"]!.GetValue<string>().Should().Be("Work");
        vault["items"]!.AsArray()[0]!["name"]!.GetValue<string>().Should().Be("Example login");

        // Only the vault is on stdout...
        output.ToString().Should().NotContain("Saving Output To");
        error.ToString().Should().NotContain("Example login");
        // ...and the password is never echoed back.
        error.ToString().Should().NotContain(TestData.Password);
        error.ToString().Should().Contain("Enter Export Password");
    }

    [Fact]
    public void Save_WritesDecryptedFileAndReportsOnStandardError()
    {
        using TemporaryDirectory directory = new();
        string exportPath = directory.FilePath("export.json");
        string expectedOutputPath = directory.FilePath("export.decrypted.json");
        File.WriteAllText(exportPath, CreateEncryptedExport());

        using StringReader input = new(TestData.Password);
        using StringWriter output = new();
        using StringWriter error = new();

        int exitCode = Program.Run([exportPath, "--save"], ConsoleUiStreams.CreateNonInteractive(output, error, input));

        exitCode.Should().Be(0);
        File.Exists(expectedOutputPath).Should().BeTrue();
        File.ReadAllText(expectedOutputPath).Should().Contain("Example login");
        output.ToString().Should().BeEmpty();
        error.ToString().Should().Contain("Successfully wrote decrypted data to");
    }

    [Fact]
    public void MissingInputFile_ReturnsFailureExitCodeAndReportsOnStandardError()
    {
        string missingPath = Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid():N}.json");

        using StringReader input = new(string.Empty);
        using StringWriter output = new();
        using StringWriter error = new();

        int exitCode = Program.Run([missingPath], ConsoleUiStreams.CreateNonInteractive(output, error, input));

        exitCode.Should().Be(1);
        output.ToString().Should().BeEmpty();
        error.ToString().Should().Contain(missingPath);
    }

    [Fact]
    public void WrongPassword_ReturnsFailureExitCodeAndWritesNoFile()
    {
        using TemporaryDirectory directory = new();
        string exportPath = directory.FilePath("export.json");
        string outputPath = directory.FilePath("decrypted.json");
        File.WriteAllText(exportPath, CreateEncryptedExport());

        using StringReader input = new("not the password");
        using StringWriter output = new();
        using StringWriter error = new();

        int exitCode = Program.Run([exportPath, "--output", outputPath], ConsoleUiStreams.CreateNonInteractive(output, error, input));

        exitCode.Should().Be(1);
        File.Exists(outputPath).Should().BeFalse();
        output.ToString().Should().BeEmpty();
        error.ToString().Should().Contain("ERROR:");
        error.ToString().Should().NotContain("not the password");
    }

    [Fact]
    public void PasswordOption_IsUsedWithoutReadingFromInput()
    {
        using TemporaryDirectory directory = new();
        string exportPath = directory.FilePath("export.json");
        string outputPath = directory.FilePath("decrypted.json");
        File.WriteAllText(exportPath, CreateEncryptedExport());

        using StringReader input = new(string.Empty);
        using StringWriter output = new();
        using StringWriter error = new();

        int exitCode = Program.Run(
            [exportPath, "--password", TestData.Password, "--output", outputPath],
            ConsoleUiStreams.CreateNonInteractive(output, error, input));

        exitCode.Should().Be(0);
        File.Exists(outputPath).Should().BeTrue();
        // With --password the prompt is skipped entirely; only the progress line remains.
        error.ToString().Should().NotContain("Enter");
        output.ToString().Should().BeEmpty();
    }

    private static string CreateEncryptedExport()
    {
        byte[] masterKey = TestCipher.DerivePbkdf2MasterKey(
            TestData.Password,
            TestData.Email,
            TestData.Pbkdf2Iterations);
        (byte[] stretchedEncryptionKey, byte[] stretchedMacKey) = TestCipher.GetStretchedKeys(masterKey);

        JsonObject payload = new()
        {
            ["folders"] = new JsonArray
            {
                new JsonObject { ["id"] = "folder-1", ["name"] = "Work" },
            },
            ["items"] = new JsonArray
            {
                new JsonObject
                {
                    ["name"] = "Example login",
                    ["login"] = new JsonObject { ["username"] = "person@example.com" },
                },
            },
        };

        JsonObject root = new()
        {
            ["encrypted"] = true,
            ["passwordProtected"] = true,
            ["salt"] = TestData.Email,
            ["kdfIterations"] = TestData.Pbkdf2Iterations,
            ["kdf"] = 0,
            ["encKeyValidation_DO_NOT_EDIT"] = TestCipher.Create(
                TestData.Key(20, 64),
                stretchedEncryptionKey,
                stretchedMacKey),
            ["data"] = TestCipher.Create(payload.ToJsonString(), stretchedEncryptionKey, stretchedMacKey),
        };

        return root.ToJsonString();
    }
}
