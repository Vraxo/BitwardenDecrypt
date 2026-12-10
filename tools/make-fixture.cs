// Generates a synthetic password-protected Bitwarden encrypted JSON export.
//
// Used by CI to exercise the Native AOT binary end to end (KDF, AES-CBC, HMAC
// verification and JSON serialization) without shipping real vault data.
//
// Usage: dotnet run tools/make-fixture.cs -- <output-path>

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

const string Password = "test password";
const string Email = "user@example.com";
const int Pbkdf2Iterations = 1000;
const string Sentinel = "AOT-SMOKE-TEST-SENTINEL";

string outputPath = args.Length > 0 ? args[0] : "export.json";

// Bitwarden derives the master key from the password and the salt (the account
// e-mail), then stretches it into separate encryption and MAC keys.
byte[] masterKey = Rfc2898DeriveBytes.Pbkdf2(
    Encoding.UTF8.GetBytes(Password),
    Encoding.UTF8.GetBytes(Email),
    Pbkdf2Iterations,
    HashAlgorithmName.SHA256,
    32);
byte[] encryptionKey = HKDF.Expand(HashAlgorithmName.SHA256, masterKey, 32, Encoding.UTF8.GetBytes("enc"));
byte[] macKey = HKDF.Expand(HashAlgorithmName.SHA256, masterKey, 32, Encoding.UTF8.GetBytes("mac"));

// The export payload is the vault JSON in plaintext before it is encrypted.
string payloadJson = $$"""
    {
      "folders": [
        { "id": "folder-1", "name": "Work" }
      ],
      "items": [
        {
          "name": "{{Sentinel}}",
          "login": { "username": "person@example.com" }
        }
      ]
    }
    """;

string validationCipherString = Encrypt(
    [.. Enumerable.Range(20, 64).Select(static value => (byte)value)],
    encryptionKey,
    macKey);
string dataCipherString = Encrypt(Encoding.UTF8.GetBytes(payloadJson), encryptionKey, macKey);

string exportJson = $$"""
    {
      "encrypted": true,
      "passwordProtected": true,
      "salt": "{{Email}}",
      "kdfIterations": {{Pbkdf2Iterations}},
      "kdf": 0,
      "encKeyValidation_DO_NOT_EDIT": "{{validationCipherString}}",
      "data": "{{dataCipherString}}"
    }
    """;

string fullPath = Path.GetFullPath(outputPath);
string? directory = Path.GetDirectoryName(fullPath);

if (!string.IsNullOrEmpty(directory))
{
    Directory.CreateDirectory(directory);
}

File.WriteAllText(fullPath, exportJson);
Console.WriteLine($"Wrote {fullPath}");

static string Encrypt(byte[] plaintext, byte[] encryptionKey, byte[] macKey)
{
    byte[] iv = [.. Enumerable.Range(0, 16).Select(static index => (byte)index)];

    using Aes aes = Aes.Create();
    aes.Mode = CipherMode.CBC;
    aes.Padding = PaddingMode.PKCS7;
    aes.Key = encryptionKey;
    aes.IV = iv;

    using ICryptoTransform encryptor = aes.CreateEncryptor();
    byte[] ciphertext = encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
    byte[] authenticatedData = [.. iv, .. ciphertext];
    byte[] mac = HMACSHA256.HashData(macKey, authenticatedData);

    return $"2.{Convert.ToBase64String(iv)}|{Convert.ToBase64String(ciphertext)}|{Convert.ToBase64String(mac)}";
}
