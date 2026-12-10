using System.Text.Json.Nodes;

namespace BitwardenDecryptor.VaultDecryption;

public interface IVaultDecryptorStrategy
{
    JsonObject Decrypt();
}
