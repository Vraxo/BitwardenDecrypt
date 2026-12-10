namespace BitwardenDecryptor.VaultDecryption;

public record DecryptionContext(
    string FileFormat,
    string AccountUuid,
    string AccountEmail,
    bool IncludeSends
);