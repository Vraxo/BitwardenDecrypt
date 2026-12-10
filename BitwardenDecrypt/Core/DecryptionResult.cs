namespace BitwardenDecryptor.Core;

public record DecryptionResult(byte[]? Plaintext, string? Error);