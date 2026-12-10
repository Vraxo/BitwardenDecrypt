namespace BitwardenDecryptor.VaultDecryption;

public class DecryptionException : Exception
{
    public DecryptionException(string message)
        : base(message)
    {
    }

    public DecryptionException(string message, Exception inner)
        : base(message, inner)
    {
    }
}