
namespace BitwardenDecryptor.VaultParsing;

public interface IAccountSelector
{
    AccountInfo? SelectAccount(IReadOnlyList<AccountInfo> accounts, string context);
}
