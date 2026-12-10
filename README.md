# 🔐 BitwardenDecrypt

A .NET 11 command-line tool for decrypting Bitwarden `data.json` files and password-protected encrypted JSON exports. Decryption runs locally, and the result can be printed as JSON or saved to a file.

## 🙏 Acknowledgements

This project is a .NET rewrite of [GurpreetKang/BitwardenDecrypt](https://github.com/GurpreetKang/BitwardenDecrypt).

## 📄 Supported input

- Bitwarden desktop `data.json` files using the 2024 or older supported layouts.
- Password-protected encrypted JSON exports.
- Accounts using PBKDF2-SHA256 or Argon2id key derivation.
- Folders, items, collections, organizations, and optional Sends.

If a local file contains multiple accounts, the tool prompts you to select one. Plaintext JSON exports are not supported.

## 🛠️ Build

Install the [.NET 11 SDK](https://dotnet.microsoft.com/en-us/download/dotnet/11.0), then run from the repository root:

```bash
dotnet build BitwardenDecrypt.slnx
```

## 🧪 Tests

The test suite uses synthetic vault data and does not require real credentials.

```bash
dotnet test BitwardenDecrypt.Tests/BitwardenDecrypt.Tests.csproj
```

## 📦 Publish

The tool is Native AOT enabled, so publishing produces a self-contained native executable that runs without the .NET runtime installed. A runtime identifier is required, and on Linux the AOT prerequisites are `clang` and `zlib1g-dev`.

```bash
dotnet publish BitwardenDecrypt/BitwardenDecrypt.csproj -c Release -r linux-x64 -o out/bitwardendecrypt
```

Replace `linux-x64` with the target runtime identifier (`win-x64`, `osx-arm64`, `osx-x64`). The executable is `out/bitwardendecrypt/BitwardenDecrypt`.

## 🚀 Usage

Run from the repository root:

```bash
dotnet run --project BitwardenDecrypt/BitwardenDecrypt.csproj -- [inputfile] [options]
```

`inputfile` defaults to `data.json`. Unless `--save` or `--output` is used, decrypted JSON is written to the terminal.

Decrypted JSON is the only thing written to stdout; status messages, the password prompt and errors go to stderr.
That means output can be piped or redirected on its own:

```bash
bitwardendecrypt data.json > vault.json
echo "$MASTER_PASSWORD" | bitwardendecrypt data.json --save
```

Prompts are used when stdin and stderr are terminals; when either is redirected, the password is read from stdin
and the account picker falls back to a numbered list.

```bash
# Decrypt data.json and print the result
dotnet run --project BitwardenDecrypt/BitwardenDecrypt.csproj

# Save vault.json as vault.decrypted.json in the same directory
dotnet run --project BitwardenDecrypt/BitwardenDecrypt.csproj -- path/to/vault.json --save

# Choose an output file and include Sends
dotnet run --project BitwardenDecrypt/BitwardenDecrypt.csproj -- path/to/data.json --includesends --output decrypted.json
```

| Argument or option | Description |
| --- | --- |
| `inputfile` | Path to the encrypted JSON file. Defaults to `data.json`. |
| `--output <path>` | Write to the specified file, overwriting it if it exists. Takes precedence over `--save`. |
| `-s`, `--save` | Save next to the input file with a `.decrypted.json` suffix. |
| `--includesends` | Include Sends in the output. |
| `-p`, `--password <password>` | Supply the master password or export password. If omitted, a hidden prompt is shown. |

## ⚠️ Security

Decrypted output contains plaintext secrets. Protect output files and delete them when they are no longer needed.

Prefer the interactive password prompt. Passing `--password` on the command line can expose the password through shell history or process listings.
