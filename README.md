# SecurityHelperLibrary

[![NuGet Version](https://img.shields.io/nuget/v/SecurityHelperLibrary.svg)](https://www.nuget.org/packages/SecurityHelperLibrary/)
[![NuGet Downloads](https://img.shields.io/nuget/dt/SecurityHelperLibrary.svg)](https://www.nuget.org/packages/SecurityHelperLibrary/)
[![Build & Test Suite](https://github.com/modestustr/SecurityHelperLibrary/actions/workflows/build.yml/badge.svg)](https://github.com/modestustr/SecurityHelperLibrary/actions/workflows/build.yml)
[![Security Pentest Suite](https://github.com/modestustr/SecurityHelperLibrary/actions/workflows/security-tests.yml/badge.svg)](https://github.com/modestustr/SecurityHelperLibrary/actions/workflows/security-tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE.txt)

Version: 2.1.2

SecurityHelperLibrary provides password hashing, HMAC, key derivation and encryption for .NET Framework 4.8.1 and .NET 8. AES-GCM and the character span overloads are available on .NET 8.

## Quick Start

Install the package from [NuGet](https://www.nuget.org/packages/SecurityHelperLibrary/).

```bash
dotnet add package SecurityHelperLibrary --version 2.1.2
```

### Hash and verify a password

```csharp
using System;
using SecurityHelperLibrary;
using System.Security.Cryptography;

ISecurityHelper helper = new SecurityHelper();

string stored = helper.HashPasswordWithPBKDF2(
    "MyPassword", out string salt, HashAlgorithmName.SHA256);

bool isValid = helper.VerifyPasswordWithPBKDF2("MyPassword", stored);
```

The returned string includes the algorithm, iteration count, salt and hash. Store it with the user's record and pass it back to the verification method at sign-in.

The examples below reuse `helper` from the first example and the `System` namespace for `AsSpan` and `Convert`.

### Argon2id

```csharp
string argonSalt = helper.GenerateSalt();
string argonHash = helper.HashPasswordWithArgon2("MyPassword".AsSpan(), argonSalt);
```

This example uses the .NET 8 span overload. On .NET Framework 4.8.1, pass the password as a string. The method returns a Base64 hash. Store the salt and the parameters used to compute it alongside the hash. The library has no dedicated Argon2 verification method. On .NET 8, recompute the hash using the stored settings and compare the decoded bytes with `CryptographicOperations.FixedTimeEquals`.

### AES-GCM on .NET 8

```csharp
byte[] key = helper.GenerateSymmetricKey();

try
{
    string encrypted = helper.EncryptStringGCM("Sensitive data", key);
    string decrypted = helper.DecryptStringGCM(encrypted, key);
}
finally
{
    helper.ClearSensitiveData(key);
}
```

This example uses a temporary key. If you need to decrypt the data later, store the key securely before clearing the local buffer. AES-GCM calls throw `NotSupportedException` on .NET Framework 4.8.1.

## Other Helpers

### Password spans

On .NET 8, you can pass a `ReadOnlySpan<char>` to the password hashing and PBKDF2 verification overloads. For example

```csharp
ReadOnlySpan<char> password = "MyPassword".AsSpan();
byte[] saltBytes = Convert.FromBase64String(helper.GenerateSalt());

string passwordHash = helper.HashPasswordWithPBKDF2(
    password, saltBytes, HashAlgorithmName.SHA256);
```

The salt-taking overload returns only the hash. Keep the salt and settings if you use it for password storage. The string literal here is for demonstration.

### Argon2 settings

`SecurityHelperOptions` sets the defaults used by `SecurityHelper` for Argon2id.

```csharp
var options = new SecurityHelperOptions
{
    Argon2DefaultIterations = 4,
    Argon2DefaultMemoryKb = 131072,
    Argon2DefaultDegreeOfParallelism = 4,
    Argon2DefaultHashLength = 32
};

ISecurityHelper configuredHelper = new SecurityHelper(options);
```

### Rate limiting

```csharp
var limiter = new RateLimiter(maxAttempts: 5, windowDurationSeconds: 60);

bool allowed = limiter.IsAllowed("user-123");
int remaining = limiter.GetRemainingAttempts("user-123");
```

The limiter records each allowed attempt for the identifier. Keep the same instance across requests so that it retains the attempt history. History is held in memory and is not shared between application instances.

### HMAC and key derivation

Use `ComputeHMAC` to calculate an HMAC with SHA-256, SHA-384 or SHA-512. The `DeriveMultipleKeys` methods use HKDF to derive keys from a master key. The overload without a hash algorithm uses SHA-256.

## Running Tests

From the solution directory, run

```bash
dotnet test
```

To run one target at a time, use

```bash
dotnet test ./SecurityHelperLibrary.Tests -f net8.0
dotnet test ./SecurityHelperLibrary.Tests -f net481
```

The .NET Framework tests require Windows with the appropriate runtime installed.

## Build

Build the solution with

```bash
dotnet build
```

The library project generates a NuGet package on build. Its project file sets the output path to `../nuget-packages` relative to the library project directory.

## Release Workflow

The release script updates the package version and adds a section to `CHANGELOG.md`. Run it from a release branch named for the version you intend to publish.

For example, for version 2.0.3:

```bash
git checkout -b release/2.0.3 master
```

Then run the script from PowerShell on Windows.

```powershell
.\scripts\release.bat -Changes "Security: increase ..." "Fix: improve ..."
```

The script reads the version from the branch name. To preview the changes first, add `-DryRun`.

```powershell
.\scripts\release.bat -Changes "Test: preview" -DryRun
```

See [BRANCHING_POLICY.md](BRANCHING_POLICY.md) for the branch naming rules.

## Release History

### v2.1.2

- Added an optional callback for security incident codes. Some validation errors return a generic cryptographic error to the caller.
- Added HKDF key derivation to `ISecurityHelper`.
- Limited Argon2 parallelism to 64.
- Updated the sample to use the helper for key handling and JWT role-based access to the security incident endpoint.

### v2.1.0

- Raised the minimum Argon2id settings to 3 iterations and 64 MB of memory.
- Required Base64-encoded salts for Argon2id.
- Added rate limiting and HKDF key derivation utilities.

### Earlier releases

Version 2.0.2 introduced span-based password overloads and character buffer clearing. Version 2.0.1 updated AES-GCM usage for .NET 8 and adjusted compatibility across the target frameworks.

See [CHANGELOG.md](CHANGELOG.md) and [RELEASE_NOTES.md](RELEASE_NOTES.md) for the full history.

## Migration Notes

If you maintain a custom `ISecurityHelper` implementation, check the interface for new members when upgrading. On .NET Framework 4.8.1, use the string-based password overloads and account for the lack of AES-GCM support.

## Security Notes

- Use a unique random salt for each password. The PBKDF2 overload with the `out` parameter generates one for you.
- For Argon2id verification, keep the salt and parameters with the hash. On .NET 8, compare the decoded hashes with `CryptographicOperations.FixedTimeEquals`. See [Argon2id](#argon2id) for details.
- Choose hashing costs for your deployment and test them on the hardware that will run verification.
- Clear sensitive byte or character buffers when you no longer need them. Strings cannot be cleared with `ClearSensitiveData`.
- Keep encryption keys and other secrets in secure storage.

## Project Structure

```
SecurityHelperLibrary/
├── SecurityHelperLibrary/          # Library source
├── SecurityHelperLibrary.Tests/    # xUnit tests
├── SecurityHelperLibrary.Sample/   # Sample application
├── scripts/                       # Release scripts
└── README.md
```

## License

MIT. See [LICENSE.txt](LICENSE.txt) for details.
