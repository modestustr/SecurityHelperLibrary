# SecurityHelperLibrary

[![NuGet Version](https://img.shields.io/nuget/v/SecurityHelperLibrary.svg)](https://www.nuget.org/packages/SecurityHelperLibrary/)
[![NuGet Downloads](https://img.shields.io/nuget/dt/SecurityHelperLibrary.svg)](https://www.nuget.org/packages/SecurityHelperLibrary/)
[![Build & Test Suite](https://github.com/modestustr/SecurityHelperLibrary/actions/workflows/build.yml/badge.svg)](https://github.com/modestustr/SecurityHelperLibrary/actions/workflows/build.yml)
[![Security Pentest Suite](https://github.com/modestustr/SecurityHelperLibrary/actions/workflows/security-tests.yml/badge.svg)](https://github.com/modestustr/SecurityHelperLibrary/actions/workflows/security-tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/modestustr/SecurityHelperLibrary/blob/master/LICENSE.txt)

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

### Incident logging

Supply a callback to record internal incident codes while callers receive generic cryptographic errors.

```csharp
var monitoredHelper = new SecurityHelper(code => Console.Error.WriteLine(code));
```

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

## Project guides

- [Sample application](https://github.com/modestustr/SecurityHelperLibrary/blob/master/SecurityHelperLibrary.Sample/README.md) covers registration, login and security incident reporting.
- [Contributing](https://github.com/modestustr/SecurityHelperLibrary/blob/master/CONTRIBUTING.md) covers builds, local tests, CI checks and releases.
- [Changelog](https://github.com/modestustr/SecurityHelperLibrary/blob/master/CHANGELOG.md) contains release notes and upgrade guidance.
- [Security policy](https://github.com/modestustr/SecurityHelperLibrary/blob/master/SECURITY.md) explains how to report a vulnerability.

GitHub Actions runs unit and security tests on .NET 8. The Windows packaging job builds both supported targets. See the [workflow details](https://github.com/modestustr/SecurityHelperLibrary/blob/master/CONTRIBUTING.md#workflow-details) for triggers and filters.

## Migration Notes

If you maintain a custom `ISecurityHelper` implementation, check the interface for new members when upgrading. On .NET Framework 4.8.1, use the string-based password overloads and account for the lack of AES-GCM support.

## Security Notes

- Use a unique random salt for each password. The PBKDF2 overload with the `out` parameter generates one for you.
- For Argon2id verification, keep the salt and parameters with the hash. On .NET 8, compare the decoded hashes with `CryptographicOperations.FixedTimeEquals`. See [Argon2id](#argon2id) for details.
- Choose hashing costs for your deployment and test them on the hardware that will run verification.
- Clear sensitive byte or character buffers when you no longer need them. Strings cannot be cleared with `ClearSensitiveData`.
- Keep encryption keys and other secrets in secure storage.

## License

MIT. See [LICENSE.txt](https://github.com/modestustr/SecurityHelperLibrary/blob/master/LICENSE.txt) for details.
