# Contributing to SecurityHelperLibrary

Thank you for your interest in contributing! This document provides guidelines for participating in the project.

## 🔒 Security First

This library is used in banking, finance, and healthcare systems. **Security is our top priority.**

### Security Issues
**DO NOT** open a public GitHub issue for security vulnerabilities. Instead:
1. Follow the [private reporting instructions](SECURITY.md#how-to-report).
2. Or visit: [GitHub Security Advisory](https://github.com/modestustr/SecurityHelperLibrary/security/advisories)

Security reports are handled confidentially and promptly.

---

## Code of Conduct

Be respectful, inclusive, and professional. Harassment or discrimination is not tolerated.

---

## Getting Started

### Prerequisites
- .NET 8 SDK (to work with all target frameworks)
- Git
- Visual Studio Code or Visual Studio 2022

### Local Setup

```bash
# Clone the repository
git clone https://github.com/modestustr/SecurityHelperLibrary.git
cd SecurityHelperLibrary

# Restore dependencies
dotnet restore

# Build the entire solution
dotnet build -c Release

```

The library build writes a NuGet package to `nuget-packages/` using the repository README.

## Testing

Use the .NET 8 SDK selected by [global.json](global.json). The [test project](SecurityHelperLibrary.Tests/SecurityHelperLibrary.Tests.csproj) targets `net481` and `net8.0`. Running the .NET Framework tests requires Windows and the appropriate runtime.

### Run tests from the repository root

```powershell
dotnet test SecurityHelperLibrary.Tests -f net8.0
dotnet test SecurityHelperLibrary.Tests -f net481
dotnet test SecurityHelperLibrary.Tests -f net8.0 --filter "Category=Pentest"
dotnet test SecurityHelperLibrary.Tests -f net8.0 --filter "FullyQualifiedName~PBKDF2"
```

The PBKDF2 example selects tests by method name. Use `--list-tests` to inspect the tests discovered for each target.

### Test suites

| Source | Selection | Scope |
| --- | --- | --- |
| [SecurityHelperTests](SecurityHelperLibrary.Tests/SecurityHelperTests.cs) | `FullyQualifiedName~SecurityHelperTests` | Password hashing, verification, HMAC, encryption and buffer cleanup |
| [KeyDerivationTests](SecurityHelperLibrary.Tests/KeyDerivationTests.cs) | `Category=KeyDerivation` | Key derivation |
| [RateLimiterTests](SecurityHelperLibrary.Tests/RateLimiterTests.cs) | `Category=RateLimiting` | Request limits and windows |
| [SecurityHelperLibraryPentestTests](SecurityHelperLibrary.Tests/SecurityHelperLibraryPentestTests.cs) | `Category=Pentest` | Error disclosure, incident logging, tampering, cleanup and comparison timing |

## Workflow details

### Build and tests

[Build & Test Suite](.github/workflows/build.yml) filters pushes and pull requests to `master` and `development` by changed paths. A root documentation change alone may skip this workflow.

- The Ubuntu test job runs `Category!=Pentest` on `net8.0`.
- The quality job builds with warnings treated as errors. The step named StyleCop runs another build. The PR changelog check is advisory.
- The workflow requests coverage and attempts a Codecov upload. The test project has no Coverlet MSBuild reference or enforced coverage threshold.
- On pushes, the Windows package job builds `net481` and `net8.0` and packs the library.

[Security Pentest Suite](.github/workflows/security-tests.yml) runs `Category=Pentest` on `net8.0` for pushes and pull requests targeting those branches.

[Security Guardrails](.github/workflows/security-guardrails.yml) runs Gitleaks for pushes and pull requests on those branches and dependency review for pull requests.

### Publishing

[Publish NuGet Package](.github/workflows/publish.yml) runs only on manual dispatch from `master`. Enter the exact project version without the `v` prefix. The workflow stops if the version mismatches or its tag already exists.

The job reads the project version, builds both targets, packs the library, pushes to NuGet with `--skip-duplicate` and creates a GitHub release using the matching version section of [CHANGELOG.md](CHANGELOG.md). Pushing a tag alone does not start this workflow.

For failed runs, open the failing job in [Actions](https://github.com/modestustr/SecurityHelperLibrary/actions), inspect its test results and rerun the corresponding filter locally with `-c Release --verbosity detailed`. Repository administrators can check [branch protection and permissions](docs/GITHUB_CONFIGURATION.md).

## Development Workflow

### 1. Create a Feature Branch

```bash
git checkout -b feature/my-feature
# or
git checkout -b fix/my-bug
```

**Branch naming**:
- `feature/add-xchacha20-support`
- `fix/argon2-crash-on-null-salt`
- `security/increase-pbkdf2-iterations`
- `docs/update-readme`

### 2. Make Changes

#### Code Style
- Follow C# conventions (PascalCase for public members, camelCase for locals)
- Use meaningful variable names
- Keep methods focused on single responsibility
- Max 100 lines per method (guidelines, not absolute)

#### Cryptographic Code
- Document security assumptions clearly
- Reference NIST/OWASP standards
- Include the attack vector being mitigated
- Explain parameter choices (e.g., why 3 iterations minimum for Argon2)

Example:
```csharp
/// <summary>
/// Hashes a password using Argon2id with hardened parameters.
/// Mitigates: GPU/ASIC dictionary attacks via high iteration/memory cost.
/// Reference: OWASP Password Storage Cheat Sheet
/// </summary>
public string HashPasswordWithArgon2(string password, string salt)
{
    // Minimum 3 iterations (cost multiplier) per OWASP guidelines
    // Minimum 64MB memory (effective for modern GPUs)
    ...
}
```

#### Memory Safety
- Always zero sensitive data after use:
  ```csharp
  byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
  try
  {
      // Use passwordBytes...
  }
  finally
  {
      ClearSensitiveData(passwordBytes);
  }
  ```
- Use `GCHandle.Alloc(pinned)` for sensitive arrays
- Consider using `ReadOnlySpan<char>` for passwords (.NET 8)

#### Testing
- Write tests BEFORE implementing features (TDD)
- Tests must pass on both `net481` and `net8.0`
- Pentest tests must be marked with `[Trait("Category", "Pentest")]`
- Use conditional compilation for framework-specific features:
  ```csharp
  #if NET6_0_OR_GREATER
  [Fact]
  public void MyNet6Feature() { }
  #endif
  ```

### 3. Validate Locally

```bash
# Build in Release mode (strict warnings)
dotnet build -c Release /p:TreatWarningsAsErrors=true

```

Run the [test suites](#testing) before pushing. Use Windows to validate both targets.

### 4. Update Documentation

- [ ] **Code comments**: Add XML documentation for public members
- [ ] Add user-facing changes and migration instructions under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).

- [ ] **README.md**: Update if public API changes
- [ ] **Tests**: Add or update tests

### 5. Commit

```bash
# Clear, descriptive commits
git commit -m "feat: add Argon2 salt validation

- Add validation for minimum 16-byte raw salt length
- Reject UTF-8 salt format (Base64-only now)
- Add test coverage (4 new test cases)
- Update CHANGELOG.md"
```

**Commit message format**:
```
<type>(<scope>): <subject>

<body>

<footer>
```

Types: `feat`, `fix`, `security`, `refactor`, `docs`, `test`, `chore`

Scopes: `crypto`, `memory`, `api`, `tests`, `ci`, `docs`

### 6. Push and Create PR

```bash
git push origin feature/my-feature
```

**Go to GitHub and create a Pull Request.**

---

## Pull Request Process

### PR Checklist
See [.github/pull_request_template.md](.github/pull_request_template.md) for full checklist.

**Key requirements**:
- ✅ All GitHub Actions workflows pass
- ✅ Pentest suite passes: `dotnet test --filter "Category=Pentest"`
- ✅ No compiler warnings
- ✅ Unit test coverage for new code
- ✅ CHANGELOG.md updated
- ✅ Code review approved

### Review Process

1. **Automated Checks** (GitHub Actions):
   - Build & Unit Tests (`build.yml`)
   - Security Pentest Suite (`security-tests.yml`)

2. **Code Review** (Maintainers):
   - Security audit (if cryptography-related)
   - API design review
   - Test execution and coverage upload attempt
   - Documentation completeness

3. **Merge**:
   - Once approved and all checks pass
   - Squash-and-merge (for cleaner history)
   - Delete feature branch

---

## Security Enhancements

### Proposing Security Hardening

1. **Research**: Reference NIST, OWASP, academic papers
2. **Test**: Create pentest tests BEFORE implementing
3. **Impact Analysis**: How does this affect performance? API compatibility?
4. **Documentation**: Explain the threat model and mitigation

Example: Argon2 parameter hardening
```
Problem: Current Argon2 (2 iterations, 32MB) vulnerable to GPU/ASIC attacks
Solution: Increase to 3 iterations, 64MB minimum
Impact: +~50ms hashing time, 128× attack difficulty
Tests: TestArgon2MinimumIterationsEnforced, TestArgon2MinimumMemoryEnforced
Reference: OWASP Password Storage Cheat Sheet v3.1
```

### Adding New Attack Vector Tests

1. Create test in `SecurityHelperLibraryPentestTests.cs`
2. Mark with `[Trait("Category", "Pentest")]`
3. Use descriptive test names: `TestXXXMinimumParametersEnforced`
4. Document the attack vector in test comments

```csharp
[Fact]
[Trait("Category", "Pentest")]
public void TestArgon2MinimumMemoryEnforced()
{
    // Mitigates: GPU/ASIC dictionary attacks via memory-hard algorithm
    // Attack: Attacker uses hardware accelerators to test millions of passwords
    // Defense: Argon2 with minimum 64MB memory makes acceleration infeasible

    string password = "TestPassword";
    string salt = _securityHelper.GenerateSalt();

    // Attempt with below-minimum memory (should be rejected or use minimum)
    // ...
}
```

---

## Performance Impact

When submitting performance-sensitive changes:

```bash
# Run perf benchmarks (if available)
dotnet run -c Release -p SecurityHelperLibrary.Benchmarks
```

- [ ] No more than 5% regression in hash operations
- [ ] Document any intentional slowdown (e.g., higher Argon2 cost = security benefit)

---

## Version Bumping

Follow [Semantic Versioning](https://semver.org/):

- **PATCH** (2.1.3): Bug fixes, security patches, no API changes
- **MINOR** (2.2.0): New features, security enhancements, backward-compatible
- **MAJOR** (3.0.0): Breaking API changes

## Release process

Use `development` for integration and `master` for releases. Create a temporary `release/x.y.z` branch from `master`. For maintenance of an older release, start `hotfix/x.y.z` from the corresponding `vX.Y.Z` tag.

From the repository root in PowerShell, substitute the next release number and actual changes in this example.

```powershell
git checkout -b release/2.1.3 master
.\scripts\release.bat -Changes "Fix: describe the change" -DryRun
.\scripts\release.bat -Changes "Fix: describe the change"
```

1. Verify the project version and the generated `## [x.y.z] - YYYY-MM-DD` heading in [CHANGELOG.md](CHANGELOG.md). Move relevant unreleased items into that section and remove duplicates. Keep user-facing notes under that heading.
2. Run the tests, commit the project and changelog changes, and open a pull request to `master`.
3. Merge after review and successful checks. Close the release branch.
4. When ready to publish, verify the checks for the release commit on `master`. Open **Actions > Publish NuGet Package > Run workflow**, select `master` and confirm the version. Verify the NuGet package and GitHub release.

## Questions?

- Open a GitHub Discussion for architecture/design questions
- Open an Issue for bugs or feature requests
- Email maintainers for urgent security concerns

---

## Thank You! 🙏

Your contributions help keep this library secure and reliable.
