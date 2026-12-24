# Security Policy

## Reporting Security Vulnerabilities

**DO NOT open a public GitHub issue for security vulnerabilities.**

Security vulnerabilities are handled confidentially and promptly.

### How to Report

1. **GitHub Security Advisory Form** (Recommended):
   - Visit: https://github.com/modestustr/SecurityHelperLibrary/security/advisories
   - Click "Report a vulnerability"
   - Fill in the form with vulnerability details

2. **Email** (For urgent/sensitive issues):
   - security@modestustr.com
   - Include: description, affected versions, proof-of-concept, recommended fix

3. **Responsible Disclosure Timeline**:
   - **Day 0**: Report received
   - **Day 1**: Acknowledgment and initial assessment
   - **Day 3-7**: Security team investigates and develops fix
   - **Day 7-14**: Fix validated internally
   - **Day 14-21**: Coordinated disclosure (vendor notified 7 days before public)
   - **Public Disclosure**: Security advisory released, CVE assigned if applicable

---

## Supported Versions

| Version | Status | Support Until | Security Updates |
|---------|--------|---------------|------------------|
| 2.1.x   | Active | 2028-03-01    | ✅ Yes (Pentest-enforced) |
| 2.0.3   | LTS    | 2027-03-01    | ✅ Critical only |
| < 2.0.0 | EOL    | Unofficial    | ❌ No |

**Note**: Only the latest minor/patch version receives active support. We recommend updating immediately when security releases are published.

---

## Security Enhancements

### Current implementation

- The library defaults to 210,000 PBKDF2 iterations. Callers can set a different cost. The sample explicitly uses 100,000.
- Argon2id requires a Base64 salt, at least three iterations and at least 65,536 KiB of memory.
- The .NET 8 target supports AES-GCM and password span overloads. On .NET Framework 4.8.1 the AES-GCM methods throw `NotSupportedException` and password inputs use strings.
- The [security regression suite](SecurityHelperLibrary.Tests/SecurityHelperLibraryPentestTests.cs) runs on `net8.0` in GitHub Actions. See [local test instructions](CONTRIBUTING.md#testing) for both targets.

## Handling passwords

A span over a string cannot erase the original password. When you own a mutable buffer, clear it after use. This .NET 8 example takes ownership of the input buffer.

```csharp
static bool VerifyAndClear(SecurityHelperLibrary.ISecurityHelper helper,
    char[] password, string storedHash)
{
    try
    {
        return helper.VerifyPasswordWithPBKDF2(password.AsSpan(), storedHash);
    }
    finally
    {
        helper.ClearSensitiveData(password.AsSpan());
    }
}
```

Fixed-time comparison applies to the derived bytes. Request timing can still vary with validation, database lookups and hashing parameters.

## Dependencies

The [library project](SecurityHelperLibrary/SecurityHelperLibrary.csproj) targets `net481` and `net8.0`. It references `Isopoh.Cryptography.Argon2` version `2.0.0` directly. NuGet restores this dependency even when the application only uses PBKDF2.

### Security Updates Policy

[Dependabot](.github/dependabot.yml) checks NuGet packages and GitHub Actions weekly for new versions. [Dependency Review](.github/workflows/security-guardrails.yml) checks dependency changes on pull requests. Dependabot vulnerability alerts and automatic security updates are separate GitHub settings. Verify their status in the repository security settings when reviewing advisories.

**SLA**: Security patch for critical vulnerabilities within 24 hours of disclosure.

---

## Best Practices When Using This Library

### ✅ Do

1. **Update regularly**: Keep library at latest version
2. **Use strong defaults**: Don't override minimum parameters
3. **Validate inputs**: Verify salt/key formats before passing
4. **Clear sensitive data**: Call `ClearSensitiveData()` explicitly
5. **Use HTTPS**: Encrypt data in transit
6. **Monitor logs**: Don't log passwords or hashes
7. **Use ReadOnlySpan<char>**: For passwords on .NET 8
8. **Hash passwords**: Use PBKDF2 or Argon2; never store plaintext

### ❌ Don't

1. **Don't reduce parameters**: e.g., `MinArgon2Iterations = 1`
2. **Don't reuse salts**: Generate new salt per password
3. **Don't log exceptions**: Exception messages contain no secrets, but sanitize output
4. **Don't compress encrypted data**: Can leak information (CRIME/BREACH attacks)
5. **Don't encrypt then hash**: Always hash plaintext, then optionally encrypt hash
6. **Don't use hardcoded keys**: Use key vault / secure configuration
7. **Don't trust Base64**: Just because it's encoded doesn't mean it's valid

---

## Vulnerability Disclosure Template

When reporting, try to include:

```markdown
**Title**: [Brief description of vulnerability]

**CVSS Score**: [If known, e.g., 8.6 - High]

**Affected Versions**: [e.g., 2.0.3 and earlier]

**Description**: 
[Technical details of the vulnerability]

**Attack Scenario**:
[How would an attacker exploit this?]

**Proof of Concept**:
[Minimal code that reproduces the issue]

**Impact**:
[What's the security consequence?
 - Confidentiality: Can passwords be leaked?
 - Integrity: Can an attacker forge hashes?
 - Availability: Can this cause denial of service?
]

**Recommended Fix**:
[If you have one]

**References**:
[Related CVEs, papers, or discussions]
```

---

## Security Advisories

View published advisories:
- GitHub: https://github.com/modestustr/SecurityHelperLibrary/security/advisories
- NVD: https://nvd.nist.gov/ (search "SecurityHelperLibrary")

---

## FAQ

**Q: Is this library suitable for production?**
Assess your application and its deployment against your regulatory requirements. The automated tests do not establish industry certification.

**Q: Can I use this with legacy .NET Framework 4.6.1?**
A: No. Minimum is .NET Framework 4.8.1 for modern cryptographic APIs.

**Q: What if there's a security finding in Argon2 library?**
A: We monitor `Isopoh.Cryptography.Argon2` for CVEs and will patch immediately if critical.

**Q: Should I pin a specific version?**
A: Lock to MINOR version (e.g., `2.1.*`) to receive security patches while avoiding breaking changes.

**Q: How do I verify the integrity of downloads?**
A: Use `dotnet nuget verify` to check package signatures.

---

## Contact

- [Private security reporting instructions](#how-to-report)
- **GitHub Issues**: Bug reports (non-security): https://github.com/modestustr/SecurityHelperLibrary/issues
- **Discussions**: Architecture/design: https://github.com/modestustr/SecurityHelperLibrary/discussions
