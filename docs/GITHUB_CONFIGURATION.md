# GitHub Repository Configuration Checklist

These are recommended repository settings. Verify the active rules in GitHub before changing them. Run the shell examples from the repository root.

## Repository Settings

### General

- [ ] Repository name: `SecurityHelperLibrary`
- [ ] Description: "Enterprise-grade cryptographic utility library for .NET with hardened PBKDF2, Argon2, AES-GCM, and HMAC"
- [ ] Visibility: Public
- [ ] Template repository: Disabled
- [ ] Default branch: `master`
- [ ] Require contributors to sign off on commits: Recommended
- [ ] Automatically delete head branches: Enabled

### Code and Automation

- [ ] GitHub Actions: Enabled
- [ ] Dependabot alerts: Enabled
- [ ] Dependabot security updates: Enabled
- [ ] Code scanning: Enabled (via GitHub Advanced Security)

---

## Secrets & Variables

### Secrets (Settings → Secrets and variables → Actions)

**Must be set by repo admin:**

| Secret Name | Value | Scope |
|------------|-------|-------|
| `NUGET_API_KEY` | [Your NuGet.org API key] | `publish.yml` |

**To obtain NuGet API key**:
1. Go to https://www.nuget.org/account/apikeys
2. Create new key with "Push" scope
3. Copy and add to GitHub Secrets

---

## Branch Protection Rules

### Protected Branch: `master`

**Path**: Settings → Branches → Add rule

**Branch name pattern**: `master`

**Enable**:
- [ ] Require a pull request before merging
  - [ ] Require approvals: 1
  - [ ] Require review from code owners: Checked (if CODEOWNERS file exists)
  - [ ] Dismiss stale pull request approvals when new commits are pushed
  - [ ] Require approval of the most recent reviewable push

- [ ] Require status checks to pass before merging
  - Status checks required:
    - Select the checks reported by matching PRs. The package job only runs on pushes. See [workflow details](../CONTRIBUTING.md#workflow-details).

- [ ] Require branches to be up to date before merging

- [ ] Require code reviews before merging
  - Minimum reviewers: 1

- [ ] Require conversation resolution before merging

- [ ] Require signed commits (Recommended)

- [ ] Require deployment to succeed before merging (Optional)

**Allow exceptions**:
- [ ] Specify who can push to matching branches
  - Whitelist: Repository admins only

**Rules apply to admins**: [ ] Enforced (recommended)

---

### Protected Branch: `development`

**Path**: Settings → Branches → Add rule

**Branch name pattern**: `development`

**Enable**:
- [ ] Require a pull request before merging
  - [ ] Require approvals: 1 (recommended, not required)

- [ ] Require status checks to pass before merging
  - Status checks required:
    - Select the applicable build, pentest and guardrail checks reported on pull requests.

- [ ] Require branches to be up to date before merging

- [ ] Require code reviews before merging (optional for development)

**Allow exceptions**:
- [ ] Allow force pushes
  - Permitting: Those with push access
- [ ] Allow deletions: Disabled

---

## Code Owners (Optional but Recommended)

**File**: `.github/CODEOWNERS`

```
# Security-critical files
SecurityHelperLibrary/SecurityHelperLibrary.cs @modestustr
SecurityHelperLibrary.Tests/SecurityHelperLibraryPentestTests.cs @modestustr

# Workflow automation
.github/workflows/ @modestustr

# All other files
* @modestustr
```

---

## Actions Permissions

**Path**: Settings → Actions → General

- [ ] Actions permissions: Allow all actions
  - Allow public and verified actions: Enabled
  - Allow actions created by GitHub: Enabled
  - Allow specified actions and reusable workflows:
    - `actions/checkout@*` ✓
    - `actions/setup-dotnet@*` ✓
    - `actions/upload-artifact@*` ✓
    - `codecov/codecov-action@*` ✓
    - `softprops/action-gh-release@*`
    - `actions/github-script@*`
    - `actions/dependency-review-action@*`
    - `zricethezav/gitleaks-action@*` ✓

- [ ] Workflow permissions:
  - Default permissions: Read and write
  - Allow scripts to create and approve pull requests: Enabled

---

## Environments (Optional)

**For NuGet publishing**, consider creating an environment:

**Path**: Settings → Environments → New environment

**Environment name**: `production`

**Deployment branches**:
- Selected branches: `master` only

**Secrets** (environment-specific):
- `NUGET_API_KEY`: [Your NuGet API key]

**Reviewers** (optional):
- GitHub users that must approve before publish

---

## Webhooks & Apps

**Installed Apps**:
- [ ] GitHub Actions (native)
- [ ] Dependabot (native)
- [ ] CodeCov (optional, for coverage tracking)

**Recommended third-party integrations**:

1. **GitGuardian** (for secret scanning)
   - Detects accidentally committed secrets
   - Blocks push if secrets found

2. **LGTM** or **Codacy** (for code quality)
   - Analyzes code on every PR
   - Provides quality metrics

3. **Snyk** (for dependency vulnerabilities)
   - Scans npm/NuGet packages
   - Auto-opens PRs for patches

---

## Pages (for Documentation)

**Path**: Settings → Pages

**Build and deployment**:
- Source: Deploy from a branch
- Branch: `gh-pages` (optional)

**Custom domain**: (optional)
- `security-helper-library.dev`

**HTTPS**: [ ] Enforce HTTPS

---

## Security Policy

**File**: `SECURITY.md`

**Status**: ✅ Created

**Enables**:
- GitHub Security Advisories
- Vulnerability reporting interface
- Private security discussions

Visit: https://github.com/modestustr/SecurityHelperLibrary/security/advisories

---

## Danger Zone Configuration

**Considerations**:

- [ ] Allow auto-merge: Disabled (requires manual approval)
- [ ] Allow rebase merging: Disabled (prefer squash)
- [ ] Allow merge commits: Disabled (prefer squash)
- [ ] Allow squash merging: Enabled (preferred)

**Default message for merge commits**:
```
Default (pull request title and description)
```

---

## GitHub Packages (Optional)

If publishing to GitHub Packages instead of/in addition to NuGet.org:

**Path**: Settings → Packages → Registry access

**GitHub Package Registry**:
- Enabled (allows publishing)
- Permissions: Public read

---

## Review and emergency changes

### Code Review Requirements

#### For Security Changes
- [ ] Cryptography expert review
- [ ] Memory safety audit
- [ ] Parameter hardness validation
- [ ] Exception handling review
- Minimum: 2 approvals

#### For Feature Additions
- [ ] Functionality review
- [ ] API design review
- [ ] Test coverage >80%
- [ ] Documentation complete
- Minimum: 1 approval

#### For Bug Fixes
- [ ] Root cause identified
- [ ] Fix validated
- [ ] Regression tests added
- Minimum: 1 approval

---

## Bypassing Protection (Emergency Only)

**Only repo admins can dismiss branch protections.**

Requires:
1. Document reason in issue/PR
2. Post-merge: add regression test
3. Add entry to CHANGELOG.md
4. Review for security impact

## Release automation

See [publishing](../CONTRIBUTING.md#publishing) for workflow triggers and [release preparation](../CONTRIBUTING.md#release-process) for the checklist.

## Verification Checklist

Run this to verify everything is configured:

```bash
# Check that all workflows exist
ls -la .github/workflows/
# Expected: build.yml, security-tests.yml, publish.yml, security-guardrails.yml

# Check templates exist
ls -la .github/ISSUE_TEMPLATE/
# Expected: bug_report.md, feature_request.md

ls README.md CHANGELOG.md SECURITY.md CONTRIBUTING.md docs/GITHUB_CONFIGURATION.md

# Check PR template exists
ls -la .github/pull_request_template.md
# Expected: Found

# Verify version in .csproj
grep '<Version>' SecurityHelperLibrary/SecurityHelperLibrary.csproj
# Compare with the release heading in CHANGELOG.md
```

---

## Manual Setup Steps (First Time)

1. **Push all files to development branch**:
   ```bash
   git add .github CONTRIBUTING.md SECURITY.md docs/GITHUB_CONFIGURATION.md
   git commit -m "chore: add CI/CD configuration and documentation"
   git push origin development
   ```

2. **In GitHub UI** (Settings → Branches):
   - ✅ Add branch protection for `master`
   - ✅ Add branch protection for `development`
   - ✅ Configure required status checks

3. **In GitHub UI** (Settings → Secrets):
   - ✅ Add `NUGET_API_KEY` secret

4. **Test the workflow**:
   ```bash
   git checkout -b test/ci-validation
   echo "# Test" >> README.md
   git commit -am "test: verify CI/CD"
   git push origin test/ci-validation
   # Create PR → Verify all workflows run
   ```

5. **Merge to development and verify master rules work**

---

## Monitoring & Maintenance

**Weekly**:
- Review GitHub Actions usage/quota
- Check for workflow failures
- Monitor Dependabot alerts

**Monthly**:
- Update GitHub Actions to latest versions
- Review branch protection rules
- Audit secrets (rotate API keys if needed)

**Quarterly**:
- Review security advisories
- Update dependencies
- Audit access permissions

---

## Support

For GitHub-specific configuration questions:
- GitHub Docs: https://docs.github.com
- Contact: github-support@modestustr.com

For project-specific questions:
- GitHub Issues: https://github.com/modestustr/SecurityHelperLibrary/issues
- Email: security@modestustr.com

---

**Last Updated**: March 1, 2026
**Configuration Status**: ✅ Complete
