---
name: 🐛 Bug Report
about: Report a non-security bug or unexpected behavior
title: '[BUG] '
labels: bug, needs-triage
---

For vulnerabilities, follow the [private reporting instructions](https://github.com/modestustr/SecurityHelperLibrary/blob/master/SECURITY.md#how-to-report). Do not post sensitive details here.

## Prerequisites

- [ ] I've searched for similar issues
- [ ] I've tested with the latest version
- [ ] This is a bug, not a feature request

## Version

Enter the exact package version (for example, `2.1.2`).

## .NET Target Framework

Specify `net481`, `net8.0` or another target and include the runtime version.

## Description

<!-- Clearly describe the bug
The Hash operation crashes when... -->

## Steps to Reproduce

<!-- Provide code snippets or steps
1. Call `HashPasswordWithPBKDF2(...)`
2. With input `...`
3. Observe crash/unexpected result -->

## Expected Behavior

<!-- What should happen? -->

## Actual Behavior

<!-- What actually happened?
Exception: InvalidOperationException... -->

## Minimal Reproducible Example (MRE)

<!-- Paste a complete code snippet that reproduces the issue -->

## Error Logs / Stack Trace

<!-- Full exception stack trace if applicable -->

## Impact Assessment

- [ ] Affects security (authentication, encryption, memory handling)
- [ ] Affects performance
- [ ] Affects API compatibility
- [ ] Blocking (prevents normal use)

## Additional Context

<!-- Anything else relevant? -->
