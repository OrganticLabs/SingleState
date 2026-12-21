# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** (the repository's **Security → Report a vulnerability** button). Include:

- Affected commit SHA or version
- Steps to reproduce or a minimal synthetic proof-of-concept
- Potential impact (e.g., auth bypass, scope isolation, secret redaction, SQL/FTS injection, path traversal)

## Supported Versions

Only the latest release candidate / default branch receives security fixes.

## Security Model & Non-Goals

See [docs/security.md](docs/security.md) for the full threat model, token scoping, loopback-only defaults, fail-closed approval verification, and deliberate non-goals.
