# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability reporting instead: **Security, then Report a vulnerability** on this repository. I will acknowledge reports within a week.

## Scope

This is a personal project that other people may copy into their own repositories, so problems in the reusable workflow matter most. Relevant reports include:

- script injection or privilege escalation through the reusable workflow inputs
- a way to make a stage pass when it should fail (for example, a report shape that the checker silently ignores)
- secrets exposed in logs, reports or artifacts
- tampering with the scanner downloads that the checksum check would not catch

## How the project protects itself

- Scanner binaries are downloaded from their official releases and checked against SHA-256 values committed in `.github/actions/setup-tools/action.yml`. Python tools are installed from hash-locked requirement files.
- No third-party actions are used for scanning. The only actions are GitHub's own, pinned to full commit SHAs and kept current by Dependabot.
- Workflow inputs are validated and passed to scripts through environment variables, never inline.
- Permissions are read-only by default. Only the scan jobs that upload SARIF ask for `security-events: write`.
- The canary fixtures, including the fake credentials, are generated at runtime and never committed.
- `security.yml` runs Bandit, pip-audit, Semgrep and actionlint on every change and once a week.
