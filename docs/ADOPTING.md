# Adopting the pipeline in another repository

This page explains how to add the secure pipeline to your own repository and what each option does.

## The short version

Create `.github/workflows/security-pipeline.yml` in your repository:

```yaml
name: Security pipeline

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  security:
    uses: cyceugene90-del/secure-pipeline-template/.github/workflows/secure-pipeline.yml@<commit-sha>
    permissions:
      contents: read
      security-events: write
    with:
      dockerfile: Dockerfile
      python-requirements: requirements.txt
```

Replace `<commit-sha>` with the full commit SHA of the version you want. I recommend a SHA rather than a branch or tag, because a SHA cannot be moved to point at different code later. Dependabot can keep it current for you if you have a `github-actions` entry in your `dependabot.yml`.

The `security-events: write` permission is only used to upload SARIF to code scanning. If you turn `upload-sarif` off, you can leave it out.

## What runs

Each stage is its own job, so one slow or failing stage does not hide the others.

| Stage | Tools | What it looks for |
|---|---|---|
| `secrets` | Gitleaks | Credentials in the code and in the full git history |
| `sast` | Semgrep (`p/python`, `p/secrets`, `p/owasp-top-ten`) | Risky code patterns such as injection and unsafe `eval` |
| `dependencies` | Trivy filesystem scan, pip-audit | Dependencies with known vulnerabilities |
| `config` | Trivy config scan, hadolint | Dockerfile and infrastructure as code misconfiguration |
| `image` | Docker build, Trivy image scan | Vulnerable packages in the built container image |
| `sbom` | Trivy (CycloneDX) | A software bill of materials, kept as a build artifact |

Every stage writes a short summary to the job summary page, keeps its raw reports as an artifact, uploads SARIF to the Security tab (where enabled) and then decides pass or fail with the same checker script (`scripts/assert_findings.py`).

## Options

| Input | Default | What it does |
|---|---|---|
| `stages` | all six | Comma-separated list of stages to run, for example `secrets,sast,dependencies` |
| `fail-on-severity` | `HIGH` | The lowest severity that fails the build: `LOW`, `MEDIUM`, `HIGH` or `CRITICAL` |
| `source-path` | `.` | Folder to scan, relative to the repository root |
| `dockerfile` | `Dockerfile` | Dockerfile to build for the image and SBOM stages. Leave it empty if you have no container. |
| `build-context` | `.` | Docker build context |
| `python-requirements` | empty | Space-separated requirements files for pip-audit. Empty skips pip-audit (Trivy still checks dependencies). |
| `ignore-unfixed` | `true` | Do not fail on vulnerabilities that have no fixed version yet |
| `enforce` | `true` | Fail the stage when findings reach the threshold. Only the canary turns this off. |
| `upload-sarif` | `true` | Upload results to GitHub code scanning |
| `source-artifact` | empty | Scan an artifact from the same run instead of the repository. The canary uses this. |
| `artifact-prefix` | `spt` | Prefix for the report artifacts, so you can call the workflow twice in one run |

All inputs are validated before anything runs. Paths must be relative and stay inside the repository.

## How severities are compared

Each tool reports severity differently, so the checker maps them onto one scale:

- Trivy already uses `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` and `UNKNOWN`.
- Semgrep `ERROR` counts as `HIGH`, `WARNING` as `MEDIUM` and `INFO` as `LOW`.
- hadolint `error` counts as `HIGH`, `warning` as `MEDIUM`, and `info` and `style` as `LOW`.
- Gitleaks and pip-audit do not report severity. Any leaked secret or known vulnerable package counts as `HIGH`, so it fails the default gate.
- `UNKNOWN` never fails the build unless you set the threshold that low on purpose, which the workflow does not allow.

## Suppressing a finding

Sometimes a finding is a false positive, or a risk that has been accepted. The pipeline supports two suppression files at the root of your repository:

- `.trivyignore` for Trivy ids (CVE, GHSA or misconfiguration ids such as `DS-0026`). The pip-audit gate reads the same file, so one entry covers both dependency scanners.
- `.gitleaksignore` for Gitleaks finding fingerprints.

Every entry must have a comment block directly above it with a reason and a review date:

```
# reason: the vulnerable function is never called, see issue 42.
# review-by: 2027-03-31
CVE-2026-00000
```

The pipeline fails if an entry has no reason, no review date, or a review date that has passed. The idea is that a suppression is a decision someone made, and decisions should be revisited.

Inline `gitleaks:allow` comments are deliberately ignored, because they skip this review.

## Private repositories

GitHub code scanning is free for public repositories only. On a private repository without GitHub Advanced Security, set `upload-sarif: false`, or use `${{ !github.event.repository.private }}` as this repository does. The reports and job summaries still work.

## How the workflow finds its own scripts

The reusable workflow uses GitHub's same-repository syntax (`uses: $/.github/actions/setup-tools`), so the helper action and the checker script always come from the exact commit you pinned, not from the calling repository. This needs runner version 2.336.0 or newer, which GitHub-hosted runners already have.

## Proving it works in your repository

A green pipeline only means that the scanners found nothing they know about. If you want to check that the scanners are actually wired up in your setup, copy `canary.yml`, `canary/expectations.json` and `scripts/make_canary_fixtures.py` from this repository. The canary writes fixtures with known problems, runs the pipeline against them and fails if any stage stays quiet.
