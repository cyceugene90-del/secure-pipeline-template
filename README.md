# secure-pipeline-template

![pipeline](https://github.com/cyceugene90-del/secure-pipeline-template/actions/workflows/pipeline.yml/badge.svg)
![canary](https://github.com/cyceugene90-del/secure-pipeline-template/actions/workflows/canary.yml/badge.svg)
![ci](https://github.com/cyceugene90-del/secure-pipeline-template/actions/workflows/ci.yml/badge.svg)
![security](https://github.com/cyceugene90-del/secure-pipeline-template/actions/workflows/security.yml/badge.svg)
![license](https://img.shields.io/badge/license-MIT-green)

This is a reusable GitHub Actions security pipeline that I can drop into any of my repositories with a few lines of YAML. It scans for secrets, risky code, vulnerable dependencies, Dockerfile mistakes and vulnerable container images, and it produces a software bill of materials.

There are plenty of pipelines like this already. What I wanted to add is proof. In detection engineering, I do not trust a detection rule until I have seen it fire on a real attack. I think the same applies to security scanners in CI. A green pipeline tells you nothing if the scanner was misconfigured, pointed at the wrong folder or quietly skipped. So this repository has a canary: a second workflow that plants known problems and fails if any stage stays quiet.

## Overview

```
                                ┌─► secrets       Gitleaks (code and git history)
                                ├─► sast          Semgrep (python, secrets, OWASP Top 10)
 your repo ──► validate inputs ─┼─► dependencies  Trivy filesystem scan, pip-audit
                                ├─► config        Trivy config scan, hadolint
                                ├─► image         docker build, Trivy image scan
                                └─► sbom          CycloneDX SBOM (Trivy), kept as an artifact

 Each stage writes a job summary, keeps its raw reports as artifacts, uploads
 SARIF to the Security tab, then passes or fails through one checker script.
```

The pieces:

- [`.github/workflows/secure-pipeline.yml`](.github/workflows/secure-pipeline.yml) is the reusable workflow. Each stage is its own job.
- [`.github/actions/setup-tools`](.github/actions/setup-tools/action.yml) installs the scanners. It downloads pinned releases and checks each one against a SHA-256 committed in the repository, and it installs the Python tools from hash-locked requirement files. I chose not to use third-party scanner actions, because a CI security tool is a very attractive supply chain target.
- [`scripts/assert_findings.py`](scripts/assert_findings.py) reads every tool's JSON report. It is the only thing that decides whether a stage passes, both for real projects and for the canary, so the canary tests the same logic that gates a build.
- [`app/`](app) is a small Flask service with a hardened Dockerfile (base image pinned by digest, non-root user, no pip in the final image, health check). It is the clean target, and the pipeline must pass on it.
- [`.github/workflows/canary.yml`](.github/workflows/canary.yml) generates intentionally vulnerable fixtures, runs the same pipeline against them, and checks that every planted issue was caught.

## What I wanted to find out

1. Can I build a pipeline that someone else can adopt in a few lines, without giving up control over what runs in it?
2. Does every stage actually catch the kind of problem it is there for, and which tool catches which problem?
3. How noisy is it on a small, carefully built app?

## How I tested it

The canary writes these fixtures at runtime, from fragments, into a temporary folder. Nothing risky is committed, which keeps GitHub push protection and secret scanning happy, and the fake credentials are random on every run.

| Planted issue | Stage that must catch it |
|---|---|
| A fake AWS access key and a fake GitHub token | secrets |
| `eval()` on request input | sast |
| SQL built by string concatenation | sast |
| PyYAML 5.3.1 (CVE-2020-14343) | dependencies, image |
| A Dockerfile that runs as root | config |
| A Dockerfile that uses the `latest` tag | config |
| An end-of-life base image (`python:3.6-slim`) | image |

The canary runs the pipeline in report-only mode, then [`canary/expectations.json`](canary/expectations.json) is checked against the reports. The canary fails if a planted issue is missing from a report, or if any stage would have passed the `HIGH` gate. It runs on every push and once a week, so it should also notice if a scanner update changes a rule id or drops a check.

The checker has its own tests with real reports that I generated locally from each tool, plus hostile inputs: broken and oversized JSON, deeply nested JSON, junk entries inside valid reports and Markdown or HTML injection in file names that end up in the job summary.

## Results

From real runs on 11 December 2026 (full details in [RESULTS.md](RESULTS.md)):

- Every planted issue was caught, and every stage would have blocked the build.
- The clean sample app produced zero findings of any severity across all seven reports.
- The whole pipeline took 45 seconds of wall clock time on the clean app and 69 seconds on the canary, because the stages run in parallel.
- Overlap between tools helped. Gitleaks caught a fake GitHub token that Semgrep's secret rules missed, and Semgrep flagged a root Dockerfile that I had only planned for Trivy and hadolint to catch.
- Being caught is not the same as blocking. The `latest` tag was only ever reported as `MEDIUM`, so on its own it would not stop a build at the default `HIGH` threshold.
- Building it found real problems in my own setup: the newest official Python base image already had 12 fixable `HIGH` vulnerabilities, and Semgrep itself pins two dependencies with known vulnerabilities.

## Using it in your own repository

```yaml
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

[docs/ADOPTING.md](docs/ADOPTING.md) explains every option, how severities from different tools are compared, and how to suppress a finding.

## Suppression with accountability

Every pipeline needs a way to accept a risk or silence a false positive. The problem is that suppressions tend to be added once and never looked at again. Here, each entry in `.trivyignore` or `.gitleaksignore` must have a `reason:` and a `review-by:` date in a comment above it, and the pipeline fails when an entry has neither or when its date has passed. Inline `gitleaks:allow` comments are ignored for the same reason.

## Limitations

- Scanners only find what their rules and databases know about. A green pipeline means "no known issues found", not "secure".
- The canary fixtures are deliberately simple. They prove that each stage is wired up and working, not that it catches subtle bugs.
- Severity is not the same across tools. I map them onto one scale (see [ADOPTING.md](docs/ADOPTING.md)), but a `HIGH` from Semgrep and a `HIGH` from Trivy do not mean the same thing.
- By default the pipeline does not fail on vulnerabilities that have no fix yet. That is a practical choice to keep the gate actionable, and it can be turned off.
- Gitleaks and pip-audit do not report severity, so any finding from them fails the default gate.
- Code scanning (the Security tab) is only free for public repositories.

## Ideas for later

- Call the pipeline from my other repositories (dogfooding).
- Add an IaC sample (Terraform or Kubernetes manifests) to the clean app and the canary.
- Sign the image and the SBOM with Sigstore.

## Running the tests locally

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r app/requirements-dev.txt
python -m pytest -q tests
cd app && python -m pytest -q tests
```

## Disclaimer

This is a personal project. All test data is synthetic and the fake credentials in the canary are random strings that are not valid anywhere. Use it at your own risk.
