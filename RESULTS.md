# Results

All numbers on this page come from real GitHub Actions runs on 11 December 2026, on commit `b7a1bed`, on GitHub's free `ubuntu-latest` runners:

- [Pipeline run 48808457298](https://github.com/cyceugene90-del/secure-pipeline-template/actions/runs/48808457298) (the clean sample app)
- [Canary run 48808461002](https://github.com/cyceugene90-del/secure-pipeline-template/actions/runs/48808461002) (the planted problems)

Tool versions: Gitleaks 8.30.1, Semgrep 1.189.0, Trivy 0.77.0, pip-audit 2.10.1, hadolint 2.16.1. The gate threshold was `HIGH` in both runs. The vulnerability databases change every day, so a run next month will give different counts for the image scans.

## Did every planted issue get caught?

Yes. Every planted issue was reported by at least one tool, and every stage would have failed the build.

| Planted issue | Stage | Gitleaks | Semgrep | Trivy fs | pip-audit | Trivy config | hadolint | Trivy image |
|---|---|---|---|---|---|---|---|---|
| Fake AWS access key | secrets | HIGH | HIGH | | | | | |
| Fake GitHub token | secrets | HIGH | missed | | | | | |
| `eval()` on request input | sast | | HIGH | | | | | |
| SQL built by string concatenation | sast | | HIGH | | | | | |
| PyYAML 5.3.1 (CVE-2020-14343) | dependencies | | | CRITICAL | HIGH | | | CRITICAL |
| Container runs as root | config | | HIGH | | | HIGH | MEDIUM | |
| `latest` tag on the base image | config | | | | | MEDIUM | MEDIUM | |
| End-of-life base image (`python:3.6-slim`) | image | | | | | | | CRITICAL |

The table shows the highest severity each tool gave to the issue. An empty cell means that tool is not meant to look for that kind of issue.

Findings at or above `HIGH`, per stage, in the canary run:

| Stage | Blocking findings |
|---|---|
| secrets | Gitleaks: 3 |
| sast | Semgrep: 6 |
| dependencies | Trivy: 2, pip-audit: 3 |
| config | Trivy: 3, hadolint: 0 |
| image | Trivy: 282 (864 in total) |

## What I noticed

**Overlap is useful, but it is not complete.** Semgrep's `p/secrets` rules caught the fake AWS key, but not the fake GitHub token. Gitleaks caught both. Semgrep also flagged the root Dockerfile, which I had not planned for. Having two tools on the same problem is a cheap way to cover each one's blind spots.

**A planted issue being caught is not the same as it blocking the build.** The `latest` tag was reported by both Trivy (`DS-0001`) and hadolint (`DL3007`), but only as `MEDIUM`. On its own, it would not stop a build with the default `HIGH` threshold. The config stage still failed, because of the root user and a missing `--no-install-recommends`. hadolint never blocks at `HIGH` at all, because its most serious level for these rules is a warning, which I map to `MEDIUM`. If unpinned base images matter to you, set the threshold to `MEDIUM` or suppress what you accept.

**Tools disagree about severity.** PyYAML 5.3.1 is `CRITICAL` in Trivy and `HIGH` in my checker for pip-audit, because pip-audit does not report severity at all. Semgrep reported the same `eval()` line twice, once as `HIGH` (a Flask rule) and once as `MEDIUM` (a Django rule).

**An old image is very noisy.** The end-of-life image produced 864 vulnerability findings, 282 of them `HIGH` or `CRITICAL`. Nobody is going to triage that list line by line. The only sensible fix is a newer base image.

## How noisy is it on the clean app?

The sample app produced **zero findings of any severity** in all seven reports (Gitleaks, Semgrep, Trivy filesystem, pip-audit, Trivy config, hadolint and Trivy image).

It was not zero on the first try. These are the things the pipeline and my own security workflow found on this repository while I was building it:

- The newest official `python:3.13-slim` image already had 12 fixable `HIGH` findings when I checked it locally on 6 December 2026 (OpenSSL and zstd in Debian, plus urllib3, msgpack and setuptools in the Python packages that ship with the image). The hardened Dockerfile applies Debian security updates and removes pip from the final image, and the image scan in CI now reports nothing.
- Semgrep raised 4 `MEDIUM` findings because my Dependabot configuration had no cooldown period. I added a 7 day cooldown, so a new release is only proposed once it has been public for a week.
- Semgrep's `github-actions-mutable-action-tag` rule flagged the `uses: $/.github/actions/setup-tools` lines. This is a false positive: GitHub's `$/` syntax runs the helper from the exact commit of the workflow, and the run logs confirm it resolved to a full commit SHA. I suppressed it inline with a comment that explains why.
- pip-audit found 6 known vulnerabilities in Semgrep's own dependencies (`mcp` 1.29.0 and `wcmatch` 8.5.2). Semgrep 1.189.0 pins those versions, so I cannot upgrade them. They affect MCP transports and slow file name matching, neither of which a `semgrep scan` in CI uses. They are suppressed with a reason and a review date, using the same rules as everything else.

Note that the clean pipeline runs with `ignore-unfixed: true`, so vulnerabilities without a fixed version yet are not counted. The canary runs with it turned off.

## How long does it take?

Each stage is a separate job, so they run at the same time. Times below are per job, including setup and tool download.

| Stage | Clean app | Canary |
|---|---|---|
| Validate inputs | 4 s | 3 s |
| secrets (Gitleaks) | 12 s | 10 s |
| sast (Semgrep) | 32 s | 29 s |
| dependencies (Trivy, pip-audit) | 34 s | 43 s |
| config (Trivy, hadolint) | 13 s | 11 s |
| image (build and Trivy) | 39 s | 31 s |
| sbom (build and Trivy) | 31 s | 20 s |
| Write fixtures and verify | | 6 s and 8 s |
| **Wall clock, first job start to last job end** | **45 s** | **69 s** |

For comparison, the test job in CI takes 13 seconds, and the jobs in my security workflow take 11 to 31 seconds. A full security pipeline that adds about a minute to a pull request seems like a fair trade to me.

## SBOM

| Target | Format | Components |
|---|---|---|
| Clean app image | CycloneDX 1.7 | 96 |
| Canary image | CycloneDX 1.7 | 120 |

The canary check also confirms that the SBOM lists `pyyaml` at version 5.3.1, so the SBOM can be used to answer "where do we run the vulnerable version?".

## What this does not show

- The fixtures are simple and obvious on purpose. They show that each scanner is wired up and working, not how well it finds subtle bugs.
- The clean app is tiny. A real application would have more dependencies and almost certainly some findings.
- Code scanning (the Security tab) only works on public repositories, so these runs did not upload SARIF. That part is checked again after the repository goes public.
