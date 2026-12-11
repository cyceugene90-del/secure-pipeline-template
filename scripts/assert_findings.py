"""Read scanner reports and decide whether a pipeline stage should pass.

The secure pipeline uses this one script for every decision, so the logic that
fails a build is the same logic the canary proves. It only uses the Python
standard library, so the reusable workflow can run it on any runner without
installing anything.

Commands:

  gate          Fail if any finding is at or above the severity threshold.
  expect        Fail unless every expected rule or CVE id is present.
  summary       Print a Markdown summary of one report.
  matrix        Check the canary expectations and print the detection matrix.
  sbom          Check a CycloneDX SBOM and report its component count.
  check-ignores Fail if a suppression has no reason, no review date, or an
                expired review date.

Reports are treated as untrusted input. They are produced by tools that scan
code which may be hostile, so file size is capped, the JSON shape is checked,
and every string is escaped before it reaches a Markdown summary.
"""

import argparse
import datetime as dt
import fnmatch
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

MAX_REPORT_BYTES = 64 * 1024 * 1024
MAX_FIELD_CHARS = 200
MAX_TABLE_ROWS = 50

SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

TOOLS = ("gitleaks", "semgrep", "trivy", "pip-audit", "hadolint")


class ReportError(Exception):
    """The report could not be read or has an unexpected shape."""


@dataclass(frozen=True)
class Finding:
    tool: str
    rule_id: str
    severity: str
    location: str
    title: str = ""
    aliases: tuple = field(default_factory=tuple)

    def ids(self):
        return (self.rule_id,) + tuple(self.aliases)


# ---------------------------------------------------------------- helpers


def _text(value, limit=MAX_FIELD_CHARS):
    """Turn any JSON value into a bounded single-line string."""
    if value is None:
        return ""
    if not isinstance(value, (str, int, float)):
        value = json.dumps(value, sort_keys=True)[:limit]
    text = str(value).replace("\r", " ").replace("\n", " ")
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    return text


def _list(value):
    return value if isinstance(value, list) else []


def _dict(value):
    return value if isinstance(value, dict) else {}


def normalise_severity(value):
    text = _text(value).strip().upper()
    mapping = {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "ERROR": "HIGH",
        "MEDIUM": "MEDIUM",
        "MODERATE": "MEDIUM",
        "WARNING": "MEDIUM",
        "LOW": "LOW",
        "INFO": "LOW",
        "STYLE": "LOW",
        "NOTE": "LOW",
    }
    return mapping.get(text, "UNKNOWN")


def md_escape(value):
    """Escape a value for a Markdown table cell in a job summary."""
    text = _text(value)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for char in ("\\", "|", "`", "*", "_", "[", "]", "#", "!"):
        text = text.replace(char, "\\" + char)
    return text


def load_json(path):
    path = Path(path)
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ReportError(f"cannot read report {path}: {exc.strerror}") from None
    if size > MAX_REPORT_BYTES:
        raise ReportError(f"report {path} is {size} bytes, over the {MAX_REPORT_BYTES} byte cap")
    if size == 0:
        raise ReportError(f"report {path} is empty")
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ReportError(f"report {path} is not valid JSON: {type(exc).__name__}") from None


# ---------------------------------------------------------------- parsers


def parse_gitleaks(data):
    # Gitleaks has no severity. A committed secret is always treated as HIGH.
    if not isinstance(data, list):
        raise ReportError("gitleaks report must be a JSON array")
    findings = []
    for item in data:
        if not isinstance(item, dict):
            continue
        rule = _text(item.get("RuleID")) or "unknown-secret"
        location = f"{_text(item.get('File'))}:{_text(item.get('StartLine'))}"
        findings.append(Finding("gitleaks", rule, "HIGH", location, _text(item.get("Description"))))
    return findings


def parse_semgrep(data):
    data = _dict(data)
    if "results" not in data:
        raise ReportError("semgrep report has no 'results' key")
    findings = []
    for item in _list(data.get("results")):
        if not isinstance(item, dict):
            continue
        extra = _dict(item.get("extra"))
        start = _dict(item.get("start"))
        location = f"{_text(item.get('path'))}:{_text(start.get('line'))}"
        findings.append(
            Finding(
                "semgrep",
                _text(item.get("check_id")) or "unknown-rule",
                normalise_severity(extra.get("severity")),
                location,
                _text(extra.get("message")),
            )
        )
    return findings


def parse_trivy(data):
    data = _dict(data)
    if "Results" not in data and "SchemaVersion" not in data:
        raise ReportError("trivy report has neither 'Results' nor 'SchemaVersion'")
    findings = []
    for result in _list(data.get("Results")):
        if not isinstance(result, dict):
            continue
        target = _text(result.get("Target"))
        result_class = _text(result.get("Class"))
        for vuln in _list(result.get("Vulnerabilities")):
            if not isinstance(vuln, dict):
                continue
            package = _text(vuln.get("PkgName"))
            version = _text(vuln.get("InstalledVersion"))
            findings.append(
                Finding(
                    "trivy",
                    _text(vuln.get("VulnerabilityID")) or "unknown-vuln",
                    normalise_severity(vuln.get("Severity")),
                    f"{target} ({package} {version})",
                    _text(vuln.get("Title")),
                    aliases=tuple(
                        a for a in (package, f"class:{result_class}" if result_class else "") if a
                    ),
                )
            )
        for misconfig in _list(result.get("Misconfigurations")):
            if not isinstance(misconfig, dict):
                continue
            if _text(misconfig.get("Status")).upper() not in ("FAIL", ""):
                continue
            aliases = []
            for key in ("AVDID", "ID"):
                value = _text(misconfig.get(key))
                if value:
                    aliases.append(value)
            namespace = _text(misconfig.get("Namespace"))
            if namespace:
                aliases.append(namespace.rsplit(".", 1)[-1])
            rule = aliases[0] if aliases else "unknown-misconfig"
            line = _dict(misconfig.get("CauseMetadata")).get("StartLine")
            findings.append(
                Finding(
                    "trivy",
                    rule,
                    normalise_severity(misconfig.get("Severity")),
                    f"{target}:{_text(line)}",
                    _text(misconfig.get("Title")),
                    aliases=tuple(a for a in aliases[1:] if a != rule),
                )
            )
        for secret in _list(result.get("Secrets")):
            if not isinstance(secret, dict):
                continue
            findings.append(
                Finding(
                    "trivy",
                    _text(secret.get("RuleID")) or "unknown-secret",
                    normalise_severity(secret.get("Severity")),
                    f"{target}:{_text(secret.get('StartLine'))}",
                    _text(secret.get("Title")),
                )
            )
    return findings


def parse_pip_audit(data):
    # pip-audit reports no severity. A known vulnerability is treated as HIGH,
    # so it always fails the default gate unless it is suppressed.
    data = _dict(data)
    if "dependencies" not in data:
        raise ReportError("pip-audit report has no 'dependencies' key")
    findings = []
    for dep in _list(data.get("dependencies")):
        if not isinstance(dep, dict):
            continue
        name = _text(dep.get("name"))
        version = _text(dep.get("version"))
        for vuln in _list(dep.get("vulns")):
            if not isinstance(vuln, dict):
                continue
            aliases = tuple(_text(a) for a in _list(vuln.get("aliases")) if _text(a))
            findings.append(
                Finding(
                    "pip-audit",
                    _text(vuln.get("id")) or "unknown-vuln",
                    "HIGH",
                    f"{name} {version}",
                    "",
                    aliases=aliases + ((name,) if name else ()),
                )
            )
    return findings


def parse_hadolint(data):
    if not isinstance(data, list):
        raise ReportError("hadolint report must be a JSON array")
    findings = []
    for item in data:
        if not isinstance(item, dict):
            continue
        findings.append(
            Finding(
                "hadolint",
                _text(item.get("code")) or "unknown-rule",
                normalise_severity(item.get("level")),
                f"{_text(item.get('file'))}:{_text(item.get('line'))}",
                _text(item.get("message")),
            )
        )
    return findings


PARSERS = {
    "gitleaks": parse_gitleaks,
    "semgrep": parse_semgrep,
    "trivy": parse_trivy,
    "pip-audit": parse_pip_audit,
    "hadolint": parse_hadolint,
}


def load_findings(tool, path):
    if tool not in PARSERS:
        raise ReportError(f"unknown tool {tool!r}, expected one of {', '.join(TOOLS)}")
    # Some tools list the same finding more than once (pip-audit does when a
    # package is reached through more than one requirements path). Count each
    # finding once so the numbers in summaries mean something.
    unique = {}
    for finding in PARSERS[tool](load_json(path)):
        unique.setdefault(finding, None)
    return list(unique)


# ---------------------------------------------------------------- logic


def at_or_above(findings, threshold):
    limit = SEVERITY_RANK[threshold]
    return [f for f in findings if SEVERITY_RANK[f.severity] >= limit]


def matches(finding, pattern):
    pattern = pattern.lower()
    return any(fnmatch.fnmatchcase(i.lower(), pattern) for i in finding.ids())


def missing_expectations(findings, patterns, min_severity="UNKNOWN"):
    candidates = at_or_above(findings, min_severity)
    return [p for p in patterns if not any(matches(f, p) for f in candidates)]


def severity_counts(findings):
    counts = {name: 0 for name in reversed(SEVERITIES)}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def summary_markdown(tool, label, findings, threshold):
    counts = severity_counts(findings)
    blocking = at_or_above(findings, threshold)
    lines = [f"### {md_escape(label or tool)}", ""]
    status = "FAIL" if blocking else "PASS"
    lines.append(
        f"**{status}**: {len(blocking)} finding(s) at or above {threshold}, "
        f"{len(findings)} in total."
    )
    lines.append("")
    lines.append("| " + " | ".join(counts) + " |")
    lines.append("|" + "---|" * len(counts))
    lines.append("| " + " | ".join(str(v) for v in counts.values()) + " |")
    if findings:
        lines += ["", "| Severity | Blocks | Rule | Location | Title |", "|---|---|---|---|---|"]
        ordered = sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.location))
        limit = SEVERITY_RANK[threshold]
        for finding in ordered[:MAX_TABLE_ROWS]:
            blocks = "yes" if SEVERITY_RANK[finding.severity] >= limit else "no"
            lines.append(
                f"| {finding.severity} | {blocks} | {md_escape(finding.rule_id)} | "
                f"{md_escape(finding.location)} | {md_escape(finding.title)} |"
            )
        if len(ordered) > MAX_TABLE_ROWS:
            lines.append(f"\n{len(ordered) - MAX_TABLE_ROWS} more not shown.")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- canary matrix


def load_expectations(path):
    data = load_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("planted"), list):
        raise ReportError("expectations file needs a 'planted' list")
    threshold = _text(data.get("threshold", "HIGH")).upper()
    if threshold not in SEVERITY_RANK:
        raise ReportError(f"invalid threshold {threshold!r} in expectations")
    reports = data.get("reports")
    if not isinstance(reports, dict) or not reports:
        raise ReportError("expectations file needs a 'reports' mapping")
    for name, spec in reports.items():
        if not isinstance(spec, dict) or spec.get("tool") not in PARSERS or "file" not in spec:
            raise ReportError(f"report {name!r} needs a known 'tool' and a 'file'")
        if Path(spec["file"]).is_absolute() or ".." in Path(spec["file"]).parts:
            raise ReportError(f"report {name!r} file must be a relative path inside the reports folder")
    for item in data["planted"]:
        if not isinstance(item, dict) or not item.get("issue") or not item.get("stage"):
            raise ReportError("each planted issue needs 'issue' and 'stage'")
        if not isinstance(item.get("caught_by"), dict) or not item["caught_by"]:
            raise ReportError(f"planted issue {item.get('issue')!r} needs a 'caught_by' mapping")
        for report in item["caught_by"]:
            if report not in reports:
                raise ReportError(f"planted issue {item['issue']!r} names unknown report {report!r}")
    return threshold, reports, data["planted"]


def evaluate_matrix(reports_dir, expectations_path):
    """Return (ok, rows, stage_results, problems) for the canary run."""
    threshold, reports, planted = load_expectations(expectations_path)
    reports_dir = Path(reports_dir)
    loaded = {}
    problems = []
    for name, spec in reports.items():
        try:
            loaded[name] = load_findings(spec["tool"], reports_dir / spec["file"])
        except ReportError as exc:
            problems.append(f"{name}: {exc}")

    rows = []
    for item in planted:
        cells = {}
        for report in reports:
            patterns = _list(item["caught_by"].get(report)) if report in item["caught_by"] else []
            if report not in loaded:
                cells[report] = "no report" if patterns else ""
                continue
            optional = item.get("optional", [])
            if not patterns:
                cells[report] = ""
                continue
            hits = [f for f in loaded[report] if any(matches(f, p) for p in patterns)]
            if hits:
                top = max(hits, key=lambda f: SEVERITY_RANK[f.severity])
                cells[report] = f"caught ({top.severity})"
            elif report in optional:
                cells[report] = "missed (expected)"
            else:
                cells[report] = "MISSED"
                problems.append(f"{item['issue']}: not reported by {report}")
        rows.append((item["issue"], item["stage"], cells))

    stage_results = {}
    for name, spec in reports.items():
        stage = spec.get("stage", name)
        if name not in loaded:
            continue
        blocking = len(at_or_above(loaded[name], threshold))
        stage_results.setdefault(stage, {})[name] = blocking
    for stage, per_report in stage_results.items():
        if spec_gates(reports, stage) and sum(per_report.values()) == 0:
            problems.append(f"stage {stage} would pass the {threshold} gate, but the canary expects it to fail")
    return not problems, threshold, list(reports), rows, stage_results, problems


def spec_gates(reports, stage):
    return any(spec.get("stage", name) == stage and spec.get("gates", True) for name, spec in reports.items())


def matrix_markdown(threshold, report_names, rows, stage_results, problems):
    lines = ["### Canary detection matrix", ""]
    lines.append("| Planted issue | Stage | " + " | ".join(md_escape(r) for r in report_names) + " |")
    lines.append("|---|---|" + "---|" * len(report_names))
    for issue, stage, cells in rows:
        lines.append(
            f"| {md_escape(issue)} | {md_escape(stage)} | "
            + " | ".join(md_escape(cells.get(r, "")) for r in report_names)
            + " |"
        )
    lines += ["", f"### Would each stage fail the {threshold} gate?", "", "| Stage | Blocking findings | Result |", "|---|---|---|"]
    for stage, per_report in stage_results.items():
        total = sum(per_report.values())
        detail = ", ".join(f"{md_escape(k)}: {v}" for k, v in per_report.items())
        lines.append(f"| {md_escape(stage)} | {detail} | {'fails as expected' if total else 'PASSES'} |")
    lines.append("")
    if problems:
        lines.append("**Canary FAILED.** Problems:")
        lines += [f"- {md_escape(p)}" for p in problems]
    else:
        lines.append("**Canary passed.** Every planted issue was caught and every stage would have blocked the build.")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- sbom


def sbom_components(path):
    data = _dict(load_json(path))
    if data.get("bomFormat") != "CycloneDX":
        raise ReportError("SBOM is not CycloneDX JSON")
    components = []
    for comp in _list(data.get("components")):
        if not isinstance(comp, dict):
            continue
        components.append((_text(comp.get("name")), _text(comp.get("version")), _text(comp.get("type"))))
    return _text(data.get("specVersion")), components


# ---------------------------------------------------------------- suppressions

IGNORE_REASON = re.compile(r"\breason:\s*\S", re.IGNORECASE)
IGNORE_DATE = re.compile(r"\breview-by:\s*(\d{4}-\d{2}-\d{2})\b", re.IGNORECASE)


def check_ignore_file(path, today=None):
    """Every suppression must sit under a comment with a reason and review date.

    Returns a list of problems. A missing file is fine (nothing suppressed).
    """
    today = today or dt.date.today()
    path = Path(path)
    if not path.exists():
        return []
    if path.stat().st_size > 1024 * 1024:
        return [f"{path}: file is too large to be a reviewed suppression list"]
    problems = []
    comment = []
    for number, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = raw.strip()
        if not line:
            comment = []
            continue
        if line.startswith("#"):
            comment.append(line)
            continue
        context = " ".join(comment)
        entry = _text(line, 80)
        if not IGNORE_REASON.search(context):
            problems.append(f"{path}:{number}: '{entry}' has no 'reason:' comment above it")
        match = IGNORE_DATE.search(context)
        if not match:
            problems.append(f"{path}:{number}: '{entry}' has no 'review-by: YYYY-MM-DD' comment above it")
        else:
            try:
                review_by = dt.date.fromisoformat(match.group(1))
            except ValueError:
                problems.append(f"{path}:{number}: '{entry}' has an invalid review date {match.group(1)}")
            else:
                if review_by < today:
                    problems.append(f"{path}:{number}: '{entry}' expired on {review_by}, review it again")
    return problems


def load_ignore_ids(path):
    """Read plain ids (CVE, GHSA, rule ids) from a .trivyignore style file."""
    path = Path(path)
    if not path.exists():
        return set()
    ids = set()
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            ids.add(line.split()[0].lower())
    return ids


def apply_ignores(findings, ignore_ids):
    if not ignore_ids:
        return findings
    return [f for f in findings if not any(i.lower() in ignore_ids for i in f.ids())]


# ---------------------------------------------------------------- cli


def _severity_arg(value):
    value = value.upper()
    if value not in SEVERITY_RANK:
        raise argparse.ArgumentTypeError(f"severity must be one of {', '.join(SEVERITIES)}")
    return value


def build_parser():
    parser = argparse.ArgumentParser(description="Check scanner reports for the secure pipeline.")
    sub = parser.add_subparsers(dest="command", required=True)

    def report_args(p):
        p.add_argument("--tool", required=True, choices=TOOLS)
        p.add_argument("--report", required=True)
        p.add_argument("--ignore-file", help="ids to suppress (.trivyignore format)")

    gate = sub.add_parser("gate", help="fail on findings at or above a threshold")
    report_args(gate)
    gate.add_argument("--threshold", type=_severity_arg, default="HIGH")

    expect = sub.add_parser("expect", help="fail unless expected ids are present")
    report_args(expect)
    expect.add_argument("--rule", action="append", required=True, help="id or glob, repeatable")
    expect.add_argument("--min-severity", type=_severity_arg, default="UNKNOWN")

    summary = sub.add_parser("summary", help="print a Markdown summary")
    report_args(summary)
    summary.add_argument("--threshold", type=_severity_arg, default="HIGH")
    summary.add_argument("--label", default="")

    matrix = sub.add_parser("matrix", help="check the canary and print the detection matrix")
    matrix.add_argument("--reports-dir", required=True)
    matrix.add_argument("--expectations", required=True)
    matrix.add_argument("--json-out", help="also write the matrix as JSON")

    sbom = sub.add_parser("sbom", help="check a CycloneDX SBOM")
    sbom.add_argument("--report", required=True)
    sbom.add_argument("--min-components", type=int, default=1)
    sbom.add_argument("--expect-component", action="append", default=[], help="name or name@version")

    ignores = sub.add_parser("check-ignores", help="check suppression files for reasons and dates")
    ignores.add_argument("files", nargs="+")
    ignores.add_argument("--today", help="override today's date (YYYY-MM-DD), for tests")
    return parser


def main(argv=None, out=None):
    out = out or sys.stdout
    args = build_parser().parse_args(argv)
    try:
        return _run(args, out)
    except ReportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _run(args, out):
    if args.command in ("gate", "expect", "summary"):
        findings = load_findings(args.tool, args.report)
        if args.ignore_file:
            findings = apply_ignores(findings, load_ignore_ids(args.ignore_file))

    if args.command == "gate":
        blocking = at_or_above(findings, args.threshold)
        for finding in blocking:
            print(f"{finding.severity} {finding.rule_id} {finding.location}", file=out)
        print(f"{args.tool}: {len(blocking)} finding(s) at or above {args.threshold}", file=out)
        return 1 if blocking else 0

    if args.command == "expect":
        missing = missing_expectations(findings, args.rule, args.min_severity)
        for pattern in missing:
            print(f"{args.tool}: expected {pattern} but it was not reported", file=out)
        if not missing:
            print(f"{args.tool}: all {len(args.rule)} expected finding(s) present", file=out)
        return 1 if missing else 0

    if args.command == "summary":
        out.write(summary_markdown(args.tool, args.label, findings, args.threshold))
        return 0

    if args.command == "matrix":
        ok, threshold, names, rows, stages, problems = evaluate_matrix(args.reports_dir, args.expectations)
        out.write(matrix_markdown(threshold, names, rows, stages, problems))
        if args.json_out:
            payload = {
                "ok": ok,
                "threshold": threshold,
                "rows": [{"issue": i, "stage": s, "cells": c} for i, s, c in rows],
                "stages": stages,
                "problems": problems,
            }
            Path(args.json_out).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return 0 if ok else 1

    if args.command == "sbom":
        spec, components = sbom_components(args.report)
        print(f"CycloneDX {spec}: {len(components)} component(s)", file=out)
        failed = len(components) < args.min_components
        if failed:
            print(f"expected at least {args.min_components} component(s)", file=out)
        for wanted in args.expect_component:
            name, _, version = wanted.partition("@")
            found = any(
                n.lower() == name.lower() and (not version or v == version) for n, v, _ in components
            )
            if not found:
                print(f"expected component {wanted} is not in the SBOM", file=out)
                failed = True
        return 1 if failed else 0

    if args.command == "check-ignores":
        today = dt.date.fromisoformat(args.today) if args.today else None
        problems = []
        for path in args.files:
            problems += check_ignore_file(path, today)
        for problem in problems:
            print(problem, file=out)
        if not problems:
            print("all suppressions have a reason and a current review date", file=out)
        return 1 if problems else 0

    raise AssertionError("unreachable")


if __name__ == "__main__":
    sys.exit(main())
