import datetime as dt
import io
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import assert_findings as af  # noqa: E402

DATA = ROOT / "tests" / "data" / "canary"
EXPECTATIONS = ROOT / "canary" / "expectations.json"


def run(*argv):
    out = io.StringIO()
    code = af.main(list(argv), out=out)
    return code, out.getvalue()


def write(tmp_path, name, payload):
    path = tmp_path / name
    path.write_text(payload if isinstance(payload, str) else json.dumps(payload), encoding="utf-8")
    return path


# ------------------------------------------------------------ parsers on real reports


def test_gitleaks_real_report():
    findings = af.load_findings("gitleaks", DATA / "gitleaks.json")
    rules = {f.rule_id for f in findings}
    assert {"aws-access-token", "github-pat"} <= rules
    assert all(f.severity == "HIGH" for f in findings)


def test_trivy_config_real_report_uses_new_ids():
    findings = af.load_findings("trivy", DATA / "trivy-config.json")
    root = [f for f in findings if "DS-0002" in f.ids()]
    assert root and root[0].severity == "HIGH"
    assert "DS002" in root[0].ids()


def test_trivy_fs_real_report_has_pyyaml_cve():
    findings = af.load_findings("trivy", DATA / "trivy-fs.json")
    assert any(f.rule_id == "CVE-2020-14343" and f.severity == "CRITICAL" for f in findings)


def test_trivy_image_report_marks_os_packages():
    findings = af.load_findings("trivy", DATA / "trivy-image.json")
    assert any("class:os-pkgs" in f.ids() for f in findings)
    assert any("class:lang-pkgs" in f.ids() for f in findings)


def test_pip_audit_aliases_include_cve():
    findings = af.load_findings("pip-audit", DATA / "pip-audit.json")
    assert any("CVE-2020-14343" in f.ids() for f in findings)
    assert all(f.severity == "HIGH" for f in findings)


def test_hadolint_levels_are_mapped():
    findings = af.load_findings("hadolint", DATA / "hadolint.json")
    by_code = {f.rule_id: f.severity for f in findings}
    assert by_code["DL3002"] == "MEDIUM"
    assert by_code["DL3007"] == "MEDIUM"
    assert by_code["DL3015"] == "LOW"


def test_semgrep_error_is_high():
    findings = af.load_findings("semgrep", DATA / "semgrep.json")
    assert findings and findings[0].severity == "HIGH"


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("CRITICAL", "CRITICAL"),
        ("error", "HIGH"),
        ("Warning", "MEDIUM"),
        ("moderate", "MEDIUM"),
        ("info", "LOW"),
        ("style", "LOW"),
        ("", "UNKNOWN"),
        (None, "UNKNOWN"),
        ({"x": 1}, "UNKNOWN"),
        ("SEVERE", "UNKNOWN"),
    ],
)
def test_normalise_severity(raw, expected):
    assert af.normalise_severity(raw) == expected


# ------------------------------------------------------------ gate


def test_gate_fails_on_canary_dependency_report():
    code, out = run("gate", "--tool", "trivy", "--report", str(DATA / "trivy-fs.json"))
    assert code == 1
    assert "CVE-2020-14343" in out


def test_gate_respects_threshold(tmp_path):
    report = write(tmp_path, "h.json", [{"code": "DL3007", "level": "warning", "file": "D", "line": 1}])
    assert run("gate", "--tool", "hadolint", "--report", str(report), "--threshold", "HIGH")[0] == 0
    assert run("gate", "--tool", "hadolint", "--report", str(report), "--threshold", "MEDIUM")[0] == 1


def test_gate_passes_on_clean_reports(tmp_path):
    assert run("gate", "--tool", "gitleaks", "--report", str(write(tmp_path, "g.json", [])))[0] == 0
    clean_trivy = write(tmp_path, "t.json", {"SchemaVersion": 2, "Results": []})
    assert run("gate", "--tool", "trivy", "--report", str(clean_trivy))[0] == 0
    clean_semgrep = write(tmp_path, "s.json", {"results": [], "errors": []})
    assert run("gate", "--tool", "semgrep", "--report", str(clean_semgrep))[0] == 0


def test_gate_ignores_passed_misconfigurations(tmp_path):
    report = write(
        tmp_path,
        "c.json",
        {"Results": [{"Target": "Dockerfile", "Misconfigurations": [{"ID": "DS-0002", "Severity": "HIGH", "Status": "PASS"}]}]},
    )
    assert run("gate", "--tool", "trivy", "--report", str(report))[0] == 0


def test_gate_applies_ignore_file(tmp_path):
    ignore = write(tmp_path, ".trivyignore", "# reason: test. review-by: 2099-01-01\nCVE-2020-14343\n")
    code, _ = run("gate", "--tool", "pip-audit", "--report", str(DATA / "pip-audit.json"), "--ignore-file", str(ignore))
    # PyYAML 5.3.1 has more than one advisory, so ignoring one CVE is not enough.
    findings = af.apply_ignores(af.load_findings("pip-audit", DATA / "pip-audit.json"), af.load_ignore_ids(ignore))
    assert all("CVE-2020-14343" not in f.ids() for f in findings)
    assert code == (1 if findings else 0)


def test_unknown_severity_does_not_block_at_low():
    finding = af.Finding("trivy", "X", "UNKNOWN", "here")
    assert af.at_or_above([finding], "LOW") == []
    assert af.at_or_above([finding], "UNKNOWN") == [finding]


# ------------------------------------------------------------ expect


def test_expect_with_globs_and_aliases():
    code, out = run("expect", "--tool", "pip-audit", "--report", str(DATA / "pip-audit.json"), "--rule", "CVE-2020-14343", "--rule", "pyyaml")
    assert code == 0, out
    code, out = run("expect", "--tool", "gitleaks", "--report", str(DATA / "gitleaks.json"), "--rule", "aws-*")
    assert code == 0, out


def test_expect_reports_missing(tmp_path):
    code, out = run("expect", "--tool", "gitleaks", "--report", str(DATA / "gitleaks.json"), "--rule", "slack-token")
    assert code == 1
    assert "slack-token" in out


def test_expect_min_severity():
    code, _ = run("expect", "--tool", "hadolint", "--report", str(DATA / "hadolint.json"), "--rule", "DL3007", "--min-severity", "HIGH")
    assert code == 1


# ------------------------------------------------------------ hostile and broken reports


@pytest.mark.parametrize(
    "tool,payload",
    [
        ("gitleaks", {"not": "a list"}),
        ("semgrep", []),
        ("semgrep", {"no_results": True}),
        ("trivy", ["x"]),
        ("trivy", {"other": 1}),
        ("pip-audit", {"deps": []}),
        ("hadolint", {"a": 1}),
    ],
)
def test_wrong_shapes_are_rejected(tmp_path, tool, payload):
    code, _ = run("gate", "--tool", tool, "--report", str(write(tmp_path, "r.json", payload)))
    assert code == 2


def test_empty_and_invalid_and_missing_reports(tmp_path):
    assert run("gate", "--tool", "trivy", "--report", str(write(tmp_path, "e.json", "")))[0] == 2
    assert run("gate", "--tool", "trivy", "--report", str(write(tmp_path, "b.json", "{not json")))[0] == 2
    assert run("gate", "--tool", "trivy", "--report", str(tmp_path / "missing.json"))[0] == 2
    bad_utf8 = tmp_path / "u.json"
    bad_utf8.write_bytes(b"\xff\xfe\x00{")
    assert run("gate", "--tool", "trivy", "--report", str(bad_utf8))[0] == 2


def test_deeply_nested_json_is_rejected(tmp_path):
    report = write(tmp_path, "deep.json", "[" * 100000 + "]" * 100000)
    assert run("gate", "--tool", "gitleaks", "--report", str(report))[0] == 2


def test_oversized_report_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(af, "MAX_REPORT_BYTES", 100)
    report = write(tmp_path, "big.json", [{"RuleID": "x" * 200}])
    assert run("gate", "--tool", "gitleaks", "--report", str(report))[0] == 2


def test_junk_items_inside_a_valid_report_do_not_crash(tmp_path):
    payload = {
        "Results": [
            None,
            "text",
            {"Target": ["weird"], "Vulnerabilities": [None, 5, {"Severity": 7}]},
            {"Misconfigurations": "nope", "Secrets": [{}]},
        ]
    }
    findings = af.load_findings("trivy", write(tmp_path, "j.json", payload))
    assert len(findings) == 2
    assert all(f.severity == "UNKNOWN" for f in findings)


def test_summary_escapes_markdown_and_html(tmp_path):
    hostile = "<img src=x onerror=alert(1)> | ![x](http://203.0.113.5/p) `code`\nnew line"
    payload = [{"RuleID": hostile, "File": hostile, "StartLine": 1, "Description": hostile}]
    code, out = run("summary", "--tool", "gitleaks", "--report", str(write(tmp_path, "g.json", payload)))
    assert code == 0
    assert "<img" not in out
    assert "![x]" not in out
    assert "`" not in out.replace("\\`", "")
    table_rows = [line for line in out.splitlines() if line.startswith("| HIGH")]
    assert len(table_rows) == 1
    assert table_rows[0].count(" | ") == 4


def test_summary_lists_findings_below_the_threshold(tmp_path):
    report = write(tmp_path, "h.json", [{"code": "DL3007", "level": "warning", "file": "D", "line": 1}])
    code, out = run("summary", "--tool", "hadolint", "--report", str(report))
    assert code == 0
    assert "**PASS**" in out
    assert "| MEDIUM | no | DL3007 |" in out


def test_duplicate_findings_are_counted_once(tmp_path):
    vuln = {"id": "PYSEC-1", "aliases": ["CVE-1"]}
    payload = {"dependencies": [{"name": "a", "version": "1", "vulns": [vuln, vuln]}, {"name": "a", "version": "1", "vulns": [vuln]}]}
    findings = af.load_findings("pip-audit", write(tmp_path, "p.json", payload))
    assert len(findings) == 1


def test_summary_caps_rows_and_field_length(tmp_path):
    payload = [{"RuleID": "r" * 5000, "File": "f", "StartLine": i} for i in range(200)]
    _, out = run("summary", "--tool", "gitleaks", "--report", str(write(tmp_path, "g.json", payload)))
    assert "150 more not shown" in out
    assert max(len(line) for line in out.splitlines()) < 1000


# ------------------------------------------------------------ canary matrix


def test_matrix_on_local_reports_flags_what_is_missing(tmp_path):
    # The committed samples come from a local run where Semgrep used a small
    # local rule file and the image was the plain base image, so two checks
    # are missing. The matrix must say exactly that, not pass quietly.
    out_json = tmp_path / "matrix.json"
    code, out = run("matrix", "--reports-dir", str(DATA), "--expectations", str(EXPECTATIONS), "--json-out", str(out_json))
    assert code == 1
    result = json.loads(out_json.read_text())
    assert sorted(result["problems"]) == [
        "PyYAML 5.3.1 (CVE-2020-14343): not reported by trivy-image",
        "SQL built by string concatenation: not reported by semgrep",
    ]
    assert "fails as expected" in out


def test_matrix_passes_when_everything_is_caught(tmp_path):
    reports = tmp_path / "reports"
    shutil.copytree(DATA, reports)
    semgrep = json.loads((reports / "semgrep.json").read_text())
    extra = dict(semgrep["results"][0])
    extra["check_id"] = "python.flask.security.injection.tainted-sql-string"
    semgrep["results"].append(extra)
    (reports / "semgrep.json").write_text(json.dumps(semgrep))
    image = json.loads((reports / "trivy-image.json").read_text())
    image["Results"][1]["Vulnerabilities"].append({"VulnerabilityID": "CVE-2020-14343", "PkgName": "PyYAML", "Severity": "CRITICAL"})
    (reports / "trivy-image.json").write_text(json.dumps(image))
    code, out = run("matrix", "--reports-dir", str(reports), "--expectations", str(EXPECTATIONS))
    assert code == 0, out
    assert "Canary passed" in out


def test_matrix_fails_if_a_stage_would_pass(tmp_path):
    reports = tmp_path / "reports"
    shutil.copytree(DATA, reports)
    (reports / "gitleaks.json").write_text("[]")
    code, out = run("matrix", "--reports-dir", str(reports), "--expectations", str(EXPECTATIONS))
    assert code == 1
    assert "stage secrets would pass" in out


def test_matrix_reports_missing_report_file(tmp_path):
    reports = tmp_path / "reports"
    shutil.copytree(DATA, reports)
    (reports / "hadolint.json").unlink()
    code, out = run("matrix", "--reports-dir", str(reports), "--expectations", str(EXPECTATIONS))
    assert code == 1
    assert "hadolint" in out


def test_expectations_cannot_escape_reports_dir(tmp_path):
    bad = {
        "reports": {"x": {"tool": "gitleaks", "file": "../../etc/passwd"}},
        "planted": [{"issue": "i", "stage": "s", "caught_by": {"x": ["a"]}}],
    }
    path = write(tmp_path, "e.json", bad)
    assert run("matrix", "--reports-dir", str(tmp_path), "--expectations", str(path))[0] == 2


def test_committed_expectations_are_valid():
    threshold, reports, planted = af.load_expectations(EXPECTATIONS)
    assert threshold == "HIGH"
    stages = {item["stage"] for item in planted}
    assert {"secrets", "sast", "dependencies", "config", "image"} <= stages


# ------------------------------------------------------------ sbom


def test_sbom_counts_and_expects(tmp_path):
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"name": "flask", "version": "3.1.3", "type": "library"}, {"name": "PyYAML", "version": "5.3.1"}],
    }
    path = write(tmp_path, "sbom.json", sbom)
    code, out = run("sbom", "--report", str(path), "--expect-component", "pyyaml@5.3.1")
    assert code == 0
    assert "2 component(s)" in out
    assert run("sbom", "--report", str(path), "--expect-component", "django")[0] == 1
    assert run("sbom", "--report", str(path), "--min-components", "3")[0] == 1


def test_sbom_rejects_other_formats(tmp_path):
    assert run("sbom", "--report", str(write(tmp_path, "s.json", {"spdxVersion": "SPDX-2.3"})))[0] == 2


# ------------------------------------------------------------ suppressions


TODAY = dt.date(2026, 12, 20)


def test_ignore_file_with_reason_and_date_passes(tmp_path):
    path = write(
        tmp_path,
        ".trivyignore",
        "# Suppressions need a reason and a review date.\n\n"
        "# reason: not reachable, the parser is never given user input.\n"
        "# review-by: 2027-03-01\nCVE-2024-0001\n",
    )
    assert af.check_ignore_file(path, TODAY) == []


@pytest.mark.parametrize(
    "content,needle",
    [
        ("CVE-2024-0001\n", "no 'reason:'"),
        ("# reason: fine\nCVE-2024-0001\n", "no 'review-by"),
        ("# reason: fine. review-by: 2026-01-01\nCVE-2024-0001\n", "expired"),
        ("# reason: fine. review-by: 2026-02-31\nCVE-2024-0001\n", "invalid review date"),
        ("# reason: fine. review-by: 2027-01-01\n\nCVE-2024-0001\n", "no 'reason:'"),
    ],
)
def test_ignore_file_problems(tmp_path, content, needle):
    problems = af.check_ignore_file(write(tmp_path, ".gitleaksignore", content), TODAY)
    assert problems and needle in problems[0]


def test_check_ignores_cli_and_missing_file(tmp_path):
    code, out = run("check-ignores", str(tmp_path / "nope"), "--today", "2026-12-20")
    assert code == 0
    bad = write(tmp_path, ".trivyignore", "CVE-1\n")
    assert run("check-ignores", str(bad), "--today", "2026-12-20")[0] == 1


def test_repository_ignore_files_are_valid():
    for name in (".trivyignore", ".gitleaksignore"):
        assert af.check_ignore_file(ROOT / name) == [], name


def test_load_ignore_ids_strips_comments(tmp_path):
    path = write(tmp_path, ".trivyignore", "# c\nCVE-1 # trailing\n  GHSA-abc  \n\n")
    assert af.load_ignore_ids(path) == {"cve-1", "ghsa-abc"}


def test_invalid_severity_argument_exits():
    with pytest.raises(SystemExit):
        af.main(["gate", "--tool", "trivy", "--report", "x", "--threshold", "SEVERE"])
