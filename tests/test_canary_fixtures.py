import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import make_canary_fixtures as mcf  # noqa: E402


def test_writes_every_fixture(tmp_path):
    names = mcf.write_fixtures(tmp_path / "out")
    assert names == sorted(mcf.FILES)
    for name in names:
        assert (tmp_path / "out" / name).read_text()


def test_refuses_non_empty_folder(tmp_path):
    (tmp_path / "keep.txt").write_text("x")
    with pytest.raises(SystemExit):
        mcf.write_fixtures(tmp_path)


def test_fake_secrets_have_the_right_shape_and_change_every_run():
    key_a, key_b = mcf.fake_aws_key_id(), mcf.fake_aws_key_id()
    assert re.fullmatch(r"AKIA[A-Z2-7]{16}", key_a)
    assert key_a != key_b
    assert re.fullmatch(r"ghp_[A-Za-z0-9]{36}", mcf.fake_github_token())


def test_risky_patterns_are_present_in_generated_code(tmp_path):
    mcf.write_fixtures(tmp_path)
    app = (tmp_path / "app.py").read_text()
    assert "eval(expression)" in app
    assert "\" + name + \"" in app
    assert "PyYAML==5.3.1" in (tmp_path / "requirements.txt").read_text()
    assert "USER root" in (tmp_path / "Dockerfile").read_text()
    assert ":latest" in (tmp_path / "latest.Dockerfile").read_text()


def test_repository_does_not_contain_secret_like_strings():
    # The whole point of generating fixtures at runtime is that the repo stays
    # clean for GitHub push protection. Check our own files for the patterns.
    patterns = [re.compile(r"AKIA[A-Z2-7]{16}"), re.compile(r"ghp_[A-Za-z0-9]{36}")]
    skip = {".git", ".venv", "__pycache__", ".pytest_cache"}
    for path in ROOT.rglob("*"):
        if path.is_dir() or skip & set(path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for pattern in patterns:
            assert not pattern.search(text), f"secret-like string in {path}"
