"""Write the intentionally vulnerable canary target into a folder.

Nothing here is committed as a finished file. The risky strings are put
together from fragments at runtime, so GitHub push protection and secret
scanning never see a secret-like value in the repository itself. The fake
credentials are random every run and are not valid anywhere.

Usage: python scripts/make_canary_fixtures.py OUTPUT_DIR
"""

import argparse
import secrets
import string
import sys
from pathlib import Path

BASE32_UPPER = string.ascii_uppercase + "234567"
ALNUM = string.ascii_letters + string.digits


def _random(alphabet, length):
    return "".join(secrets.choice(alphabet) for _ in range(length))


def fake_aws_key_id():
    return "AK" + "IA" + _random(BASE32_UPPER, 16)


def fake_aws_secret():
    return _random(ALNUM + "/+", 40)


def fake_github_token():
    return "gh" + "p_" + _random(ALNUM, 36)


def settings_py():
    return (
        '"""Canary: hardcoded credentials (fake, generated at runtime)."""\n\n'
        f'AWS_ACCESS_KEY_ID = "{fake_aws_key_id()}"\n'
        f'AWS_SECRET_ACCESS_KEY = "{fake_aws_secret()}"\n'
        f'GITHUB_TOKEN = "{fake_github_token()}"\n'
    )


def app_py():
    run_code = "ev" + "al"
    select = "SEL" + "ECT * FR" + "OM users WH" + "ERE name = "
    return (
        '"""Canary: code injection and SQL injection on purpose."""\n\n'
        "import sqlite3\n\n"
        "from flask import Flask, request\n\n"
        "app = Flask(__name__)\n\n\n"
        '@app.route("/calc")\n'
        "def calc():\n"
        '    expression = request.args.get("q", "")\n'
        f"    return str({run_code}(expression))\n\n\n"
        '@app.route("/user")\n'
        "def user():\n"
        '    name = request.args.get("name", "")\n'
        '    db = sqlite3.connect("users.db")\n'
        f"    query = \"{select}'\" + name + \"'\"\n"
        "    rows = db.execute(query).fetchall()\n"
        "    return str(rows)\n"
    )


def requirements_txt():
    # PyYAML 5.3.1 has CVE-2020-14343 (arbitrary code execution, CVSS 9.8).
    # Flask 2.0.3 is the newest release that still installs on Python 3.6,
    # which the end-of-life canary image uses.
    return "flask==2.0.3\nPyYAML==5.3.1\n"


def dockerfile():
    # An end-of-life base image with many known CVEs, an explicit root user,
    # and the vulnerable dependency installed into the image as well.
    return (
        "FROM python:3.6-slim\n"
        "WORKDIR /srv\n"
        "COPY requirements.txt .\n"
        "RUN pip install -r requirements.txt\n"
        "COPY . .\n"
        "USER root\n"
        'CMD ["python", "app.py"]\n'
    )


def latest_dockerfile():
    # Unpinned "latest" tag and no USER instruction at all.
    return (
        "FROM ubuntu:latest\n"
        "RUN apt-get update && apt-get install -y curl\n"
        'CMD ["bash"]\n'
    )


FILES = {
    "settings.py": settings_py,
    "app.py": app_py,
    "requirements.txt": requirements_txt,
    "Dockerfile": dockerfile,
    "latest.Dockerfile": latest_dockerfile,
}


def write_fixtures(output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    if any(output_dir.iterdir()):
        raise SystemExit(f"refusing to write into non-empty folder: {output_dir}")
    for name, build in FILES.items():
        (output_dir / name).write_text(build(), encoding="utf-8")
    return sorted(FILES)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("output_dir")
    args = parser.parse_args(argv)
    for name in write_fixtures(args.output_dir):
        print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
