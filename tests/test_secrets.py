import subprocess
import sys

import pytest

from repoclean.secrets import scan_secrets

# Tokens are assembled at runtime so this file never holds a string that looks like a live key.
A = "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ3kL6"

KNOWN = {
    "GitHub Classic Token": "ghp" + "_" + A,
    "GitHub OAuth Token": "gho" + "_" + A,
    "GitHub Fine-grained Token": "github" + "_pat_" + A,
    "GitLab Token": "glpat" + "-" + A,
    "AWS Access Key ID": "AK" + "IA" + "ABCDEFGH23456789",
    "Slack Token": "xo" + "xb-" + "123456789012-" + A[:24],
    "Stripe Secret Key (live)": "sk" + "_live_" + A[:24],
    "OpenAI API Key": "sk" + "-" + A,
    "Google API Key": "AI" + "zaSy" + A[:33],
}


def scan(tmp_path, text):
    (tmp_path / "config.py").write_text(text)
    return scan_secrets(str(tmp_path))


@pytest.mark.parametrize("kind,token", KNOWN.items(), ids=KNOWN)
def test_detects_known_token(tmp_path, kind, token):
    findings = scan(tmp_path, f'\nvalue = "{token}"\n')
    assert (kind, 2) in {(f.kind, f.line) for f in findings}


@pytest.mark.parametrize("token", KNOWN.values(), ids=KNOWN)
def test_report_never_prints_the_token(tmp_path, token):
    assert all(token not in f.preview for f in scan(tmp_path, f'value = "{token}"\n'))


def test_private_key(tmp_path):
    findings = scan(tmp_path, "-----BEGIN RSA " + "PRIVATE KEY-----\n")
    assert findings


def test_ordinary_code_is_clean(tmp_path):
    assert scan(tmp_path, 'name = "repoclean"\nDEBUG = True\nurl = "https://example.com"\n') == []


@pytest.mark.parametrize("leak,code", [(True, 1), (False, 0)])
def test_fail_flag_sets_exit_code(tmp_path, leak, code):
    (tmp_path / "app.py").write_text(f'x = "{KNOWN["GitHub Classic Token"]}"\n' if leak else "x = 1\n")
    cmd = [sys.executable, "-c", "from repoclean.cli import main; main()", "secrets", "--fail", "--path", str(tmp_path)]
    assert subprocess.run(cmd, capture_output=True).returncode == code
