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


UUID = "01234567-89ab-cdef-0123-456789abcdef"


@pytest.mark.parametrize("prefix", ["proj", "svcacct", "admin"])
def test_openai_prefixed_keys(tmp_path, prefix):
    key = "sk" + f"-{prefix}-" + A[:20] + "_x-" + A
    findings = scan(tmp_path, f'client = OpenAI("{key}")\n')
    assert [f.kind for f in findings] == ["OpenAI API Key"]


@pytest.mark.parametrize("name", [".env", ".env.local", ".env.production"])
def test_env_variants_are_scanned(tmp_path, name):
    (tmp_path / name).write_text(f'GH={KNOWN["GitHub Classic Token"]}\n')
    assert "GitHub Classic Token" in {f.kind for f in scan_secrets(str(tmp_path))}


@pytest.mark.parametrize("name", [".env.example", ".env.sample", ".env.template"])
def test_env_templates_are_skipped(tmp_path, name):
    (tmp_path / name).write_text("API_KEY=your_api_key_goes_here\n")
    assert scan_secrets(str(tmp_path)) == []


def test_md5_and_plain_uuid_are_not_heroku_keys(tmp_path):
    assert scan(tmp_path, f'checksum = "d41d8cd98f00b204e9800998ecf8427e"\nid = "{UUID}"\nHEROKU_APP_ID = "{UUID}"\n') == []


@pytest.mark.parametrize("line", [f"HEROKU_API_KEY={UUID}", f'"heroku_api_key": "{UUID}"', "x = '" + "HRKU" + f"-{UUID}'"])
def test_heroku_keys(tmp_path, line):
    assert "Heroku API Key" in {f.kind for f in scan(tmp_path, line + "\n")}
