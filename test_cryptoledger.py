"""Tests for CryptoLedger scanner."""
import json
import tempfile
from pathlib import Path

from scanner import Finding, risk_score, scan_content, scan_path


def test_detects_md5_in_python():
    code = 'import hashlib\nh = hashlib.md5(data).hexdigest()'
    findings = scan_content(code, "app.py")
    assert any(f.rule_id == "CRYPTO-001" for f in findings)
    assert findings[0].severity == "CRITICAL"
    assert findings[0].cwe == "CWE-327"


def test_detects_sha1_in_java():
    code = 'MessageDigest md = MessageDigest.getInstance("SHA-1");'
    findings = scan_content(code, "App.java")
    assert any(f.rule_id == "CRYPTO-002" for f in findings)


def test_detects_ecb_mode():
    code = 'cipher = AES.new(key, AES.MODE_ECB)'
    findings = scan_content(code, "crypto.py")
    assert any(f.rule_id == "CRYPTO-003" for f in findings)


def test_detects_des():
    code = 'Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");'
    findings = scan_content(code, "Legacy.java")
    assert any(f.rule_id == "CRYPTO-004" for f in findings)


def test_detects_rc4():
    code = 'cipher = RC4.new(key)'
    findings = scan_content(code, "old.py")
    assert any(f.rule_id == "CRYPTO-005" for f in findings)


def test_detects_hardcoded_key():
    code = 'secret_key = "aGVsbG93b3JsZDEyMzQ1Njc4"'
    findings = scan_content(code, "config.py")
    assert any(f.rule_id == "CRYPTO-006" for f in findings)


def test_detects_tls_verify_disabled():
    code = 'requests.get(url, verify=False)'
    findings = scan_content(code, "client.py")
    assert any(f.rule_id == "CRYPTO-007" for f in findings)


def test_detects_go_tls_skip():
    code = 'TLSClientConfig: &tls.Config{InsecureSkipVerify: true}'
    findings = scan_content(code, "main.go")
    assert any(f.rule_id == "CRYPTO-007" for f in findings)


def test_detects_insecure_random():
    code = 'let token = Math.random() * 99999;'
    findings = scan_content(code, "auth.js")
    assert any(f.rule_id == "CRYPTO-008" for f in findings)


def test_clean_file_no_findings():
    code = 'result = compute_sha256(data)\nlogger.info("done")'
    findings = scan_content(code, "clean.py")
    assert len(findings) == 0


def test_skips_comment_lines():
    code = '# hashlib.md5 is bad, never use it\nprint("safe")'
    findings = scan_content(code, "noted.py")
    assert len(findings) == 0


def test_risk_score_empty():
    assert risk_score([]) == 0


def test_risk_score_capped_at_100():
    fakes = [Finding("f", 1, "x", "R", "CRITICAL", "m", "CWE-327") for _ in range(50)]
    assert risk_score(fakes) == 100


def test_scan_directory():
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "vuln.py").write_text('h = hashlib.md5(b"x")\n')
        findings = scan_path(Path(td))
        assert len(findings) >= 1
        assert findings[0].rule_id == "CRYPTO-001"


def test_json_output():
    from typer.testing import CliRunner
    from cryptoledger import app
    runner = CliRunner()
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "v.py").write_text('h = hashlib.md5(data)')
        result = runner.invoke(app, ["scan", td, "-f", "json"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["total_findings"] >= 1
        assert data["risk_score"] >= 10


def test_sarif_output():
    from typer.testing import CliRunner
    from cryptoledger import app
    runner = CliRunner()
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "v.py").write_text('cipher = AES.new(k, AES.MODE_ECB)')
        result = runner.invoke(app, ["scan", td, "-f", "sarif"])
        assert result.exit_code == 0
        sarif = json.loads(result.output)
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) >= 1


def test_threshold_pass():
    from typer.testing import CliRunner
    from cryptoledger import app
    runner = CliRunner()
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "ok.py").write_text('print("clean")')
        result = runner.invoke(app, ["scan", td, "-t", "50"])
        assert result.exit_code == 0


def test_threshold_fail():
    from typer.testing import CliRunner
    from cryptoledger import app
    runner = CliRunner()
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "bad.py").write_text('h = hashlib.md5(x)\nverify=False')
        result = runner.invoke(app, ["scan", td, "-t", "1"])
        assert result.exit_code == 1
