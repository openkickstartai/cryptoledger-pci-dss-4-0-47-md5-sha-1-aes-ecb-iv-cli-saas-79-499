"""CryptoLedger scanner engine — cryptographic misuse detection."""
import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Finding:
    file: str
    line: int
    code: str
    rule_id: str
    severity: str
    message: str
    cwe: str
    frameworks: list = field(default_factory=list)


RULES = [
    {"id": "CRYPTO-001", "pat": r"(?i)\bmd5\b",
     "sev": "CRITICAL", "msg": "MD5 is broken \u2014 use SHA-256+",
     "cwe": "CWE-327", "fw": ["PCI-DSS-4.0-\u00a73.6", "NIST-SP800-131A"]},
    {"id": "CRYPTO-002", "pat": r"(?i)\bsha[-_]?1\b",
     "sev": "HIGH", "msg": "SHA-1 is deprecated \u2014 use SHA-256+",
     "cwe": "CWE-328", "fw": ["PCI-DSS-4.0-\u00a73.6", "NIST-SP800-131A"]},
    {"id": "CRYPTO-003", "pat": r"(?i)(aes[/_-]?ecb|MODE_ECB|AES/ECB)",
     "sev": "CRITICAL", "msg": "AES-ECB leaks patterns \u2014 use AES-GCM",
     "cwe": "CWE-327", "fw": ["PCI-DSS-4.0-\u00a73.6"]},
    {"id": "CRYPTO-004", "pat": r"(?i)\b(des|3des|triple.?des|desede)\b",
     "sev": "CRITICAL", "msg": "DES/3DES is retired \u2014 use AES-256-GCM",
     "cwe": "CWE-327", "fw": ["PCI-DSS-4.0-\u00a73.6", "NIST-SP800-131A"]},
    {"id": "CRYPTO-005", "pat": r"(?i)\brc4\b|arcfour",
     "sev": "CRITICAL", "msg": "RC4 is broken \u2014 remove immediately",
     "cwe": "CWE-327", "fw": ["PCI-DSS-4.0-\u00a73.6"]},
    {"id": "CRYPTO-006", "pat": r"(?i)(key|secret|password|iv|nonce)\s*=\s*['\"][\w+/=]{8,}['\"]",
     "sev": "CRITICAL", "msg": "Hardcoded cryptographic material detected",
     "cwe": "CWE-321", "fw": ["PCI-DSS-4.0-\u00a73.6", "CIS-Benchmark"]},
    {"id": "CRYPTO-007", "pat": r"(?i)(verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0['\"])",
     "sev": "CRITICAL", "msg": "TLS certificate verification disabled",
     "cwe": "CWE-295", "fw": ["PCI-DSS-4.0-\u00a74.2"]},
    {"id": "CRYPTO-008", "pat": r"(?i)(Math\.random|rand\.Intn|random\.random)\s*\(",
     "sev": "HIGH", "msg": "Insecure RNG \u2014 use crypto/rand or secrets",
     "cwe": "CWE-338", "fw": ["PCI-DSS-4.0-\u00a73.6"]},
    {"id": "CRYPTO-009", "pat": r"(?i)RSA.{0,30}(1024|512)\b",
     "sev": "HIGH", "msg": "RSA key < 2048 bits is weak",
     "cwe": "CWE-326", "fw": ["PCI-DSS-4.0-\u00a73.6", "NIST-SP800-131A"]},
    {"id": "CRYPTO-010", "pat": r"(?i)(PBKDF2.{0,40}iterations?\s*[:=]\s*\d{1,4}\b|iterations\s*=\s*\d{1,4}\b)",
     "sev": "HIGH", "msg": "KDF iteration count too low \u2014 use \u2265600,000",
     "cwe": "CWE-916", "fw": ["NIST-SP800-132", "OWASP"]},
]

EXTENSIONS = {
    ".py", ".java", ".go", ".js", ".ts", ".jsx", ".tsx", ".rs",
    ".rb", ".cs", ".kt", ".scala", ".php", ".c", ".cpp", ".h", ".hpp",
}

_COMMENT_PREFIXES = ("#", "//", "*", "/*", "--")


def scan_content(content: str, filepath: str) -> list:
    """Scan a single file's content and return findings."""
    findings = []
    for i, line in enumerate(content.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(_COMMENT_PREFIXES):
            continue
        for rule in RULES:
            if re.search(rule["pat"], line):
                findings.append(Finding(
                    file=filepath, line=i, code=stripped[:120],
                    rule_id=rule["id"], severity=rule["sev"],
                    message=rule["msg"], cwe=rule["cwe"],
                    frameworks=rule["fw"],
                ))
    return findings


def scan_path(target: Path) -> list:
    """Walk a file or directory tree and return all findings."""
    findings = []
    targets = [target] if target.is_file() else sorted(target.rglob("*"))
    for f in targets:
        if f.is_file() and f.suffix in EXTENSIONS and ".git" not in f.parts:
            try:
                findings.extend(scan_content(f.read_text(errors="ignore"), str(f)))
            except (OSError, UnicodeDecodeError):
                continue
    return findings


def risk_score(findings: list) -> int:
    """Calculate aggregate risk score (0-100)."""
    weights = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}
    return min(100, sum(weights.get(f.severity, 1) for f in findings))
