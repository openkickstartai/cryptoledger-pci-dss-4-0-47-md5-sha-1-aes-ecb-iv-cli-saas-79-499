# 🔐 CryptoLedger

**Cryptographic inventory & compliance audit engine.**

PCI-DSS 4.0 (effective March 2025) requires a complete cryptographic asset inventory. CryptoLedger scans your codebase and tells you every place you're still using MD5, SHA-1, AES-ECB, hardcoded keys, disabled TLS verification, or insecure RNG — then maps each finding to the exact compliance clause your auditor will ask about.

## 🚀 Quick Start

```bash
pip install -r requirements.txt

# Scan current directory
python cryptoledger.py scan .

# JSON report for CI
python cryptoledger.py scan ./src --format json --output report.json

# Fail CI if risk score ≥ 30
python cryptoledger.py scan . --threshold 30

# SARIF for GitHub Security tab
python cryptoledger.py scan . --format sarif --output results.sarif
```

## 📊 Why Pay for CryptoLedger?

Every CISO facing a PCI-DSS 4.0 audit needs a **complete cryptographic inventory** (Requirement 3.6/4.2). Building this manually across 50 microservices takes weeks. CryptoLedger does it in seconds.

**The cost of NOT knowing:** A single PCI-DSS non-compliance finding can trigger fines of $5,000–$100,000/month. One CryptoLedger Pro license pays for itself with a single avoided finding.

## 💰 Pricing

| Feature | Free | Pro $79/mo | Enterprise $499/mo |
|---|---|---|---|
| Core scan rules (10) | ✅ | ✅ | ✅ |
| JSON + SARIF output | ✅ | ✅ | ✅ |
| CI/CD threshold gate | ✅ | ✅ | ✅ |
| Languages supported | 15 | 15 | 15 + custom |
| Advanced rules (50+) | ❌ | ✅ | ✅ |
| PDF compliance report | ❌ | ✅ | ✅ |
| PCI-DSS 4.0 evidence pack | ❌ | ✅ | ✅ |
| NIST / FIPS-140-3 mapping | ❌ | ✅ | ✅ |
| Post-quantum readiness score | ❌ | ✅ | ✅ |
| Auto-fix suggestions | ❌ | ✅ | ✅ |
| Multi-repo dashboard | ❌ | ❌ | ✅ |
| Trend analysis & tracking | ❌ | ❌ | ✅ |
| SSO / SAML | ❌ | ❌ | ✅ |
| Dedicated support + SLA | ❌ | ❌ | ✅ |
| Self-hosted option | ❌ | ❌ | ✅ |

## 🛡️ What It Detects

| Rule | Severity | What | CWE |
|---|---|---|---|
| CRYPTO-001 | CRITICAL | MD5 usage | CWE-327 |
| CRYPTO-002 | HIGH | SHA-1 usage | CWE-328 |
| CRYPTO-003 | CRITICAL | AES-ECB mode | CWE-327 |
| CRYPTO-004 | CRITICAL | DES / 3DES | CWE-327 |
| CRYPTO-005 | CRITICAL | RC4 | CWE-327 |
| CRYPTO-006 | CRITICAL | Hardcoded keys/secrets | CWE-321 |
| CRYPTO-007 | CRITICAL | TLS verify disabled | CWE-295 |
| CRYPTO-008 | HIGH | Insecure RNG | CWE-338 |
| CRYPTO-009 | HIGH | Weak RSA key (<2048) | CWE-326 |
| CRYPTO-010 | HIGH | Low KDF iterations | CWE-916 |

## 🔌 CI/CD Integration

```yaml
# .github/workflows/crypto-audit.yml
- run: pip install typer rich
- run: python cryptoledger.py scan . --threshold 20 --format sarif --output crypto.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: crypto.sarif
```

## License

BSL 1.1 — Free for teams ≤5. Commercial license required for larger teams.
