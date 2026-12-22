"""Modern cryptography configuration, implementation, certificate, and test-vector review.

Clearly distinguishes mathematical analysis, implementation weaknesses,
configuration issues, and verified cryptographic behavior. Never claims to
break modern encryption from ciphertext alone.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def is_prime(n: int) -> bool:
    if n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def inspect_rsa_parameters(
    p: int | None = None,
    q: int | None = None,
    e: int = 65537,
    n: int | None = None,
    padding: str = "OAEP-SHA256",
) -> dict[str, Any]:
    """Validate supplied educational RSA test-vector parameters and padding configuration."""
    findings: list[dict[str, str]] = []
    computed: dict[str, Any] = {}

    if p is not None and q is not None:
        p_prime = is_prime(p)
        q_prime = is_prime(q)
        computed["p_is_prime"] = p_prime
        computed["q_is_prime"] = q_prime
        if not p_prime or not q_prime:
            findings.append(
                {
                    "severity": "CRITICAL",
                    "category": "MATHEMATICAL_INVALIDITY",
                    "detail": "RSA factors p and q must both be prime.",
                }
            )
        if p == q:
            findings.append(
                {
                    "severity": "CRITICAL",
                    "category": "MATHEMATICAL_VULNERABILITY",
                    "detail": "p equals q; modulus n = p^2 is trivially factorable by integer square root.",
                }
            )
        computed_n = p * q
        if n is not None and n != computed_n:
            findings.append(
                {
                    "severity": "HIGH",
                    "category": "PARAMETER_MISMATCH",
                    "detail": f"Supplied modulus n does not match p * q ({computed_n}).",
                }
            )
        n = computed_n
        phi = (p - 1) * (q - 1)
        computed["n"] = str(n)
        computed["phi_n"] = str(phi)
        computed["modulus_bit_length"] = n.bit_length()
        if math.gcd(e, phi) != 1:
            findings.append(
                {
                    "severity": "CRITICAL",
                    "category": "MATHEMATICAL_INVALIDITY",
                    "detail": f"Public exponent e={e} is not coprime with phi(n).",
                }
            )
        else:
            d = pow(e, -1, phi)
            computed["d_verified_for_small_vector"] = True if n.bit_length() <= 128 else False
            if n.bit_length() <= 128:
                computed["d"] = str(d)
                computed["ed_mod_phi_equals_1"] = (e * d) % phi == 1

        # Close primes check (Fermat factoring risk on small/toy vectors)
        diff = abs(p - q)
        if n.bit_length() > 0 and diff < (1 << max(1, (n.bit_length() // 2) - 4)):
            findings.append(
                {
                    "severity": "HIGH",
                    "category": "IMPLEMENTATION_WEAKNESS",
                    "detail": "Primes p and q are unusually close; vulnerable to Fermat factorization.",
                }
            )
    elif n is not None:
        computed["modulus_bit_length"] = n.bit_length()

    bit_len = computed.get("modulus_bit_length", 0)
    if bit_len and bit_len < 2048:
        findings.append(
            {
                "severity": "HIGH" if bit_len >= 1024 else "CRITICAL",
                "category": "CONFIGURATION_WEAKNESS",
                "detail": f"Modulus size {bit_len} bits is below modern minimum (2048 bits; 3072+ recommended for long-term). Acceptable only for educational test vectors.",
            }
        )

    if e < 3 or e % 2 == 0:
        findings.append(
            {
                "severity": "CRITICAL",
                "category": "MATHEMATICAL_INVALIDITY",
                "detail": f"Exponent e={e} must be an odd integer >= 3.",
            }
        )
    elif e == 3:
        findings.append(
            {
                "severity": "MEDIUM",
                "category": "CONFIGURATION_WARNING",
                "detail": "Exponent e=3 requires strict randomized padding (OAEP/PSS); prefer e=65537.",
            }
        )

    padding_upper = padding.upper().strip()
    if padding_upper in {"NONE", "RAW", "TEXTBOOK"}:
        findings.append(
            {
                "severity": "CRITICAL",
                "category": "CONFIGURATION_WEAKNESS",
                "detail": "Textbook/unpadded RSA is deterministic and malleable; never use in production.",
            }
        )
    elif "PKCS1V15" in padding_upper or "PKCS1_V1_5" in padding_upper:
        findings.append(
            {
                "severity": "HIGH",
                "category": "IMPLEMENTATION_WEAKNESS",
                "detail": "PKCS#1 v1.5 encryption padding is exposed to Bleichenbacher-style padding oracle risks; migrate to RSA-OAEP (SHA-256+) or RSA-PSS for signatures.",
            }
        )
    elif "OAEP" in padding_upper or "PSS" in padding_upper:
        findings.append(
            {
                "severity": "INFO",
                "category": "GOOD_PRACTICE",
                "detail": f"Padding scheme '{padding}' aligns with modern RSA best practices.",
            }
        )

    return {
        "analysis_type": "rsa_parameter_and_padding_review",
        "computed": computed,
        "padding": padding,
        "findings": findings,
        "passed_production_baseline": not any(f["severity"] in {"CRITICAL", "HIGH"} for f in findings),
    }


def inspect_aes_config(
    mode: str = "GCM",
    key_bits: int = 256,
    iv_nonce_bytes: int = 12,
    iv_reused: bool = False,
    static_key_hardcoded: bool = False,
    authenticated_tag_bits: int = 128,
) -> dict[str, Any]:
    """Review AES implementation and configuration choices."""
    mode_u = mode.upper().strip()
    findings: list[dict[str, str]] = []

    if key_bits not in {128, 192, 256}:
        findings.append(
            {
                "severity": "CRITICAL",
                "category": "CONFIGURATION_INVALIDITY",
                "detail": f"Invalid AES key size {key_bits} bits. Valid sizes are 128, 192, or 256.",
            }
        )
    elif key_bits == 128:
        findings.append(
            {
                "severity": "INFO",
                "category": "CONFIGURATION_NOTE",
                "detail": "AES-128 is cryptographically strong today; AES-256 provides higher post-quantum margin.",
            }
        )

    if mode_u == "ECB":
        findings.append(
            {
                "severity": "CRITICAL",
                "category": "IMPLEMENTATION_WEAKNESS",
                "detail": "AES-ECB preserves plaintext block patterns and leaks structure; replace with AES-GCM or AES-GCM-SIV.",
            }
        )
    elif mode_u == "CBC":
        findings.append(
            {
                "severity": "MEDIUM",
                "category": "CONFIGURATION_WARNING",
                "detail": "AES-CBC provides confidentiality only, not integrity/authentication; combine with Encrypt-then-MAC (HMAC-SHA256) or migrate to AEAD (GCM).",
            }
        )
    elif mode_u in {"GCM", "GCM-SIV", "CCM"}:
        if iv_nonce_bytes < 12:
            findings.append(
                {
                    "severity": "HIGH",
                    "category": "CONFIGURATION_WEAKNESS",
                    "detail": f"Nonce size {iv_nonce_bytes} bytes is shorter than recommended 12 bytes (96 bits) for AES-{mode_u}.",
                }
            )
        if authenticated_tag_bits < 96:
            findings.append(
                {
                    "severity": "HIGH",
                    "category": "CONFIGURATION_WEAKNESS",
                    "detail": f"Authentication tag length {authenticated_tag_bits} bits is weak; use 128 bits.",
                }
            )

    if iv_reused and mode_u in {"GCM", "CTR", "CCM"}:
        findings.append(
            {
                "severity": "CRITICAL",
                "category": "DEMONSTRATED_CRYPTO_FAILURE",
                "detail": f"Nonce/IV reuse in AES-{mode_u} breaks confidentiality (XOR of plaintexts) and in GCM allows GHASH key recovery.",
            }
        )

    if static_key_hardcoded:
        findings.append(
            {
                "severity": "CRITICAL",
                "category": "KEY_MANAGEMENT_WEAKNESS",
                "detail": "Hardcoded encryption keys compromise all deployments and hinder key rotation.",
            }
        )

    return {
        "analysis_type": "aes_configuration_review",
        "mode": mode_u,
        "key_bits": key_bits,
        "iv_nonce_bytes": iv_nonce_bytes,
        "findings": findings,
        "passed_production_baseline": not any(f["severity"] in {"CRITICAL", "HIGH"} for f in findings),
    }


def inspect_ecc_config(curve: str = "P-256", signature_scheme: str = "ECDSA-SHA256", nonce_source: str = "RFC6979") -> dict[str, Any]:
    """Review ECC curve selection and ECDSA/EdDSA nonce handling."""
    curve_u = curve.upper().strip()
    weak_curves = {"SECP192R1", "P-192", "SECP160R1", "SECT163K1", "SECP112R1"}
    strong_curves = {"P-256", "SECP256R1", "P-384", "SECP384R1", "P-521", "CURVE25519", "ED25519", "X25519"}
    findings = []

    if curve_u in weak_curves:
        findings.append(
            {
                "severity": "CRITICAL",
                "category": "CONFIGURATION_WEAKNESS",
                "detail": f"Curve '{curve}' provides insufficient security margin for modern deployments.",
            }
        )
    elif curve_u not in strong_curves:
        findings.append(
            {
                "severity": "MEDIUM",
                "category": "VERIFICATION_REQUIRED",
                "detail": f"Curve '{curve}' is non-standard or unreviewed; verify domain parameters against NIST/SafeCurves.",
            }
        )
    else:
        findings.append(
            {
                "severity": "INFO",
                "category": "GOOD_PRACTICE",
                "detail": f"Curve '{curve}' is an established standard curve.",
            }
        )

    if "ECDSA" in signature_scheme.upper() and nonce_source.upper() in {"STATIC", "REUSED", "LOW_ENTROPY", "COUNTER"}:
        findings.append(
            {
                "severity": "CRITICAL",
                "category": "DEMONSTRATED_CRYPTO_FAILURE",
                "detail": "Reused or predictable ECDSA nonce k allows direct recovery of the private signing key.",
            }
        )
    elif "ECDSA" in signature_scheme.upper() and "6979" in nonce_source.upper():
        findings.append(
            {
                "severity": "INFO",
                "category": "GOOD_PRACTICE",
                "detail": "Deterministic RFC 6979 nonce generation prevents catastrophic ECDSA nonce reuse.",
            }
        )

    return {
        "analysis_type": "ecc_configuration_review",
        "curve": curve,
        "signature_scheme": signature_scheme,
        "nonce_source": nonce_source,
        "findings": findings,
        "passed_production_baseline": not any(f["severity"] in {"CRITICAL", "HIGH"} for f in findings),
    }


def inspect_kdf_config(
    algorithm: str = "PBKDF2-HMAC-SHA256",
    iterations: int = 600000,
    salt_bytes: int = 16,
    scrypt_n: int = 32768,
    scrypt_r: int = 8,
    scrypt_p: int = 1,
) -> dict[str, Any]:
    """Review PBKDF2/scrypt parameters and run a lightweight verification derivation."""
    algo_u = algorithm.upper().strip()
    findings = []

    if salt_bytes < 16:
        findings.append(
            {
                "severity": "HIGH",
                "category": "CONFIGURATION_WEAKNESS",
                "detail": f"Salt length {salt_bytes} bytes is below recommended 16 bytes (128 bits).",
            }
        )

    sample_ok = False
    sample_hex = ""
    if "PBKDF2" in algo_u:
        if iterations < 100000:
            findings.append(
                {
                    "severity": "CRITICAL",
                    "category": "CONFIGURATION_WEAKNESS",
                    "detail": f"PBKDF2 iteration count {iterations:,} is too low (OWASP recommends >= 600,000 for SHA-256).",
                }
            )
        elif iterations < 600000:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "category": "CONFIGURATION_WARNING",
                    "detail": f"PBKDF2 iterations ({iterations:,}) below OWASP 600,000 SHA-256 guidance.",
                }
            )
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"sentinel-x-test-salt", iterations=min(iterations, 10000))
        sample_hex = kdf.derive(b"test-vector").hex()[:24]
        sample_ok = True
    elif "SCRYPT" in algo_u:
        if scrypt_n < 16384 or (scrypt_n & (scrypt_n - 1)) != 0:
            findings.append(
                {
                    "severity": "HIGH",
                    "category": "CONFIGURATION_WEAKNESS",
                    "detail": f"scrypt parameter N={scrypt_n} should be a power of 2 and >= 16384 (32768+ recommended).",
                }
            )
        if scrypt_r < 8 or scrypt_p < 1:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "category": "CONFIGURATION_WARNING",
                    "detail": "Recommended minimum scrypt r=8, p=1.",
                }
            )
        if (scrypt_n & (scrypt_n - 1)) == 0 and scrypt_n >= 2:
            kdf = Scrypt(salt=b"sentinel-x-test-salt", length=32, n=min(scrypt_n, 16384), r=max(scrypt_r, 1), p=max(scrypt_p, 1))
            sample_hex = kdf.derive(b"test-vector").hex()[:24]
            sample_ok = True

    return {
        "analysis_type": "kdf_configuration_review",
        "algorithm": algorithm,
        "findings": findings,
        "test_vector_execution_verified": sample_ok,
        "sample_derived_prefix": sample_hex,
        "passed_production_baseline": not any(f["severity"] in {"CRITICAL", "HIGH"} for f in findings),
    }


def verify_hmac_signature(message: str, key: str, expected_hex: str, algorithm: str = "sha256") -> dict[str, Any]:
    algo = algorithm.lower().strip()
    if algo not in {"sha256", "sha384", "sha512"}:
        raise ValueError(f"Unsupported HMAC algorithm: {algorithm}")
    digest_mod = getattr(hashlib, algo)
    computed = hmac.new(key.encode("utf-8"), message.encode("utf-8"), digest_mod).hexdigest()
    verified = hmac.compare_digest(computed, expected_hex.strip().lower())
    return {
        "algorithm": f"HMAC-{algo.upper()}",
        "computed_hex": computed,
        "expected_hex": expected_hex.strip().lower(),
        "verified": verified,
        "constant_time_comparison": True,
    }


def inspect_pem_certificate(pem_text: str) -> dict[str, Any]:
    """Parse and security-review an X.509 PEM certificate offline."""
    cert = x509.load_pem_x509_certificate(pem_text.encode("utf-8"))
    now = datetime.now(timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    pub_key = cert.public_key()
    key_size = getattr(pub_key, "key_size", None)
    sig_algo = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"

    findings = []
    if now > not_after:
        findings.append({"severity": "HIGH", "category": "EXPIRED_CERT", "detail": f"Certificate expired on {not_after.isoformat()}."})
    if now < not_before:
        findings.append({"severity": "HIGH", "category": "NOT_YET_VALID", "detail": f"Certificate not valid before {not_before.isoformat()}."})
    if sig_algo.lower() in {"md5", "sha1"}:
        findings.append({"severity": "CRITICAL", "category": "WEAK_SIGNATURE_ALGO", "detail": f"Certificate uses weak signature hash '{sig_algo}'."})
    if key_size and pub_key.__class__.__name__.startswith("_RSA") and key_size < 2048:
        findings.append({"severity": "HIGH", "category": "WEAK_KEY_SIZE", "detail": f"RSA key size {key_size} bits < 2048 minimum."})
    if cert.issuer == cert.subject:
        findings.append({"severity": "INFO", "category": "SELF_SIGNED", "detail": "Certificate is self-signed (expected only for root CAs or local lab fixtures)."})

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number_hex": format(cert.serial_number, "x"),
        "not_before_utc": not_before.isoformat(),
        "not_after_utc": not_after.isoformat(),
        "public_key_type": pub_key.__class__.__name__,
        "public_key_bits": key_size,
        "signature_hash_algorithm": sig_algo,
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "findings": findings,
    }


def inspect_crypto_code_snippet(source_code: str) -> dict[str, Any]:
    """Static defensive pattern review of cryptographic code/configuration snippets."""
    rules: list[tuple[str, str, str, str]] = [
        (r"\bAES\.MODE_ECB\b|\bmodes\.ECB\b", "CRITICAL", "AES_ECB_MODE", "ECB mode leaks plaintext block patterns; use AES-GCM."),
        (r"\bhashlib\.md5\b|\bMD5\b", "HIGH", "LEGACY_MD5", "MD5 is collision-broken; use SHA-256 or SHA-512 for integrity."),
        (r"\bhashlib\.sha1\b", "MEDIUM", "LEGACY_SHA1", "SHA-1 is deprecated for collision resistance and digital signatures."),
        (r"\brandom\.(randint|random|choice|getrandbits)\b", "HIGH", "NON_CSPRNG", "Python's random module (Mersenne Twister) is not cryptographically secure; use secrets or os.urandom."),
        (r"\bPKCS1v15\b", "HIGH", "RSA_PKCS1V15", "Avoid PKCS#1 v1.5 for new encryption; prefer OAEP with SHA-256."),
        (r"\bverify\s*=\s*False\b", "HIGH", "TLS_VERIFY_DISABLED", "Disabling TLS certificate verification exposes connections to MITM interception."),
        (r"(?i)(secret_key|private_key|api_key|encryption_key)\s*=\s*['\"][^'\"]{8,}['\"]", "CRITICAL", "HARDCODED_KEY", "Possible hardcoded cryptographic key or secret literal detected."),
        (r"\biterations\s*=\s*(?:[1-9]\d{0,4})\b", "MEDIUM", "LOW_KDF_ITERATIONS", "Low KDF iteration count detected (< 100,000); verify against OWASP PBKDF2 guidance."),
    ]
    findings = []
    lines = source_code.splitlines()
    for line_no, line in enumerate(lines, start=1):
        for pattern, severity, rule_id, message in rules:
            if re.search(pattern, line):
                findings.append(
                    {
                        "line": line_no,
                        "rule_id": rule_id,
                        "severity": severity,
                        "snippet": line.strip()[:140],
                        "detail": message,
                    }
                )

    return {
        "analysis_type": "static_crypto_implementation_review",
        "lines_scanned": len(lines),
        "finding_count": len(findings),
        "findings": findings,
        "limitations": [
            "Regex-based static review highlights known anti-patterns and requires manual confirmation in full source context.",
            "Does not substitute for formal cryptographic audit or dynamic side-channel testing.",
        ],
    }
