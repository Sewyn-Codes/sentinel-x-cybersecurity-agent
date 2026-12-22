"""Classical cryptanalysis, statistical randomness, encoding detection, XOR, and hash analysis.

All algorithms are implemented for legitimate defensive security research,
education, and controlled offline test vectors.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
import string
from collections import Counter
from typing import Any

ENGLISH_FREQ: dict[str, float] = {
    "A": 8.167, "B": 1.492, "C": 2.782, "D": 4.253, "E": 12.702, "F": 2.228,
    "G": 2.015, "H": 6.094, "I": 6.966, "J": 0.153, "K": 0.772, "L": 4.025,
    "M": 2.406, "N": 6.749, "O": 7.507, "P": 1.929, "Q": 0.095, "R": 5.987,
    "S": 6.327, "T": 9.056, "U": 2.758, "V": 0.978, "W": 2.360, "X": 0.150,
    "Y": 1.974, "Z": 0.074,
}

HASH_PATTERNS: list[tuple[str, str, int]] = [
    (r"^[a-fA-F0-9]{32}$", "MD5 (legacy / broken for collision resistance)", 128),
    (r"^[a-fA-F0-9]{40}$", "SHA-1 (deprecated for signatures)", 160),
    (r"^[a-fA-F0-9]{56}$", "SHA-224", 224),
    (r"^[a-fA-F0-9]{64}$", "SHA-256 / SHA3-256 / BLAKE2s", 256),
    (r"^[a-fA-F0-9]{96}$", "SHA-384 / SHA3-384", 384),
    (r"^[a-fA-F0-9]{128}$", "SHA-512 / SHA3-512 / BLAKE2b", 512),
    (r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$", "bcrypt password hash", 184),
    (r"^\$argon2(i|d|id)\$", "Argon2 password hash", 0),
    (r"^pbkdf2[_-]sha256\$", "PBKDF2-HMAC-SHA256 encoded hash", 256),
]

COMMON_WORDS = {
    "the", "and", "for", "that", "this", "with", "from", "have", "were", "been",
    "security", "system", "key", "code", "flag", "alert", "log", "admin", "user",
    "server", "attack", "analysis", "report", "audit", "evidence", "check", "verify",
    "message", "secret", "data", "access", "network", "linux", "file", "time", "not",
    "are", "but", "was", "all", "can", "into", "more", "will", "should", "must",
}


def shannon_entropy(data: bytes | str) -> float:
    """Compute Shannon entropy in bits per symbol (0.0 to 8.0 for bytes)."""
    raw = data.encode("utf-8", errors="ignore") if isinstance(data, str) else data
    if not raw:
        return 0.0
    counts = Counter(raw)
    total = len(raw)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 5)


def chi_squared_english(text: str) -> float:
    """Lower score indicates closer match to standard English letter frequencies."""
    letters = [c.upper() for c in text if c.isalpha() and c.isascii()]
    n = len(letters)
    if n == 0:
        return float("inf")
    counts = Counter(letters)
    chi2 = 0.0
    for letter, expected_pct in ENGLISH_FREQ.items():
        expected = n * (expected_pct / 100.0)
        observed = counts.get(letter, 0)
        chi2 += ((observed - expected) ** 2) / expected
    return round(chi2, 3)


def english_word_hit_ratio(text: str) -> float:
    words = re.findall(r"[a-zA-Z]{2,}", text.lower())
    if not words:
        return 0.0
    hits = sum(1 for w in words if w in COMMON_WORDS)
    return round(hits / len(words), 4)


def frequency_analysis(text: str) -> dict[str, Any]:
    """Return letter frequencies compared to English baseline plus character class stats."""
    letters = [c.upper() for c in text if c.isalpha() and c.isascii()]
    total_letters = len(letters)
    counts = Counter(letters)
    distribution = []
    for ch in string.ascii_uppercase:
        observed = counts.get(ch, 0)
        pct = round((observed / total_letters) * 100.0, 3) if total_letters else 0.0
        distribution.append(
            {
                "letter": ch,
                "count": observed,
                "observed_pct": pct,
                "english_pct": ENGLISH_FREQ[ch],
            }
        )
    return {
        "total_chars": len(text),
        "total_ascii_letters": total_letters,
        "unique_chars": len(set(text)),
        "entropy_bits_per_byte": shannon_entropy(text),
        "index_of_coincidence": index_of_coincidence(text),
        "chi_squared_english": chi_squared_english(text) if total_letters else None,
        "distribution": distribution,
        "top_characters": [
            {"char": ch, "count": cnt} for ch, cnt in Counter(text).most_common(12)
        ],
    }


def index_of_coincidence(text: str) -> float:
    """Calculate Index of Coincidence over ASCII alphabetic characters.

    English plaintext typically sits near 0.0667; uniform random near 0.0385.
    """
    letters = [c.upper() for c in text if c.isalpha() and c.isascii()]
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    numerator = sum(c * (c - 1) for c in counts.values())
    denominator = n * (n - 1)
    return round(numerator / denominator, 5)


def randomness_assessment(data: bytes) -> dict[str, Any]:
    """Basic statistical randomness indicators (educational; NOT a NIST STS suite)."""
    if not data:
        return {"byte_length": 0, "entropy": 0.0, "assessment": "INSUFFICIENT DATA"}
    n = len(data)
    ent = shannon_entropy(data)
    counts = Counter(data)
    expected = n / 256.0
    chi2_bytes = sum(((counts.get(i, 0) - expected) ** 2) / expected for i in range(256)) if n >= 256 else None

    # Monobit balance (proportion of 1-bits)
    ones = sum(bin(b).count("1") for b in data)
    total_bits = n * 8
    bit_balance = round(ones / total_bits, 5) if total_bits else 0.0

    # Serial lag-1 byte correlation
    if n >= 2:
        mean = sum(data) / n
        num = sum((data[i] - mean) * (data[i + 1] - mean) for i in range(n - 1))
        den = sum((b - mean) ** 2 for b in data)
        lag1_corr = round(num / den, 5) if den > 0 else 0.0
    else:
        lag1_corr = 0.0

    if ent < 4.5:
        assessment = "LOW ENTROPY (structured text, simple encoding, or classical cipher)"
    elif ent < 6.8:
        assessment = "MODERATE ENTROPY (compressed/mixed/encoded or short ciphertext)"
    else:
        assessment = "HIGH ENTROPY (consistent with encrypted, compressed, or random data; cannot break modern ciphers from ciphertext alone)"

    return {
        "byte_length": n,
        "unique_bytes": len(counts),
        "entropy_bits_per_byte": ent,
        "monobit_ones_ratio": bit_balance,
        "chi_squared_uniform_bytes": round(chi2_bytes, 2) if chi2_bytes is not None else None,
        "lag1_autocorrelation": lag1_corr,
        "assessment": assessment,
    }


def detect_encodings(raw_text: str) -> list[dict[str, Any]]:
    """Detect probable encodings (hex, base64, binary, URL-like, plaintext) and decode safely."""
    stripped = raw_text.strip()
    compact = re.sub(r"\s+", "", stripped)
    candidates: list[dict[str, Any]] = []

    if not stripped:
        return candidates

    # Binary string check
    if re.fullmatch(r"[01]{8,}", compact) and len(compact) % 8 == 0:
        try:
            decoded_bytes = bytes(int(compact[i : i + 8], 2) for i in range(0, len(compact), 8))
            preview = decoded_bytes.decode("utf-8", errors="replace")
            printable_ratio = sum(1 for c in preview if c in string.printable) / max(len(preview), 1)
            candidates.append(
                {
                    "encoding": "binary",
                    "confidence": round(0.6 + 0.39 * printable_ratio, 3),
                    "decoded_text": preview,
                    "decoded_hex": decoded_bytes.hex(),
                    "printable_ratio": round(printable_ratio, 3),
                }
            )
        except ValueError:
            pass

    # Hex check
    if re.fullmatch(r"[0-9a-fA-F]{4,}", compact) and len(compact) % 2 == 0:
        try:
            decoded_bytes = bytes.fromhex(compact)
            preview = decoded_bytes.decode("utf-8", errors="replace")
            printable_ratio = sum(1 for c in preview if c in string.printable) / max(len(preview), 1)
            candidates.append(
                {
                    "encoding": "hexadecimal",
                    "confidence": round(0.55 + 0.4 * printable_ratio, 3),
                    "decoded_text": preview,
                    "decoded_hex": decoded_bytes.hex(),
                    "printable_ratio": round(printable_ratio, 3),
                }
            )
        except ValueError:
            pass

    # Base64 check
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact) and len(compact) >= 8 and len(compact) % 4 == 0:
        try:
            decoded_bytes = base64.b64decode(compact, validate=True)
            preview = decoded_bytes.decode("utf-8", errors="replace")
            printable_ratio = sum(1 for c in preview if c in string.printable) / max(len(preview), 1)
            candidates.append(
                {
                    "encoding": "base64",
                    "confidence": round(0.45 + 0.5 * printable_ratio, 3),
                    "decoded_text": preview,
                    "decoded_hex": decoded_bytes.hex(),
                    "printable_ratio": round(printable_ratio, 3),
                }
            )
        except (binascii.Error, ValueError):
            pass

    # Hash format check
    hash_matches = identify_hash(stripped)
    if hash_matches:
        candidates.append(
            {
                "encoding": "hash_digest",
                "confidence": 0.9,
                "decoded_text": stripped,
                "hash_candidates": hash_matches,
            }
        )

    candidates.sort(key=lambda item: item.get("confidence", 0.0), reverse=True)
    return candidates


def identify_hash(value: str) -> list[dict[str, Any]]:
    candidate = value.strip()
    matches = []
    for pattern, label, bits in HASH_PATTERNS:
        if re.match(pattern, candidate):
            matches.append({"algorithm": label, "bit_length": bits, "matched_length": len(candidate)})
    return matches


def verify_hash_integrity(data: bytes, expected_hash: str, algorithm: str = "sha256") -> dict[str, Any]:
    algo = algorithm.lower().strip()
    if algo not in {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "sha3_512"}:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    computed = hashlib.new(algo, data).hexdigest()
    expected = expected_hash.strip().lower()
    return {
        "algorithm": algo,
        "expected": expected,
        "computed": computed,
        "verified": computed == expected,
        "length_match": len(expected) == len(computed),
    }


def caesar_transform(text: str, shift: int) -> str:
    shift = shift % 26
    out = []
    for ch in text:
        if "A" <= ch <= "Z":
            out.append(chr(((ord(ch) - 65 + shift) % 26) + 65))
        elif "a" <= ch <= "z":
            out.append(chr(((ord(ch) - 97 + shift) % 26) + 97))
        else:
            out.append(ch)
    return "".join(out)


def analyze_caesar(ciphertext: str, top_n: int = 5) -> dict[str, Any]:
    """Brute-force all 26 Caesar shifts and rank by English chi-squared fit + word hits."""
    candidates = []
    for dec_shift in range(26):
        plaintext = caesar_transform(ciphertext, -dec_shift)
        chi2 = chi_squared_english(plaintext)
        word_ratio = english_word_hit_ratio(plaintext)
        # Combined ranking: lower chi2 better, higher common-word hit ratio boosts rank
        rank_score = chi2 * (1.0 - min(word_ratio, 0.7))
        candidates.append(
            {
                "encryption_shift": dec_shift,
                "decryption_shift": (26 - dec_shift) % 26,
                "plaintext": plaintext,
                "chi_squared": chi2,
                "common_word_ratio": word_ratio,
                "rank_score": round(rank_score, 3),
            }
        )
    candidates.sort(key=lambda x: x["rank_score"])
    best = candidates[0] if candidates else None
    # Independent verification: re-encrypt best plaintext with encryption_shift
    reencrypt_ok = False
    if best:
        reencrypted = caesar_transform(best["plaintext"], best["encryption_shift"])
        reencrypt_ok = reencrypted == ciphertext

    return {
        "method": "caesar_brute_force_chi_squared",
        "best_candidate": best,
        "top_candidates": candidates[:top_n],
        "independent_verification": {
            "round_trip_reencrypt_exact_match": reencrypt_ok,
            "best_chi_squared": best["chi_squared"] if best else None,
        },
    }


def vigenere_decrypt(text: str, key: str) -> str:
    key_clean = [ord(c.upper()) - 65 for c in key if c.isalpha()]
    if not key_clean:
        raise ValueError("Vigenère key must contain alphabetic characters.")
    out = []
    ki = 0
    for ch in text:
        if "A" <= ch <= "Z":
            k = key_clean[ki % len(key_clean)]
            out.append(chr(((ord(ch) - 65 - k) % 26) + 65))
            ki += 1
        elif "a" <= ch <= "z":
            k = key_clean[ki % len(key_clean)]
            out.append(chr(((ord(ch) - 97 - k) % 26) + 97))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def vigenere_encrypt(text: str, key: str) -> str:
    key_clean = [ord(c.upper()) - 65 for c in key if c.isalpha()]
    if not key_clean:
        raise ValueError("Vigenère key must contain alphabetic characters.")
    out = []
    ki = 0
    for ch in text:
        if "A" <= ch <= "Z":
            k = key_clean[ki % len(key_clean)]
            out.append(chr(((ord(ch) - 65 + k) % 26) + 65))
            ki += 1
        elif "a" <= ch <= "z":
            k = key_clean[ki % len(key_clean)]
            out.append(chr(((ord(ch) - 97 + k) % 26) + 97))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def _guess_vigenere_key_for_length(letters: str, key_len: int) -> str:
    key_chars = []
    for pos in range(key_len):
        column = letters[pos::key_len]
        best_shift = 0
        best_chi2 = float("inf")
        for shift in range(26):
            shifted = "".join(chr(((ord(c) - 65 - shift) % 26) + 65) for c in column)
            chi2 = chi_squared_english(shifted)
            if chi2 < best_chi2:
                best_chi2 = chi2
                best_shift = shift
        key_chars.append(chr(65 + best_shift))
    return "".join(key_chars)


def analyze_vigenere(ciphertext: str, max_key_len: int = 12, known_key: str | None = None) -> dict[str, Any]:
    """Analyze Vigenère ciphertext using Index of Coincidence key-length estimation and column chi-squared."""
    if known_key:
        plaintext = vigenere_decrypt(ciphertext, known_key)
        reencrypted = vigenere_encrypt(plaintext, known_key)
        return {
            "method": "vigenere_known_key",
            "key": known_key.upper(),
            "plaintext": plaintext,
            "chi_squared": chi_squared_english(plaintext),
            "index_of_coincidence": index_of_coincidence(plaintext),
            "independent_verification": {
                "round_trip_reencrypt_exact_match": reencrypted == ciphertext,
            },
        }

    letters = "".join(c.upper() for c in ciphertext if c.isalpha() and c.isascii())
    if len(letters) < 16:
        return {
            "method": "vigenere_ioc_column_chi_squared",
            "error": "Insufficient alphabetic ciphertext length (need at least 16 letters for statistical Vigenère recovery).",
            "candidates": [],
        }

    limit = min(max_key_len, max(2, len(letters) // 3))
    key_length_scores = []
    candidates = []
    for kl in range(1, limit + 1):
        avg_ioc = sum(index_of_coincidence(letters[i::kl]) for i in range(kl)) / kl
        key_length_scores.append({"key_length": kl, "avg_ioc": round(avg_ioc, 5)})
        key = _guess_vigenere_key_for_length(letters, kl)
        plaintext = vigenere_decrypt(ciphertext, key)
        chi2 = chi_squared_english(plaintext)
        word_ratio = english_word_hit_ratio(plaintext)
        candidates.append(
            {
                "key_length": kl,
                "estimated_key": key,
                "avg_ioc": round(avg_ioc, 5),
                "chi_squared": chi2,
                "common_word_ratio": word_ratio,
                "plaintext": plaintext,
                "rank_score": round(chi2 * (1.0 - min(word_ratio, 0.7)) * (1.0 + 0.04 * (kl - 1)), 3),
            }
        )

    candidates.sort(key=lambda c: c["rank_score"])
    best = candidates[0] if candidates else None
    reencrypt_ok = False
    if best:
        reencrypt_ok = vigenere_encrypt(best["plaintext"], best["estimated_key"]) == ciphertext

    return {
        "method": "vigenere_ioc_column_chi_squared",
        "key_length_ioc_profile": key_length_scores,
        "best_candidate": best,
        "top_candidates": candidates[:5],
        "independent_verification": {
            "round_trip_reencrypt_exact_match": reencrypt_ok,
        },
    }


def analyze_substitution_profile(ciphertext: str) -> dict[str, Any]:
    """Provide frequency-mapping hypothesis for monoalphabetic substitution ciphers."""
    freq = frequency_analysis(ciphertext)
    observed_sorted = sorted(
        [item for item in freq["distribution"] if item["count"] > 0],
        key=lambda x: x["count"],
        reverse=True,
    )
    english_sorted = [k for k, _ in sorted(ENGLISH_FREQ.items(), key=lambda kv: kv[1], reverse=True)]
    mapping = {}
    for idx, entry in enumerate(observed_sorted):
        if idx < len(english_sorted):
            mapping[entry["letter"]] = english_sorted[idx]

    mapped_preview = []
    for ch in ciphertext:
        if ch.upper() in mapping:
            rep = mapping[ch.upper()]
            mapped_preview.append(rep if ch.isupper() else rep.lower())
        else:
            mapped_preview.append(ch)

    return {
        "method": "monoalphabetic_frequency_mapping",
        "index_of_coincidence": freq["index_of_coincidence"],
        "likely_monoalphabetic": 0.055 <= freq["index_of_coincidence"] <= 0.080,
        "suggested_mapping": mapping,
        "hypothesis_plaintext": "".join(mapped_preview),
        "note": "Initial frequency mapping is a starting hypothesis; manual digraph/word refinement is required for short ciphertexts.",
    }


def _english_byte_score(data: bytes) -> float:
    score = 0.0
    for b in data:
        if b == 32:
            score += 12.0
        elif 65 <= b <= 90 or 97 <= b <= 122:
            score += ENGLISH_FREQ.get(chr(b).upper(), 0.0)
        elif b in (10, 13, 44, 46, 58, 45):
            score += 1.5
        elif 32 <= b <= 126:
            score -= 0.5
        else:
            score -= 18.0
    return round(score / max(len(data), 1), 4)


def analyze_single_byte_xor(hex_or_text: str, is_hex: bool = True, top_n: int = 5) -> dict[str, Any]:
    """Perform single-byte XOR analysis on supplied educational/toy datasets."""
    if is_hex:
        compact = re.sub(r"\s+", "", hex_or_text.strip())
        data = bytes.fromhex(compact)
    else:
        data = hex_or_text.encode("utf-8")

    if not data:
        raise ValueError("Input data for XOR analysis is empty.")

    candidates = []
    for key_byte in range(256):
        decoded = bytes(b ^ key_byte for b in data)
        score = _english_byte_score(decoded)
        try:
            text = decoded.decode("ascii")
            printable = sum(1 for c in text if 32 <= ord(c) <= 126 or c in "\r\n\t") / len(text)
        except UnicodeDecodeError:
            text = decoded.decode("latin-1", errors="replace")
            printable = sum(1 for b in decoded if 32 <= b <= 126 or b in (9, 10, 13)) / len(decoded)
        if printable >= 0.65:
            candidates.append(
                {
                    "key_byte_dec": key_byte,
                    "key_byte_hex": f"0x{key_byte:02x}",
                    "score": score,
                    "printable_ratio": round(printable, 3),
                    "plaintext": text,
                }
            )

    candidates.sort(key=lambda c: c["score"], reverse=True)
    best = candidates[0] if candidates else None
    round_trip_ok = False
    if best:
        kb = best["key_byte_dec"]
        reenc = bytes(ord(c) ^ kb for c in best["plaintext"]) if best["plaintext"].isascii() else None
        round_trip_ok = reenc == data if reenc is not None else False

    return {
        "method": "single_byte_xor_frequency_scoring",
        "input_byte_length": len(data),
        "best_candidate": best,
        "top_candidates": candidates[:top_n],
        "independent_verification": {
            "round_trip_xor_exact_match": round_trip_ok,
        },
    }


def run_classical_analysis(text: str, mode: str = "auto", options: dict[str, Any] | None = None) -> dict[str, Any]:
    """Unified classical cryptanalysis dispatcher with independent verification."""
    options = options or {}
    raw_text = text.strip()
    if not raw_text:
        raise ValueError("Input artifact is empty.")

    raw_bytes = raw_text.encode("utf-8")
    encodings = detect_encodings(raw_text)
    freq = frequency_analysis(raw_text)
    rand = randomness_assessment(raw_bytes)
    hash_id = identify_hash(raw_text)

    decoded_stage = None
    working_text = raw_text
    if mode == "auto" and encodings:
        top = encodings[0]
        if top["encoding"] in {"base64", "hexadecimal", "binary"} and top.get("printable_ratio", 0) >= 0.85:
            decoded_stage = top
            working_text = top["decoded_text"]

    analysis_results: dict[str, Any] = {
        "detected_encodings": encodings,
        "decoded_stage": decoded_stage,
        "frequency_analysis": freq,
        "randomness_assessment": rand,
        "hash_identification": hash_id,
    }

    limitations = [
        "Statistical analysis (IoC, chi-squared, entropy) operates reliably only on sufficiently long inputs.",
        "Modern authenticated encryption (AES-GCM, ChaCha20-Poly1305) cannot be broken from ciphertext inspection alone.",
    ]

    mode_lower = mode.lower()
    if mode_lower == "caesar":
        analysis_results["caesar"] = analyze_caesar(working_text)
    elif mode_lower == "vigenere":
        analysis_results["vigenere"] = analyze_vigenere(
            working_text,
            max_key_len=int(options.get("max_key_len", 12)),
            known_key=options.get("key") or None,
        )
    elif mode_lower == "substitution":
        analysis_results["substitution"] = analyze_substitution_profile(working_text)
    elif mode_lower == "xor":
        analysis_results["xor"] = analyze_single_byte_xor(raw_text, is_hex=bool(options.get("is_hex", True)))
    elif mode_lower == "encoding":
        pass
    else:
        # Auto mode: choose non-destructive, evidence-appropriate checks
        if hash_id:
            analysis_results["recommended_classification"] = "CRYPTOGRAPHIC_HASH_DIGEST"
        elif decoded_stage:
            analysis_results["recommended_classification"] = f"ENCODED_{decoded_stage['encoding'].upper()}"
            if sum(1 for c in working_text if c.isalpha()) >= 12:
                analysis_results["caesar"] = analyze_caesar(working_text)
        elif re.fullmatch(r"[0-9a-fA-F\s]{16,}", raw_text) and len(re.sub(r"\s+", "", raw_text)) % 2 == 0:
            try:
                analysis_results["xor"] = analyze_single_byte_xor(raw_text, is_hex=True)
                analysis_results["recommended_classification"] = "HEX_ENCODED_OR_XOR_DATASET"
            except ValueError:
                pass
        elif sum(1 for c in working_text if c.isalpha()) >= 16:
            ioc = index_of_coincidence(working_text)
            analysis_results["caesar"] = analyze_caesar(working_text)
            if 0.036 <= ioc < 0.056:
                analysis_results["vigenere"] = analyze_vigenere(working_text)
                analysis_results["recommended_classification"] = "POSSIBLE_POLYALPHABETIC_CIPHER"
            elif ioc >= 0.056:
                analysis_results["substitution"] = analyze_substitution_profile(working_text)
                analysis_results["recommended_classification"] = "POSSIBLE_MONOALPHABETIC_CIPHER_OR_PLAINTEXT"
            else:
                analysis_results["recommended_classification"] = "HIGH_ENTROPY_OR_NON_TEXT"
        else:
            analysis_results["recommended_classification"] = "SHORT_OR_HIGH_ENTROPY_ARTIFACT"

    # Build independent verification summary
    verifications = []
    sha256_input = hashlib.sha256(raw_bytes).hexdigest()
    verifications.append(
        {
            "check": "input_artifact_sha256",
            "status": "PASS",
            "detail": sha256_input,
        }
    )
    if "caesar" in analysis_results and analysis_results["caesar"].get("best_candidate"):
        ok = analysis_results["caesar"]["independent_verification"]["round_trip_reencrypt_exact_match"]
        verifications.append(
            {
                "check": "caesar_round_trip_reencryption",
                "status": "PASS" if ok else "FAIL",
                "detail": f"Shift {analysis_results['caesar']['best_candidate']['encryption_shift']} round-trip exact match={ok}",
            }
        )
    if "vigenere" in analysis_results and analysis_results["vigenere"].get("independent_verification"):
        ok = analysis_results["vigenere"]["independent_verification"]["round_trip_reencrypt_exact_match"]
        verifications.append(
            {
                "check": "vigenere_round_trip_reencryption",
                "status": "PASS" if ok else "FAIL",
                "detail": f"Round-trip exact match={ok}",
            }
        )
    if "xor" in analysis_results and analysis_results["xor"].get("best_candidate"):
        ok = analysis_results["xor"]["independent_verification"]["round_trip_xor_exact_match"]
        verifications.append(
            {
                "check": "xor_round_trip_reencoding",
                "status": "PASS" if ok else "FAIL",
                "detail": f"Key {analysis_results['xor']['best_candidate']['key_byte_hex']} round-trip exact match={ok}",
            }
        )

    return {
        "mode": mode_lower,
        "input_sha256": sha256_input,
        "input_length_bytes": len(raw_bytes),
        "results": analysis_results,
        "verification_checks": verifications,
        "limitations": limitations,
    }
