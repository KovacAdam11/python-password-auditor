"""
strength.py
-----------
Password strength analysis:
- Length, character set checks
- Entropy calculation
- Common password detection
- Pattern detection (keyboard walks, repeated chars, dates)
- Actionable recommendations
"""

import re
import math
import string

COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "1234567",
    "qwerty", "abc123", "password1", "111111", "123123", "admin",
    "letmein", "welcome", "monkey", "dragon", "master", "sunshine",
    "princess", "shadow", "superman", "michael", "football", "iloveyou",
    "trustno1", "hello", "charlie", "donald", "password123", "qwerty123",
    "passw0rd", "1q2w3e4r", "starwars", "login", "test", "1234", "root",
    "toor", "pass", "secret", "god", "love", "sex", "admin123"
}

KEYBOARD_WALKS = [
    "qwerty", "qwertyuiop", "asdfgh", "asdfghjkl", "zxcvbn",
    "1234567890", "qazwsx", "1qaz2wsx", "zaq1xsw2"
]

SCORE_LABELS = {
    (0, 20):  ("Very Weak",  "danger"),
    (20, 40): ("Weak",       "warning"),
    (40, 60): ("Fair",       "warning"),
    (60, 80): ("Strong",     "success"),
    (80, 101):("Very Strong","success"),
}


def calculate_entropy(password: str) -> float:
    """Shannon entropy in bits."""
    if not password:
        return 0.0
    freq = {}
    for ch in password:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(password)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def get_charset_size(password: str) -> int:
    """Estimate the character pool size used."""
    pool = 0
    if any(c in string.ascii_lowercase for c in password):
        pool += 26
    if any(c in string.ascii_uppercase for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += 32
    return pool or 1


def detect_patterns(password: str) -> list:
    """Return list of detected weak patterns."""
    patterns = []
    lower = password.lower()

    # Keyboard walk
    for walk in KEYBOARD_WALKS:
        if walk in lower or walk[::-1] in lower:
            patterns.append(f"Keyboard walk detected ('{walk}')")
            break

    # Repeated characters
    if re.search(r'(.)\1{2,}', password):
        patterns.append("Repeated characters (e.g. 'aaa', '111')")

    # Date-like patterns
    if re.search(r'(19|20)\d{2}', password):
        patterns.append("Year pattern detected (e.g. 1990, 2024)")
    if re.search(r'\b(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\b', password):
        patterns.append("Date pattern detected (MMDD)")

    # Starts/ends with digit(s) only
    if re.match(r'^\d+', password) or re.search(r'\d+$', password):
        patterns.append("Digits only at start or end (predictable padding)")

    # Leet speak substitutions that don't add much entropy
    leet_map = str.maketrans("@403!1", "aaoei1")
    if lower.translate(leet_map) in COMMON_PASSWORDS:
        patterns.append("Common password with leet substitutions (e.g. p@ssw0rd)")

    return patterns


def analyze_strength(password: str) -> dict:
    """
    Full password strength analysis.

    Returns a dict with:
        score (0-100), label, entropy, length, checks, patterns, recommendations
    """
    score = 0
    checks = {}
    recommendations = []

    length = len(password)
    checks["length_ok"] = length >= 12
    checks["has_lowercase"] = bool(re.search(r'[a-z]', password))
    checks["has_uppercase"] = bool(re.search(r'[A-Z]', password))
    checks["has_digits"] = bool(re.search(r'\d', password))
    checks["has_special"] = bool(re.search(r'[^a-zA-Z0-9]', password))
    checks["not_common"] = password.lower() not in COMMON_PASSWORDS

    # Scoring
    if length >= 8:   score += 10
    if length >= 12:  score += 15
    if length >= 16:  score += 10
    if length >= 20:  score += 5

    if checks["has_lowercase"]: score += 10
    if checks["has_uppercase"]: score += 10
    if checks["has_digits"]:    score += 10
    if checks["has_special"]:   score += 15

    charset = get_charset_size(password)
    if charset >= 62: score += 10
    if charset >= 72: score += 5

    entropy = calculate_entropy(password)
    if entropy >= 3.0: score += 5
    if entropy >= 3.5: score += 5

    if not checks["not_common"]:
        score = min(score, 10)

    patterns = detect_patterns(password)
    score = max(0, score - len(patterns) * 8)
    score = min(score, 100)

    # Label
    label = "Unknown"
    severity = "info"
    for (lo, hi), (lbl, sev) in SCORE_LABELS.items():
        if lo <= score < hi:
            label = lbl
            severity = sev
            break

    # Recommendations
    if not checks["length_ok"]:
        recommendations.append("Use at least 12 characters (16+ recommended)")
    if not checks["has_uppercase"]:
        recommendations.append("Add uppercase letters (A-Z)")
    if not checks["has_lowercase"]:
        recommendations.append("Add lowercase letters (a-z)")
    if not checks["has_digits"]:
        recommendations.append("Add numbers (0-9)")
    if not checks["has_special"]:
        recommendations.append("Add special characters (!@#$%^&*)")
    if not checks["not_common"]:
        recommendations.append("This is a commonly known password — change it immediately")
    if patterns:
        recommendations.append("Avoid predictable patterns (keyboard walks, dates, repeated chars)")
    if not recommendations:
        recommendations.append("Password looks strong. Consider using a password manager.")

    crack_time = estimate_crack_time(charset, length)

    return {
        "password_length": length,
        "score": score,
        "label": label,
        "severity": severity,
        "entropy_bits": round(entropy, 2),
        "charset_size": charset,
        "checks": checks,
        "patterns_detected": patterns,
        "estimated_crack_time": crack_time,
        "recommendations": recommendations,
    }


def estimate_crack_time(charset: int, length: int) -> str:
    """
    Rough offline crack time estimate at 10 billion guesses/second
    (modern GPU hashcat benchmark for MD5).
    """
    combinations = charset ** length
    guesses_per_second = 10_000_000_000

    seconds = combinations / guesses_per_second

    if seconds < 1:
        return "Less than 1 second"
    elif seconds < 60:
        return f"~{int(seconds)} seconds"
    elif seconds < 3600:
        return f"~{int(seconds / 60)} minutes"
    elif seconds < 86400:
        return f"~{int(seconds / 3600)} hours"
    elif seconds < 31536000:
        return f"~{int(seconds / 86400)} days"
    elif seconds < 3153600000:
        return f"~{int(seconds / 31536000)} years"
    else:
        return "Centuries+"
