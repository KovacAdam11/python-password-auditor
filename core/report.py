"""
report.py
---------
Pretty-print strength analysis results and export to JSON.
"""

import json
import datetime
from typing import Dict

BARS = {
    "danger":  "██░░░░░░░░",
    "warning": "█████░░░░░",
    "success": "██████████",
}

CHECK_ICONS = {True: "[+]", False: "[-]"}


def _score_bar(score: int) -> str:
    filled = int(score / 10)
    return "█" * filled + "░" * (10 - filled)


def print_strength_report(result: Dict) -> None:
    """Print a formatted strength report to stdout."""
    print("=" * 50)
    print(f"  PASSWORD STRENGTH REPORT")
    print("=" * 50)

    score = result["score"]
    label = result["label"]
    bar = _score_bar(score)

    print(f"\n  Score  : {score}/100  [{bar}]  {label}")
    print(f"  Length : {result['password_length']} characters")
    print(f"  Entropy: {result['entropy_bits']} bits")
    print(f"  Charset: {result['charset_size']} possible characters")
    print(f"  Est. crack time (10B guesses/s): {result['estimated_crack_time']}")

    print("\n  Checks:")
    checks = result["checks"]
    labels = {
        "length_ok":     "Length >= 12",
        "has_lowercase": "Lowercase letters",
        "has_uppercase": "Uppercase letters",
        "has_digits":    "Digits",
        "has_special":   "Special characters",
        "not_common":    "Not a common password",
    }
    for key, desc in labels.items():
        icon = CHECK_ICONS[checks.get(key, False)]
        print(f"    {icon} {desc}")

    if result["patterns_detected"]:
        print("\n  Patterns detected:")
        for p in result["patterns_detected"]:
            print(f"    [!] {p}")

    print("\n  Recommendations:")
    for rec in result["recommendations"]:
        print(f"    -> {rec}")

    print()


def save_report(result: Dict, filepath: str) -> None:
    """Export strength analysis result to a JSON file."""
    output = {
        "meta": {
            "tool": "python-password-auditor",
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        },
        "analysis": result,
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)
