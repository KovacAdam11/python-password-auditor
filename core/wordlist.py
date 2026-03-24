"""
wordlist.py
-----------
Generates targeted wordlists based on personal information.
Demonstrates the concept of targeted/personalized dictionary attacks,
used in real penetration tests when OSINT data is available.
"""

import itertools
import os

COMMON_SUFFIXES = ["", "1", "12", "123", "1234", "!", "!1", "@", "#", "2024", "2023", "2025"]
COMMON_PREFIXES = ["", "1", "the", "my", "i"]
LEET_MAP = str.maketrans("aeiost", "@31057")

COMMON_WORDS = [
    "password", "pass", "login", "welcome", "admin", "secret",
    "qwerty", "abc123", "letmein", "monkey", "dragon", "master",
    "sunshine", "princess", "football", "iloveyou", "superman"
]


def _leet(word: str) -> str:
    return word.translate(LEET_MAP)


def _capitalize_variants(word: str) -> list:
    """Generate capitalization variants of a word."""
    variants = set()
    variants.add(word.lower())
    variants.add(word.upper())
    variants.add(word.capitalize())
    variants.add(word[0].upper() + word[1:].lower() if len(word) > 1 else word.upper())
    return list(variants)


def _build_base_words(name: str = "", year: str = "", keywords: list = None) -> list:
    """Build base words from provided personal info."""
    bases = set(COMMON_WORDS)
    inputs = []

    if name:
        inputs.append(name.lower())
        if len(name) > 3:
            inputs.append(name[:3].lower())

    if year:
        inputs.append(year)
        inputs.append(year[-2:])  # e.g. "90" from "1990"

    if keywords:
        for kw in keywords:
            inputs.append(kw.lower())

    for word in list(inputs):
        for variant in _capitalize_variants(word):
            bases.add(variant)
        bases.add(_leet(word.lower()))

    # Combinations of name + year / keyword + year
    if name and year:
        for variant in _capitalize_variants(name):
            bases.add(variant + year)
            bases.add(variant + year[-2:])
            bases.add(year + variant)

    if keywords and year:
        for kw in keywords:
            for variant in _capitalize_variants(kw):
                bases.add(variant + year)

    return list(bases)


def generate_wordlist(
    output_path: str,
    name: str = "",
    year: str = "",
    keywords: list = None,
) -> int:
    """
    Generate a targeted wordlist and write it to output_path.

    Returns the number of candidates generated.
    """
    bases = _build_base_words(name=name or "", year=year or "", keywords=keywords or [])

    candidates = set()

    for base in bases:
        # Base word alone
        candidates.add(base)

        # With common suffixes
        for suffix in COMMON_SUFFIXES:
            candidates.add(base + suffix)

        # With common prefixes
        for prefix in COMMON_PREFIXES:
            if prefix:
                candidates.add(prefix + base)

    # Pairs: base + base (e.g. johnjohn, john1990)
    if name and year:
        short_name = name.lower()
        for variant in _capitalize_variants(short_name):
            candidates.add(variant + year)
            candidates.add(year + variant)
            for suffix in ["!", "1", "123", "#"]:
                candidates.add(variant + year + suffix)

    # Remove empty or very short candidates
    candidates = {c for c in candidates if len(c) >= 4}

    os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as f:
        for candidate in sorted(candidates):
            f.write(candidate + "\n")

    return len(candidates)
