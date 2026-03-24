"""
test_auditor.py
---------------
Unit tests for the password auditing tool.
Run with: pytest tests/
"""

import sys
import os
import json
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.strength import analyze_strength, calculate_entropy, get_charset_size, detect_patterns
from core.cracker import identify_hash, hash_password, dictionary_attack
from core.wordlist import generate_wordlist


# ── strength ──────────────────────────────────────────────────────────────────

class TestAnalyzeStrength:

    def test_common_password_is_very_weak(self):
        result = analyze_strength("password")
        assert result["score"] <= 20
        assert result["checks"]["not_common"] is False

    def test_strong_password_high_score(self):
        result = analyze_strength("X!9kP#mQ2vL@wZn5")
        assert result["score"] >= 60

    def test_result_has_required_keys(self):
        result = analyze_strength("test")
        required = ["score", "label", "entropy_bits", "charset_size",
                    "checks", "patterns_detected", "recommendations",
                    "estimated_crack_time", "password_length"]
        for key in required:
            assert key in result, f"Missing key: {key}"

    def test_short_password_fails_length_check(self):
        result = analyze_strength("abc")
        assert result["checks"]["length_ok"] is False

    def test_long_mixed_password_passes_all_checks(self):
        result = analyze_strength("Tr0ub4dor&3xampleP@ss!")
        checks = result["checks"]
        assert checks["has_lowercase"]
        assert checks["has_uppercase"]
        assert checks["has_digits"]
        assert checks["has_special"]

    def test_score_in_range(self):
        for pw in ["a", "password", "P@ssw0rd!", "X!9kP#mQ2vL@wZn5abc"]:
            result = analyze_strength(pw)
            assert 0 <= result["score"] <= 100

    def test_recommendations_not_empty(self):
        result = analyze_strength("weak")
        assert len(result["recommendations"]) > 0


class TestEntropy:

    def test_single_char_low_entropy(self):
        assert calculate_entropy("aaaa") < 1.0

    def test_varied_chars_higher_entropy(self):
        assert calculate_entropy("aAbBcC123!") > calculate_entropy("aaaaaaaaaa")

    def test_empty_string(self):
        assert calculate_entropy("") == 0.0


class TestCharset:

    def test_digits_only(self):
        assert get_charset_size("1234567890") == 10

    def test_lowercase_only(self):
        assert get_charset_size("abcdef") == 26

    def test_mixed(self):
        assert get_charset_size("aA1!") >= 72


class TestPatterns:

    def test_keyboard_walk_detected(self):
        patterns = detect_patterns("qwerty123")
        assert any("walk" in p.lower() for p in patterns)

    def test_repeated_chars_detected(self):
        patterns = detect_patterns("aaabbb111")
        assert any("repeat" in p.lower() for p in patterns)

    def test_year_detected(self):
        patterns = detect_patterns("john1990")
        assert any("year" in p.lower() for p in patterns)

    def test_clean_password_no_patterns(self):
        patterns = detect_patterns("X!9kP#mQ2vL@")
        assert len(patterns) == 0


# ── cracker ───────────────────────────────────────────────────────────────────

class TestIdentifyHash:

    def test_md5_identified(self):
        assert identify_hash("5f4dcc3b5aa765d61d8327deb882cf99") == "md5"

    def test_sha1_identified(self):
        assert identify_hash("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8") == "sha1"

    def test_sha256_identified(self):
        h = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
        assert identify_hash(h) == "sha256"

    def test_unknown_returns_empty(self):
        assert identify_hash("notahash") == ""

    def test_non_hex_returns_empty(self):
        assert identify_hash("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz") == ""


class TestHashPassword:

    def test_md5_known_value(self):
        assert hash_password("password", "md5") == "5f4dcc3b5aa765d61d8327deb882cf99"

    def test_sha1_known_value(self):
        assert hash_password("password", "sha1") == "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"

    def test_sha256_known_value(self):
        h = hash_password("password", "sha256")
        assert len(h) == 64

    def test_unsupported_algorithm_raises(self):
        try:
            hash_password("test", "fakealgo")
            assert False, "Should have raised ValueError"
        except ValueError:
            pass


class TestDictionaryAttack:

    def test_cracks_known_hash(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("wrongpass\npassword\nsecret\n")
            path = f.name
        result = dictionary_attack(
            "5f4dcc3b5aa765d61d8327deb882cf99",
            path, "md5"
        )
        assert result == "password"
        os.unlink(path)

    def test_returns_empty_if_not_found(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("wrong1\nwrong2\n")
            path = f.name
        result = dictionary_attack(
            "5f4dcc3b5aa765d61d8327deb882cf99",
            path, "md5"
        )
        assert result == ""
        os.unlink(path)

    def test_missing_wordlist_returns_empty(self):
        result = dictionary_attack("abc123", "/nonexistent/path.txt", "md5")
        assert result == ""


# ── wordlist ──────────────────────────────────────────────────────────────────

class TestGenerateWordlist:

    def test_generates_file(self):
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            path = f.name
        count = generate_wordlist(path, name="john", year="1990")
        assert os.path.exists(path)
        assert count > 0
        os.unlink(path)

    def test_contains_name_variants(self):
        with tempfile.NamedTemporaryFile(mode="r", suffix=".txt", delete=False) as f:
            path = f.name
        generate_wordlist(path, name="alice", year="2000")
        words = open(path).read().splitlines()
        assert any("alice" in w.lower() for w in words)
        os.unlink(path)

    def test_contains_year_variants(self):
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            path = f.name
        generate_wordlist(path, name="bob", year="1995")
        words = open(path).read().splitlines()
        assert any("1995" in w for w in words)
        os.unlink(path)

    def test_minimum_length_filter(self):
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            path = f.name
        generate_wordlist(path, name="jo", year="99")
        words = open(path).read().splitlines()
        assert all(len(w) >= 4 for w in words)
        os.unlink(path)

    def test_no_duplicates(self):
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            path = f.name
        generate_wordlist(path, name="test", year="2020", keywords=["cyber"])
        words = open(path).read().splitlines()
        assert len(words) == len(set(words))
        os.unlink(path)
