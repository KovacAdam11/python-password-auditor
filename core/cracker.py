"""
cracker.py
----------
Dictionary attack on password hashes.
Supports MD5, SHA1, SHA256, SHA512.
Also identifies hash type by length and format.
"""

import hashlib
import os

HASH_SIGNATURES = {
    32:  "md5",
    40:  "sha1",
    56:  "sha224",
    64:  "sha256",
    96:  "sha384",
    128: "sha512",
}

SUPPORTED_ALGORITHMS = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512"}


def identify_hash(hash_str: str) -> str:
    """
    Identify hash algorithm by string length and character set.
    Returns algorithm name or empty string if unknown.
    """
    hash_str = hash_str.strip()

    # Must be hex characters only
    try:
        int(hash_str, 16)
    except ValueError:
        return ""

    return HASH_SIGNATURES.get(len(hash_str), "")


def hash_password(password: str, algorithm: str) -> str:
    """Hash a plaintext password with the given algorithm."""
    algorithm = algorithm.lower()
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(f"Unsupported algorithm: {algorithm}. "
                         f"Choose from: {', '.join(SUPPORTED_ALGORITHMS)}")
    h = hashlib.new(algorithm)
    h.update(password.encode("utf-8"))
    return h.hexdigest()


def dictionary_attack(target_hash: str, wordlist_path: str, algorithm: str) -> str:
    """
    Attempt to crack a hash via dictionary attack.

    Args:
        target_hash:   The hash string to crack.
        wordlist_path: Path to newline-separated wordlist file.
        algorithm:     Hash algorithm (md5, sha1, sha256, etc.)

    Returns:
        Plaintext password if found, empty string otherwise.
    """
    target_hash = target_hash.strip().lower()
    algorithm = algorithm.lower()

    if not os.path.exists(wordlist_path):
        print(f"[!] Wordlist not found: {wordlist_path}")
        return ""

    if algorithm not in SUPPORTED_ALGORITHMS:
        print(f"[!] Unsupported algorithm: {algorithm}")
        return ""

    tried = 0
    found = ""

    try:
        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                candidate = line.strip()
                if not candidate:
                    continue

                tried += 1
                if tried % 10000 == 0:
                    print(f"[*] Tried {tried} candidates...", end="\r")

                if hash_password(candidate, algorithm) == target_hash:
                    found = candidate
                    break

    except OSError as e:
        print(f"[!] Error reading wordlist: {e}")

    print(f"[*] Tried {tried} candidates total.    ")
    return found
