# Python Password Auditing Tool

A command-line password security toolkit built from scratch in Python. Analyzes password strength using entropy and pattern detection, cracks hashes via dictionary attack, and generates targeted wordlists. Built as a portfolio project demonstrating practical knowledge of authentication security for a cybersecurity career.

> ⚠️ **Ethical use only.** This tool is intended exclusively for authorized security auditing, CTF challenges, and testing systems you own or have explicit written permission to test. Unauthorized use is illegal.

---

## Features

- **Password strength analyzer** — entropy calculation, charset detection, pattern recognition (keyboard walks, date patterns, leet speak), crack time estimation
- **Hash identifier** — detects MD5, SHA1, SHA224, SHA256, SHA384, SHA512 by length and format
- **Dictionary attack** — cracks password hashes against a wordlist (supports all common hash algorithms)
- **Wordlist generator** — builds targeted candidate lists from personal info (name, year, keywords) using common mutation rules
- **JSON export** — saves analysis reports for documentation and reporting
- **No external dependencies** — uses Python standard library only

---

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/python-password-auditor.git
cd python-password-auditor
pip install -r requirements.txt   # only installs pytest for testing
```

Python 3.8+ required.

---

## Usage

### Analyze password strength

```bash
python auditor.py analyze --password "MyP@ssw0rd"
python auditor.py analyze --password "hunter2" --output report.json
```

### Identify a hash type

```bash
python auditor.py identify --hash 5f4dcc3b5aa765d61d8327deb882cf99
# Output: [+] Hash type: md5
```

### Crack a hash with dictionary attack

```bash
# Auto-detect hash type
python auditor.py crack --hash 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist wordlists/top1000.txt

# Specify algorithm
python auditor.py crack --hash 5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8 \
    --wordlist wordlists/top1000.txt --algorithm sha1
```

### Generate a targeted wordlist

```bash
python auditor.py generate --name john --year 1990 --output wordlists/custom.txt
python auditor.py generate --name alice --year 2000 --keywords cyber security --output wordlists/alice.txt
```

---

## Example output

### Strength analysis

```
╔══════════════════════════════════════╗
║     Python Password Auditing Tool    ║
║   For authorized auditing only       ║
╚══════════════════════════════════════╝

==================================================
  PASSWORD STRENGTH REPORT
==================================================

  Score  : 15/100  [█░░░░░░░░░]  Very Weak
  Length : 8 characters
  Entropy: 2.75 bits
  Charset: 36 possible characters
  Est. crack time (10B guesses/s): ~3 minutes

  Checks:
    [-] Length >= 12
    [+] Lowercase letters
    [-] Uppercase letters
    [+] Digits
    [-] Special characters
    [-] Not a common password

  Patterns detected:
    [!] Common password with leet substitutions (e.g. p@ssw0rd)

  Recommendations:
    -> Use at least 12 characters (16+ recommended)
    -> Add uppercase letters (A-Z)
    -> Add special characters (!@#$%^&*)
    -> This is a commonly known password — change it immediately
    -> Avoid predictable patterns (keyboard walks, dates, repeated chars)
```

### Dictionary attack

```
[*] Detected hash type: md5
[*] Hash     : 5f4dcc3b5aa765d61d8327deb882cf99
[*] Algorithm: md5
[*] Wordlist : wordlists/top1000.txt
---------------------------------------------
[*] Tried 6 candidates total.

[+] PASSWORD FOUND: password
```

---

## Running tests

```bash
pytest tests/ -v
```

30 unit tests covering strength analysis, entropy, pattern detection, hash identification, dictionary attack, and wordlist generation.

---

## Project structure

```
python-password-auditor/
├── auditor.py               # Entry point, CLI argument parsing
├── core/
│   ├── strength.py          # Strength scoring, entropy, pattern detection
│   ├── cracker.py           # Hash identification, dictionary attack
│   ├── wordlist.py          # Targeted wordlist generation
│   └── report.py            # Output formatting, JSON export
├── tests/
│   └── test_auditor.py      # 30 unit tests (pytest)
├── wordlists/
│   └── top1000.txt          # Common passwords for demo/testing
├── example_output.json      # Sample JSON report
├── requirements.txt
└── .gitignore
```

---

## Technical concepts demonstrated

- **Password entropy** — Shannon entropy calculation to quantify randomness
- **Hash functions** — MD5, SHA1, SHA256 and their use in password storage
- **Dictionary attacks** — how offline hash cracking works against weak passwords
- **Credential stuffing / targeted attacks** — OSINT-based wordlist generation
- **Pattern analysis** — detecting keyboard walks, date reuse, leet substitutions
- **Brute-force time estimation** — combinatorics applied to attacker capability (10B/s GPU benchmark)

---

## Legal disclaimer

This tool is provided for **educational purposes and authorized security auditing only**. Never use this against accounts, systems, or hashes you do not own or have explicit written permission to test. The author assumes no liability for misuse.

---

## Author

Built as part of a cybersecurity portfolio. See also: [python-port-scanner](https://github.com/YOUR_USERNAME/python-port-scanner) for TCP scanning and banner grabbing.
