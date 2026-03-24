#!/usr/bin/env python3
"""
Python Password Auditing Tool
==============================
Analyzes password strength, cracks hashes via dictionary attack,
and generates custom wordlists. For authorized security auditing only.
"""

import argparse
import sys
from core.strength import analyze_strength
from core.cracker import dictionary_attack, identify_hash
from core.wordlist import generate_wordlist
from core.report import print_strength_report, save_report


def banner():
    print("""
╔══════════════════════════════════════╗
║     Python Password Auditing Tool    ║
║   For authorized auditing only       ║
╚══════════════════════════════════════╝
""")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Password strength analyzer, hash cracker and wordlist generator",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Modes:
  analyze   Check strength of a password
  crack     Dictionary attack on a hash
  generate  Generate a custom wordlist
  identify  Identify hash type

Examples:
  python auditor.py analyze --password "MyP@ssw0rd"
  python auditor.py crack --hash 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist wordlists/top1000.txt
  python auditor.py generate --name "john" --year 1990 --output wordlists/custom.txt
  python auditor.py identify --hash 5f4dcc3b5aa765d61d8327deb882cf99
        """
    )

    subparsers = parser.add_subparsers(dest="mode", required=True)

    # --- analyze ---
    p_analyze = subparsers.add_parser("analyze", help="Analyze password strength")
    p_analyze.add_argument("--password", "-p", required=True, help="Password to analyze")
    p_analyze.add_argument("--output", "-o", help="Save report to JSON file")

    # --- crack ---
    p_crack = subparsers.add_parser("crack", help="Dictionary attack on a hash")
    p_crack.add_argument("--hash", required=True, help="Hash to crack")
    p_crack.add_argument("--wordlist", "-w", default="wordlists/top1000.txt",
                         help="Path to wordlist file (default: wordlists/top1000.txt)")
    p_crack.add_argument("--algorithm", "-a", default="auto",
                         help="Hash algorithm: md5, sha1, sha256, sha512, auto (default: auto)")

    # --- generate ---
    p_gen = subparsers.add_parser("generate", help="Generate a custom wordlist")
    p_gen.add_argument("--name", help="Target name (e.g. john)")
    p_gen.add_argument("--year", help="Birth year or important year (e.g. 1990)")
    p_gen.add_argument("--keywords", nargs="+", help="Additional keywords")
    p_gen.add_argument("--output", "-o", default="wordlists/custom.txt",
                       help="Output file (default: wordlists/custom.txt)")

    # --- identify ---
    p_id = subparsers.add_parser("identify", help="Identify hash type by length/format")
    p_id.add_argument("--hash", required=True, help="Hash string to identify")

    return parser.parse_args()


def main():
    banner()
    args = parse_args()

    if args.mode == "analyze":
        result = analyze_strength(args.password)
        print_strength_report(result)
        if args.output:
            save_report(result, args.output)
            print(f"\n[+] Report saved to {args.output}")

    elif args.mode == "crack":
        algo = args.algorithm
        if algo == "auto":
            algo = identify_hash(args.hash)
            if algo:
                print(f"[*] Detected hash type: {algo}")
            else:
                print("[!] Could not auto-detect hash type. Trying MD5.")
                algo = "md5"

        print(f"[*] Hash     : {args.hash}")
        print(f"[*] Algorithm: {algo}")
        print(f"[*] Wordlist : {args.wordlist}")
        print("-" * 45)
        result = dictionary_attack(args.hash, args.wordlist, algo)
        if result:
            print(f"\n[+] PASSWORD FOUND: {result}")
        else:
            print("\n[-] Password not found in wordlist.")

    elif args.mode == "generate":
        count = generate_wordlist(
            output_path=args.output,
            name=args.name,
            year=args.year,
            keywords=args.keywords or []
        )
        print(f"[+] Generated {count} password candidates → {args.output}")

    elif args.mode == "identify":
        algo = identify_hash(args.hash)
        if algo:
            print(f"[+] Hash type: {algo}")
        else:
            print("[-] Unknown hash format.")


if __name__ == "__main__":
    main()
