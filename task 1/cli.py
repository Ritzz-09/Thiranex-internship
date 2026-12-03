"""Command-line interface for the Password Strength Analyzer."""

from __future__ import annotations

import argparse
import getpass
import sys

from analyzer import AnalysisResult, analyze_password
from storage import PasswordHistoryStore
from suggester import suggest_alternatives


def _supports_color() -> bool:
    return sys.stdout.isatty()


def _c(text: str, code: str) -> str:
    if not _supports_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def _strength_color(strength: str) -> str:
    mapping = {
        "Very Weak": "91",   # Bright red
        "Weak": "31",        # Red
        "Fair": "33",        # Yellow
        "Strong": "92",      # Bright green
        "Very Strong": "32", # Green
    }
    return mapping.get(strength, "0")


def print_analysis(result: AnalysisResult, reused_info: tuple[bool, str | None] | None = None) -> None:
    color = _strength_color(result.strength)
    bar_filled = round(result.score / 5)
    bar = "#" * bar_filled + "-" * (20 - bar_filled)

    print()
    print(_c("=== Password Strength Analysis ===", "1;36"))
    print(f"Strength : {_c(result.strength, f'1;{color}')} ({result.score}/100) [{_c(bar, color)}]")
    print(
        f"Metrics  : Length={result.length} | Unique={result.unique_chars} "
        f"({int(result.uniqueness_ratio * 100)}%) | Pool={result.pool_size} | "
        f"Entropy={result.entropy_bits} bits"
    )
    print(
        f"Crack Est: Online={result.crack_times['online_throttled']} | "
        f"Slow Hash={result.crack_times['offline_slow_hash']} | "
        f"Fast GPU={result.crack_times['offline_fast_gpu']}"
    )

    if reused_info is not None:
        reused, created_at = reused_info
        if reused:
            print(_c(f"Reuse    : [FAIL] Previously used on {created_at}!", "1;91"))
        else:
            print(_c("Reuse    : [PASS] Not found in your saved password history.", "32"))

    print("\nChecks:")
    for chk in result.checks:
        badge = _c("[PASS]", "32") if chk.passed else _c("[FAIL]", "91")
        print(f"  {badge} {chk.name:<26} {chk.detail}")

    if result.warnings:
        print(_c("\nWarnings:", "1;33"))
        for w in result.warnings:
            print(f"  - {w}")

    if result.recommendations:
        print(_c("\nRecommendations:", "1;34"))
        for r in result.recommendations:
            print(f"  - {r}")


def print_suggestions(base_password: str = "") -> None:
    print(_c("\n=== Stronger Password Alternatives (CSPRNG) ===", "1;36"))
    for idx, item in enumerate(suggest_alternatives(base_password), start=1):
        print(
            f"  {idx}. {item.label}: {_c(item.password, '1;32')} "
            f"(Score: {item.analysis.score}/100, {item.analysis.entropy_bits} bits)"
        )
        print(f"     {item.description}")


def print_crypto_concepts() -> None:
    print(_c("\n=== Password Security & Cryptography Concepts ===", "1;36"))
    concepts = [
        ("Entropy (Bits)", "Measures unpredictability: log2(pool_size) * length. Every +1 bit doubles brute-force work."),
        ("Salting", "A unique random 128-bit salt per password stops rainbow tables and identical-hash detection."),
        ("Key Stretching (scrypt)", "Intentionally slow, memory-hard hashing makes offline GPU cracking vastly harder."),
        ("Constant-Time Compare", "hmac.compare_digest prevents timing side-channel attacks during hash verification."),
        ("CSPRNG (secrets)", "Generated passwords use OS randomness (secrets), never predictable PRNGs (random)."),
        ("No Password Reuse", "Comparing salted hashes in SQLite blocks reusing old passwords without storing plaintext."),
    ]
    for title, desc in concepts:
        print(f"  * {_c(title, '1')}: {desc}")


def interactive_loop(store: PasswordHistoryStore, username: str) -> None:
    print(_c("Password Strength Analyzer (Interactive Mode)", "1;36"))
    print(f"Active user profile: {_c(username, '1')} | DB: {store.db_path}")

    while True:
        print(
            "\nChoose an action:\n"
            "  1. Analyze a password (masked input)\n"
            "  2. Analyze a password (visible input)\n"
            "  3. Generate strong password alternatives\n"
            "  4. Save a password hash to history (reuse-protected)\n"
            "  5. View saved password hash history\n"
            "  6. Learn security & cryptography concepts\n"
            "  7. Clear history for current user\n"
            "  0. Exit"
        )
        choice = input("Select [0-7]: ").strip()

        if choice in {"1", "2"}:
            pwd = getpass.getpass("Enter password (hidden): ") if choice == "1" else input("Enter password: ")
            result = analyze_password(pwd)
            reused_info = store.is_reused(pwd, username=username)
            print_analysis(result, reused_info=reused_info)
            if result.score < 80 or reused_info[0]:
                print_suggestions(pwd)
        elif choice == "3":
            print_suggestions()
        elif choice == "4":
            pwd = getpass.getpass("Enter password to save (hidden): ")
            result = analyze_password(pwd)
            if result.score < 65:
                print(_c(f"Warning: Password strength is only '{result.strength}' ({result.score}/100).", "33"))
                confirm = input("Save anyway? [y/N]: ").strip().lower()
                if confirm != "y":
                    print("Skipped saving.")
                    continue
            try:
                entry = store.save_password(pwd, username=username)
                print(
                    _c("Saved securely!", "32")
                    + f" ID={entry.id} | Algo={entry.algorithm} | Salt={entry.salt_preview} | Hash={entry.hash_preview}"
                )
            except ValueError as exc:
                print(_c(f"Blocked: {exc}", "91"))
        elif choice == "5":
            entries = store.list_history(username=username)
            if not entries:
                print("No saved password history for this user.")
            else:
                print(_c(f"\nSaved Hashes for '{username}' (no plaintext stored):", "1;36"))
                for e in entries:
                    print(
                        f"  #{e.id} | {e.created_at} | {e.algorithm} | "
                        f"salt={e.salt_preview} | hash={e.hash_preview}"
                    )
        elif choice == "6":
            print_crypto_concepts()
        elif choice == "7":
            deleted = store.clear_history(username=username)
            print(f"Cleared {deleted} history record(s) for '{username}'.")
        elif choice == "0":
            print("Goodbye.")
            break
        else:
            print("Invalid option. Please enter 0–7.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Password Strength Analyzer & Reuse Prevention Tool")
    parser.add_argument("-p", "--password", help="Password to analyze non-interactively")
    parser.add_argument("-u", "--user", default="default", help="Username for password reuse history (default: 'default')")
    parser.add_argument("--save", action="store_true", help="Hash and save the analyzed password to SQLite history")
    parser.add_argument("--suggest", action="store_true", help="Generate stronger password alternatives")
    parser.add_argument("--history", action="store_true", help="Show saved salted hash history for --user")
    parser.add_argument("--clear-history", action="store_true", help="Clear saved password history for --user")
    parser.add_argument("--concepts", action="store_true", help="Print password security & cryptography concepts")
    parser.add_argument("--db", default=None, help="Custom SQLite database path")

    args = parser.parse_args(argv)
    store = PasswordHistoryStore(args.db) if args.db else PasswordHistoryStore()

    ran_flag = False
    if args.clear_history:
        deleted = store.clear_history(username=args.user)
        print(f"Cleared {deleted} history record(s) for '{args.user}'.")
        ran_flag = True

    if args.password is not None:
        result = analyze_password(args.password)
        reused_info = store.is_reused(args.password, username=args.user)
        print_analysis(result, reused_info=reused_info)
        if result.score < 80 or reused_info[0] or args.suggest:
            print_suggestions(args.password)
        if args.save:
            try:
                entry = store.save_password(args.password, username=args.user)
                print(
                    _c("\nSaved securely to SQLite!", "32")
                    + f" Algo={entry.algorithm} | Salt={entry.salt_preview} | Hash={entry.hash_preview}"
                )
            except ValueError as exc:
                print(_c(f"\nSave blocked: {exc}", "91"))
                return 1
        ran_flag = True
    elif args.suggest:
        print_suggestions()
        ran_flag = True

    if args.history:
        entries = store.list_history(username=args.user)
        if not entries:
            print(f"No password history recorded for '{args.user}'.")
        else:
            print(f"Password Hash History for '{args.user}':")
            for e in entries:
                print(f"  #{e.id} | {e.created_at} | {e.algorithm} | salt={e.salt_preview} | hash={e.hash_preview}")
        ran_flag = True

    if args.concepts:
        print_crypto_concepts()
        ran_flag = True

    if not ran_flag:
        interactive_loop(store, args.user)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
