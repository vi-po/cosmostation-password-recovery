"""Command line entry point for the offline recovery toolkit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from .recovery import (
    BackupScanner,
    format_report,
    load_wordlist,
    mask_phrase,
    validate_phrase,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cosmostation-password-recovery",
        description="Validate BIP39 phrases and scan wallet backup files offline.",
    )
    parser.add_argument(
        "--wordlist",
        type=Path,
        default=Path("wordlist.txt"),
        help="path to a 2048 word BIP39 wordlist",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="validate a single recovery phrase")
    check.add_argument("phrase", nargs="+", help="space separated phrase words")

    scan = sub.add_parser("scan", help="scan a directory of backup files")
    scan.add_argument("directory", type=Path, help="directory to scan")
    scan.add_argument("--show-phrases", action="store_true", help="print full phrases")
    scan.add_argument("--only-valid", action="store_true", help="print only valid matches")
    return parser


def run_check(words: Sequence[str], phrase_parts: Sequence[str]) -> int:
    phrase = " ".join(phrase_parts)
    result = validate_phrase(phrase, words)
    status = "valid" if result.valid else "invalid"
    print(f"{status}: {result.word_count} words ({result.reason})")
    if result.valid:
        print(f"entropy bits: {result.entropy_bits}")
        print(f"phrase: {mask_phrase(result.phrase)}")
    return 0 if result.valid else 1


def run_scan(
    words: Sequence[str],
    directory: Path,
    show_phrases: bool = False,
    only_valid: bool = False,
) -> int:
    scanner = BackupScanner(words)
    report = scanner.scan_directory(directory)
    if only_valid:
        report.records = report.valid_records
    if show_phrases:
        print(format_report(report))
    else:
        stats = report.summary()
        print(
            "scanned {scanned_files} files, {candidates} candidates, "
            "{valid} valid, {invalid} invalid".format(**stats)
        )
        for record in report.records:
            status = "ok" if record.valid else "bad"
            print(
                f"{record.source}:{record.line_no} [{status}] "
                f"{mask_phrase(record.phrase)}"
            )
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        words = load_wordlist(args.wordlist)
    except (OSError, ValueError) as error:
        print(f"wordlist error: {error}", file=sys.stderr)
        return 2

    if args.command == "check":
        return run_check(words, args.phrase)
    if args.command == "scan":
        try:
            return run_scan(
                words,
                args.directory,
                show_phrases=args.show_phrases,
                only_valid=args.only_valid,
            )
        except (OSError, NotADirectoryError) as error:
            print(f"scan error: {error}", file=sys.stderr)
            return 2
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
