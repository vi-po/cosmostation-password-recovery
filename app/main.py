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


