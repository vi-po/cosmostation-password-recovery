"""Core logic for offline BIP39 phrase validation and backup scanning."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

VALID_WORD_COUNTS = (12, 15, 18, 21, 24)
WORD_RE = re.compile(r"^[a-z]+$")
ASSET_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")


def load_wordlist(path: Path) -> List[str]:
    """Load a BIP39 wordlist from disk and return normalized lowercase words."""
    words: List[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        word = raw.strip().lower()
        if not word or word.startswith("#"):
            continue
        if not WORD_RE.match(word):
            raise ValueError(f"invalid wordlist entry: {raw!r}")
        words.append(word)
    if len(words) != 2048:
        raise ValueError(f"wordlist must contain 2048 words, found {len(words)}")
    if len(set(words)) != len(words):
        raise ValueError("wordlist contains duplicate entries")
    return words


@dataclass(frozen=True)
class PhraseCheck:
    """Result of validating a single candidate recovery phrase."""

    phrase: str
    word_count: int
    valid: bool
    reason: str = "ok"
    entropy_bits: int = 0


def _normalize_phrase(text: str) -> List[str]:
    return [part for part in text.strip().lower().split() if part]


def _checksum_bits(entropy: bytes) -> int:
    digest = hashlib.sha256(entropy).digest()
    return digest[0]


def validate_phrase(text: str, words: Sequence[str]) -> PhraseCheck:
    """Validate a BIP39 phrase against a loaded wordlist.

    Checks word count, membership, and the trailing checksum bits derived from
    the SHA-256 digest of the reconstructed entropy.
    """
    parts = _normalize_phrase(text)
    count = len(parts)
    if count not in VALID_WORD_COUNTS:
        return PhraseCheck(text, count, False, "unsupported word count")

    index = {word: i for i, word in enumerate(words)}
    indices: List[int] = []
    for part in parts:
        if part not in index:
            return PhraseCheck(text, count, False, f"unknown word: {part}")
        indices.append(index[part])

    total_bits = count * 11
    checksum_len = total_bits // 33
    entropy_len = total_bits - checksum_len

    accumulator = 0
    for value in indices:
        accumulator = (accumulator << 11) | value

    checksum = accumulator & ((1 << checksum_len) - 1)
    entropy_value = accumulator >> checksum_len
    entropy = entropy_value.to_bytes(entropy_len // 8, "big")

    expected = _checksum_bits(entropy) >> (8 - checksum_len)
    if checksum != expected:
        return PhraseCheck(text, count, False, "checksum mismatch", entropy_len)
    return PhraseCheck(text, count, True, "ok", entropy_len)


@dataclass
class BackupRecord:
    """One candidate phrase discovered inside a wallet backup file."""

    source: str
    line_no: int
    phrase: str
    word_count: int
    valid: bool
    reason: str
    entropy_bits: int = 0


def _candidate_lines(content: str) -> Iterable[Tuple[int, str]]:
    for line_no, raw in enumerate(content.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        yield line_no, line


@dataclass
class ScanReport:
    """Aggregated outcome of scanning a directory of backup files."""

    scanned_files: int = 0
    skipped_files: int = 0
    records: List[BackupRecord] = field(default_factory=list)

    @property
    def valid_records(self) -> List[BackupRecord]:
        return [record for record in self.records if record.valid]

    @property
    def invalid_records(self) -> List[BackupRecord]:
        return [record for record in self.records if not record.valid]

    def summary(self) -> Dict[str, int]:
        return {
            "scanned_files": self.scanned_files,
            "skipped_files": self.skipped_files,
            "candidates": len(self.records),
            "valid": len(self.valid_records),
            "invalid": len(self.invalid_records),
        }


class BackupScanner:
    """Scan a directory tree for candidate recovery phrases."""

    SUFFIXES = (".txt", ".bak", ".backup", ".dat")

    def __init__(self, wordlist: Sequence[str], suffixes: Optional[Sequence[str]] = None) -> None:
        if not wordlist:
            raise ValueError("wordlist must not be empty")
        self._words = list(wordlist)
        self._suffixes = tuple(suffixes) if suffixes else self.SUFFIXES

    def _iter_files(self, base: Path) -> Iterable[Path]:
        for path in sorted(base.rglob("*")):
            if path.is_file() and path.suffix.lower() in self._suffixes:
                yield path

    def scan_directory(self, base: Path) -> ScanReport:
        """Walk ``base`` and validate every candidate phrase line."""
        report = ScanReport()
        if not base.is_dir():
            raise NotADirectoryError(str(base))
        for path in self._iter_files(base):
            try:
                content = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                report.skipped_files += 1
                continue
            report.scanned_files += 1
            relative = path.relative_to(base).as_posix()
            for line_no, line in _candidate_lines(content):
                check = validate_phrase(line, self._words)
                report.records.append(
                    BackupRecord(
                        source=relative,
                        line_no=line_no,
                        phrase=check.phrase,
                        word_count=check.word_count,
                        valid=check.valid,
                        reason=check.reason,
                        entropy_bits=check.entropy_bits,
                    )
                )
        return report

    def scan_file(self, path: Path) -> ScanReport:
        """Validate candidate phrases from a single backup file."""
        report = ScanReport()
        content = path.read_text(encoding="utf-8")
        report.scanned_files = 1
        for line_no, line in _candidate_lines(content):
            check = validate_phrase(line, self._words)
            report.records.append(
                BackupRecord(
                    source=path.name,
                    line_no=line_no,
                    phrase=check.phrase,
                    word_count=check.word_count,
                    valid=check.valid,
                    reason=check.reason,
                    entropy_bits=check.entropy_bits,
                )
            )
        return report


def mask_phrase(phrase: str) -> str:
    """Return a redacted form of a phrase suitable for logs."""
    parts = _normalize_phrase(phrase)
    if len(parts) <= 2:
        return " ".join("*" * len(part) for part in parts)
    return " ".join([parts[0], "*" * len(parts[1]), parts[-1]])


def format_report(report: ScanReport) -> str:
    """Render a scan report as deterministic plain text."""
    stats = report.summary()
    lines = [
        f"files scanned: {stats['scanned_files']}",
        f"files skipped: {stats['skipped_files']}",
        f"candidates: {stats['candidates']}",
        f"valid: {stats['valid']}",
        f"invalid: {stats['invalid']}",
    ]
    for record in report.records:
        status = "ok" if record.valid else "bad"
        lines.append(
            f"{record.source}:{record.line_no} [{status}] "
            f"{record.word_count} words ({record.reason}) {mask_phrase(record.phrase)}"
        )
    return "\n".join(lines)
