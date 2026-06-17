"""Unit tests covering BIP39 validation and backup scanning."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from app.recovery import BackupScanner, format_report, load_wordlist, mask_phrase, validate_phrase


def build_wordlist() -> list:
    return [f"word{i:04d}" for i in range(2048)]


def phrase_for_entropy(entropy: bytes, words: list) -> str:
