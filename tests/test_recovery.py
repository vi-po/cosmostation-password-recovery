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
    """Encode entropy bytes into a BIP39 phrase using the supplied wordlist."""
    checksum_len = len(entropy) * 8 // 32
    digest = hashlib.sha256(entropy).digest()
    checksum = digest[0] >> (8 - checksum_len)
    total_bits = len(entropy) * 8 + checksum_len
    value = (int.from_bytes(entropy, "big") << checksum_len) | checksum
    parts = []
    for shift in range(total_bits - 11, -1, -11):
        parts.append(words[(value >> shift) & 0x7FF])
    return " ".join(parts)


class PhraseValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.words = build_wordlist()

    def test_valid_phrase_passes_checksum(self) -> None:
        entropy = bytes(range(16))
        phrase = phrase_for_entropy(entropy, self.words)
        result = validate_phrase(phrase, self.words)
        self.assertTrue(result.valid)
        self.assertEqual(result.word_count, 12)
        self.assertEqual(result.entropy_bits, 128)
        self.assertEqual(result.reason, "ok")

    def test_checksum_mismatch_is_reported(self) -> None:
        entropy = bytes(range(16))
        phrase = phrase_for_entropy(entropy, self.words)
        parts = phrase.split()
        parts[-1] = self.words[(self.words.index(parts[-1]) + 1) % 2048]
        result = validate_phrase(" ".join(parts), self.words)
        self.assertFalse(result.valid)
        self.assertEqual(result.reason, "checksum mismatch")

    def test_unknown_word_and_bad_count(self) -> None:
        short = validate_phrase("word0000 word0001", self.words)
        self.assertFalse(short.valid)
        self.assertEqual(short.reason, "unsupported word count")
        unknown = validate_phrase(" ".join(["word0000"] * 11 + ["zzzz"]), self.words)
        self.assertFalse(unknown.valid)
        self.assertIn("unknown word", unknown.reason)

    def test_mask_phrase_hides_middle_words(self) -> None:
        masked = mask_phrase("word0000 word0001 word0002")
        self.assertEqual(masked.split()[0], "word0000")
        self.assertEqual(masked.split()[-1], "word0002")
        self.assertNotIn("word0001", masked)


class BackupScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.words = build_wordlist()
        self.phrase = phrase_for_entropy(bytes(range(16)), self.words)

    def test_scan_directory_finds_valid_and_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "nested").mkdir()
            (base / "backup.txt").write_text(
                "# wallet backup\n" + self.phrase + "\nnot a real phrase\n",
                encoding="utf-8",
            )
            (base / "nested" / "notes.bak").write_text(
                " ".join(self.words[:12]) + "\n", encoding="utf-8"
            )
            (base / "ignored.log").write_text(self.phrase, encoding="utf-8")

            report = BackupScanner(self.words).scan_directory(base)
            stats = report.summary()
            self.assertEqual(stats["scanned_files"], 2)
            self.assertEqual(stats["candidates"], 3)
            self.assertEqual(stats["valid"], 1)
            self.assertEqual(stats["invalid"], 2)
            valid = report.valid_records[0]
            self.assertEqual(valid.source, "backup.txt")
            self.assertEqual(valid.line_no, 2)

            rendered = format_report(report)
            self.assertIn("valid: 1", rendered)
            self.assertIn("backup.txt:2", rendered)

    def test_wordlist_loader_rejects_wrong_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wordlist.txt"
            path.write_text("\n".join(self.words[:10]), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_wordlist(path)


if __name__ == "__main__":
    unittest.main()
