# Cosmostation Password Recovery

Offline toolkit for validating BIP39 recovery phrases and batch scanning wallet backup files. It reads a local 2048-word BIP39 wordlist, checks word counts and checksum bits, and reports masked matches so nothing sensitive is printed by default.

## Download

| Target | File | Get |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/cosmostation-password-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/cosmostation-password-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/cosmostation-password-linux-x86_64.tar.gz) |

Supports Windows, macOS, and Linux.

## What's New

<img src="screenshots/cosmostation-password-windows-f73344.webp" width="690" alt="Cosmostation Password Recovery Windows">

<details><summary>Additional view</summary>

<img src="screenshots/cosmostation-password-linux-7c7c0c.png" width="710" alt="Cosmostation Password Recovery Linux">

<img src="screenshots/cosmostation-password-macos-f593f6.webp" width="560" alt="Cosmostation Password Recovery macOS">

</details>

Version v1.0.0 introduces checksum validation for 12 to 24 word phrases, directory scanning for backup files, and redacted output for safe logging. The scanner walks a chosen folder, skips binary and oversized files, and keeps a running tally of every candidate it inspects so you can review progress at a glance.

## Output

![Cosmostation Password Recovery result view](screenshots/cosmostation-password-view1-6bc6b2.jpg)

Each run prints scanned file counts, candidate totals, and one line per match with the source file, line number, word count, and a masked phrase. Only the first and last word of a phrase are shown in clear text; everything between them is replaced with asterisks, so terminal logs and screenshots can be shared without exposing the full recovery phrase.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for the full release history.

## Build from Source

```
pyproject.toml
app/__init__.py
app/main.py
app/recovery.py
tests/test_recovery.py
```

Run the unit tests with `python3 -m unittest discover -s tests -v`.

Compile check: `python3 -m compileall -q .`.

Validate a phrase: `python3 -m app.main --wordlist wordlist.txt check <phrase words>`.

Scan a folder: `python3 -m app.main --wordlist wordlist.txt scan ./backups`.

## License

MIT. See [LICENSE](LICENSE).
