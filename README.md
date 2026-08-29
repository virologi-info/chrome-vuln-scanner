# Chrome Vulnerability Scanner

A small **defensive, version-based** Chrome vulnerability checker.

## Important assessment model

The checker now uses three explicit states:

- `VULNERABLE` — installed/provided version is older than the configured fixed version.
- `NOT_VULNERABLE` — version is at or newer than the configured fixed version for the CVEs checked.
- `UNKNOWN` — version cannot be parsed or the assessment cannot be completed.

`UNKNOWN` is never treated as safe.

## Usage

```bash
python3 chrome-vuln-checker.py --version 152.0.7977.65
python3 chrome-vuln-checker.py --version 152.0.7977.65 --json report.json
python3 chrome-vuln-checker.py --version 152.0.7977.65 --html report.html
```

When no `--version` is supplied the scanner attempts local Chrome detection on macOS, Windows, and common Linux installations.

The English command-line wrapper is:

```bash
python3 chrome-vuln-checker-en.py --version 152.0.7977.65
```

Both entry points share the same canonical assessment engine to avoid database and logic drift.

## Limitations

- The vulnerability list is curated in the repository and is not yet an automatic vendor/CVE feed.
- Results are based on version comparison. They are not exploit confirmation and do not guarantee that a host is secure.
- Always validate remediation against the current vendor advisory.

## Development

Regression tests cover invalid/unknown versions, vulnerable versions, fixed versions, and HTML escaping. GitHub Actions runs the tests automatically.
