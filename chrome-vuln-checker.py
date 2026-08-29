#!/usr/bin/env python3
"""
Chrome vulnerability checker (defensive).

Checks an installed/provided Chrome version against a small curated database.
A result can be VULNERABLE, NOT_VULNERABLE, or UNKNOWN. UNKNOWN is used when
the version cannot be parsed; it is never silently treated as safe.
"""

import argparse
import datetime
import html
import json
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys

VULNS = {
    "CVE-2026-79266": {
        "title": "Use-After-Free di DevTools",
        "fixed": "152.0.7977.65",
        "cvss": "8.8 (High)",
        "cwe": "CWE-416 (Use After Free)",
        "published": "2026-08-25",
        "description": (
            "Use-after-free di komponen DevTools. Penilaian tool ini hanya "
            "berdasarkan versi dan bukan pembuktian eksploitasi."
        ),
        "impact": ["Eksekusi kode arbitrer", "Kebocoran memori"],
        "remedy": "Update Chrome ke versi vendor yang sudah memperbaiki CVE ini.",
    },
}

VERSION_RE = re.compile(r"^\s*(\d+)\.(\d+)\.(\d+)\.(\d+)(?:\s|$)")


def parse_version(value):
    """Return a four-integer tuple or None for an invalid version."""
    match = VERSION_RE.match(value or "")
    if not match:
        return None
    return tuple(int(x) for x in match.groups())


def compare_version(installed, fixed):
    """Return VULNERABLE / NOT_VULNERABLE / UNKNOWN."""
    current = parse_version(installed)
    fixed_tuple = parse_version(fixed)
    if current is None or fixed_tuple is None:
        return "UNKNOWN"
    return "NOT_VULNERABLE" if current >= fixed_tuple else "VULNERABLE"


def _run_version_command(command):
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    text = (proc.stdout or proc.stderr or "").strip()
    match = re.search(r"(\d+\.\d+\.\d+\.\d+)", text)
    return match.group(1) if match else None


def get_chrome_version_macos():
    paths = [
        "/Applications/Google Chrome.app",
        os.path.expanduser("~/Applications/Google Chrome.app"),
    ]
    for base in paths:
        plist_path = os.path.join(base, "Contents", "Info.plist")
        if not os.path.isfile(plist_path):
            continue
        try:
            with open(plist_path, "rb") as handle:
                return plistlib.load(handle).get("CFBundleShortVersionString")
        except (OSError, ValueError):
            continue
    if shutil.which("mdfind"):
        try:
            out = subprocess.run(
                ["mdfind", "kMDItemCFBundleIdentifier == 'com.google.Chrome'"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            ).stdout
            for line in out.splitlines():
                plist_path = os.path.join(line.strip(), "Contents", "Info.plist")
                if os.path.isfile(plist_path):
                    with open(plist_path, "rb") as handle:
                        return plistlib.load(handle).get("CFBundleShortVersionString")
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    return None


def get_chrome_version():
    system = platform.system().lower()
    if system == "darwin":
        return get_chrome_version_macos()

    candidates = []
    if system == "windows":
        candidates = [
            ["reg", "query", r"HKCU\Software\Google\Chrome\BLBeacon", "/v", "version"],
            ["reg", "query", r"HKLM\Software\Google\Chrome\BLBeacon", "/v", "version"],
        ]
    else:
        for binary in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
            if shutil.which(binary):
                candidates.append([binary, "--version"])

    for command in candidates:
        version = _run_version_command(command)
        if version:
            return version
    return None


def check_vulns(version_str):
    results = []
    for cve, info in VULNS.items():
        status = compare_version(version_str, info["fixed"])
        results.append({
            "cve": cve,
            "title": info["title"],
            "fixed": info["fixed"],
            "cvss": info["cvss"],
            "cwe": info["cwe"],
            "published": info["published"],
            "description": info["description"],
            "impact": info["impact"],
            "remedy": info["remedy"],
            "status": status,
            "vulnerable": True if status == "VULNERABLE" else (
                False if status == "NOT_VULNERABLE" else None
            ),
        })
    return results


def overall_status(results):
    statuses = {r["status"] for r in results}
    if "VULNERABLE" in statuses:
        return "VULNERABLE"
    if "UNKNOWN" in statuses:
        return "UNKNOWN"
    return "NOT_VULNERABLE"


def render_html(version_str, results):
    overall = overall_status(results)
    palette = {
        "VULNERABLE": ("#e74c3c", "RENTAN"),
        "NOT_VULNERABLE": ("#27ae60", "TIDAK TERDETEKSI RENTAN"),
        "UNKNOWN": ("#f39c12", "TIDAK DIKETAHUI"),
    }
    color, label = palette[overall]
    safe_version = html.escape(version_str or "unknown")

    blocks = []
    for result in results:
        bcolor, blabel = palette[result["status"]]
        impacts = "".join(f"<li>{html.escape(item)}</li>" for item in result["impact"])
        blocks.append(
            f"""
            <section style="border:2px solid {bcolor};border-radius:10px;padding:1rem;margin-top:1rem">
              <h3>{html.escape(result['cve'])} — {html.escape(result['title'])}</h3>
              <p><b>Status:</b> {blabel}</p>
              <p><b>Versi perbaikan:</b> {html.escape(result['fixed'])} |
                 <b>CVSS:</b> {html.escape(result['cvss'])} |
                 <b>CWE:</b> {html.escape(result['cwe'])}</p>
              <p>{html.escape(result['description'])}</p>
              <ul>{impacts}</ul>
              <p><b>Tindakan:</b> {html.escape(result['remedy'])}</p>
            </section>
            """
        )

    return f"""<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<title>Chrome Vulnerability Check</title>
<style>
body {{ font-family:-apple-system,BlinkMacSystemFont,sans-serif; margin:2rem; background:#f5f7fa; color:#222 }}
.status {{ padding:1rem; color:#fff; border-radius:10px; background:{color} }}
.card {{ background:#fff; border-radius:10px; padding:1rem; margin-top:1rem }}
</style>
</head>
<body>
<h1>Chrome Vulnerability Checker</h1>
<div class="status"><b>Status: {label}</b></div>
<div class="card">
  <b>Versi terdeteksi:</b> {safe_version}<br>
  <b>Generated:</b> {datetime.datetime.now(datetime.timezone.utc).isoformat()}
</div>
{''.join(blocks)}
<div class="card">
<b>Catatan:</b> Penilaian berbasis versi untuk CVE yang ada di database tool.
UNKNOWN tidak boleh diinterpretasikan sebagai aman.
</div>
</body>
</html>"""


def main():
    parser = argparse.ArgumentParser(description="Chrome vulnerability checker (defensive)")
    parser.add_argument("--version", metavar="VER", help="Chrome version; overrides auto-detection")
    parser.add_argument("--html", metavar="FILE", help="save HTML report")
    parser.add_argument("--json", metavar="FILE", help="save JSON report")
    args = parser.parse_args()

    version_str = args.version or get_chrome_version()
    if not version_str:
        print("Tidak dapat mendeteksi versi Chrome. Gunakan --version <versi>.")
        return 2

    if parse_version(version_str) is None:
        print(f"Versi Chrome tidak valid/tidak dikenali: {version_str!r}")
        results = check_vulns(version_str)
        exit_code = 2
    else:
        results = check_vulns(version_str)
        exit_code = 1 if any(r["status"] == "VULNERABLE" for r in results) else 0

    print(f"Chrome version : {version_str}")
    for result in results:
        print(
            f"  [{result['status']}] {result['cve']} — {result['title']} "
            f"(fixed: {result['fixed']})"
        )

    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(
                {"version": version_str, "overall": overall_status(results), "results": results},
                handle,
                indent=2,
                ensure_ascii=False,
            )
        print(f"JSON: {args.json}")

    out = args.html or "chrome_vuln_report.html"
    with open(out, "w", encoding="utf-8") as handle:
        handle.write(render_html(version_str, results))
    print(f"Laporan HTML: {out}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
