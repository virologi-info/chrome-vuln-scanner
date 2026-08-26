#!/usr/bin/env python3
"""
chrome-vuln-checker-en.py — DEFENSIVE tool: checks the installed Google Chrome
version against known vulnerabilities (e.g. CVE-2026-79266, a use-after-free in
DevTools), then produces an easy-to-understand visual HTML report.

The visual report includes:
  - Status dashboard (VULNERABLE / SAFE)
  - Vulnerability details & timeline
  - Educational Use-After-Free (CWE-416) visualization — a CONCEPTUAL memory
    diagram, NOT real register addresses (these are not published and depend on
    the runtime heap layout)
  - Remediation recommendations

Usage:
    python3 chrome-vuln-checker-en.py                  # auto-detect on macOS
    python3 chrome-vuln-checker-en.py --version 150.0.7871.125
    python3 chrome-vuln-checker-en.py --html report.html
"""

import os
import re
import sys
import json
import argparse
import datetime
import subprocess
import plistlib

# Known Chrome vulnerabilities (name -> info). Extend over time.
VULNS = {
    "CVE-2026-79266": {
        "title": "Use-After-Free in DevTools",
        "fixed": "152.0.7977.65",
        "cvss": "8.8 (High)",
        "cwe": "CWE-416 (Use After Free)",
        "published": "2026-08-25",
        "description": ("A use-after-free in the DevTools component allows arbitrary "
                        "code execution inside the sandbox via a malicious Chrome "
                        "extension leveraging social engineering."),
        "impact": ["Arbitrary code execution", "Memory disclosure", "Sandbox escape (potential)"],
        "remedy": "Update Chrome to 152.0.7977.65 or newer; avoid untrusted extensions.",
    },
}


def parse_version(v):
    """'150.0.7871.125' -> (150, 0, 7871, 125). Return tuple or None."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)\.(\d+)", v or "")
    if not m:
        return None
    return tuple(int(x) for x in m.groups())


def version_ge(v1, v2):
    return v1 >= v2


def get_chrome_version_macos():
    """Detect Chrome version under /Applications (macOS)."""
    paths = [
        "/Applications/Google Chrome.app",
        os.path.expanduser("~/Applications/Google Chrome.app"),
    ]
    for base in paths:
        plist = os.path.join(base, "Contents", "Info.plist")
        if os.path.isfile(plist):
            try:
                with open(plist, "rb") as f:
                    data = plistlib.load(f)
                return data.get("CFBundleShortVersionString")
            except Exception:
                pass
    try:
        out = subprocess.run(["mdfind", "kMDItemCFBundleIdentifier == 'com.google.Chrome'"],
                             capture_output=True, text=True).stdout
        for line in out.splitlines():
            plist = os.path.join(line.strip(), "Contents", "Info.plist")
            if os.path.isfile(plist):
                with open(plist, "rb") as f:
                    return plistlib.load(f).get("CFBundleShortVersionString")
    except Exception:
        pass
    return None


def check_vulns(version_str):
    """Evaluate version against known vulnerabilities. Return list of results."""
    ver = parse_version(version_str)
    results = []
    for cve, info in VULNS.items():
        fixed = parse_version(info["fixed"])
        vulnerable = False
        if ver and fixed:
            vulnerable = not version_ge(ver, fixed)
        results.append({
            "cve": cve, "title": info["title"], "fixed": info["fixed"],
            "cvss": info["cvss"], "cwe": info["cwe"],
            "published": info["published"], "description": info["description"],
            "impact": info["impact"], "remedy": info["remedy"],
            "vulnerable": vulnerable,
        })
    return results


def render_html(version_str, results):
    """Build the visual HTML report."""
    any_vuln = any(r["vulnerable"] for r in results)
    status = "VULNERABLE" if any_vuln else "SAFE"
    color = "#e74c3c" if any_vuln else "#27ae60"
    status_desc = (
        "Your Chrome is running an affected version. Update it immediately."
        if any_vuln else
        "Your Chrome is running a safe version for the vulnerabilities checked."
    )

    vuln_blocks = ""
    for r in results:
        badge_color = "#e74c3c" if r["vulnerable"] else "#27ae60"
        badge = "AFFECTED" if r["vulnerable"] else "SAFE"
        impacts = "".join(f"<li>{i}</li>" for i in r["impact"])
        vuln_blocks += f"""
        <div style="border:2px solid {badge_color}; border-radius:10px; padding:1rem; margin-top:1rem;">
          <h3 style="color:{badge_color};margin:0 0 .5rem 0;">
            {r['cve']} — {r['title']}
            <span style="background:{badge_color};color:#fff;padding:2px 10px;border-radius:12px;font-size:.8rem;">{badge}</span>
          </h3>
          <p><b>Safe version:</b> {r['fixed']} &nbsp;|&nbsp; <b>CVSS:</b> {r['cvss']} &nbsp;|&nbsp; <b>Class:</b> {r['cwe']}</p>
          <p>{r['description']}</p>
          <p><b>Impact:</b></p><ul>{impacts}</ul>
          <p style="background:#fdf2e9;padding:.6rem;border-radius:6px;"><b>🛠 Action:</b> {r['remedy']}</p>
        </div>"""

    uaf_viz = """
    <div style="border:2px solid #2980b9; border-radius:10px; padding:1rem; margin-top:1.5rem;">
      <h3 style="color:#2980b9;">🧠 Understanding Use-After-Free (CWE-416)</h3>
      <p><b>NOTE:</b> The diagram below is <b>conceptual/educational</b>.
      The specific register/memory addresses for real exploitation are <b>not published</b>
      and strongly depend on the runtime <i>heap layout</i> — there is no fixed address that can
      be listed. What is shown is the <b>pattern</b> of how the bug works.</p>
      <table style="border-collapse:collapse; width:100%;">
        <tr>
          <td style="padding:.5rem; vertical-align:top;">
            <div style="background:#fce4ec; border-radius:8px; padding:.6rem; margin-bottom:.5rem;">
              <b>1. Allocate</b><br/>Object A is allocated on the heap.<br/>
              <code style="background:#fff;padding:2px 6px;">ptr = malloc(size)</code>
            </div>
          </td>
          <td style="padding:.5rem; vertical-align:top;">
            <div style="background:#fff3cd; border-radius:8px; padding:.6rem; margin-bottom:.5rem;">
              <b>2. Free</b><br/>Object is freed, but <b>ptr</b> is kept.<br/>
              <code style="background:#fff;padding:2px 6px;">free(ptr)   // ptr not nulled</code>
            </div>
          </td>
          <td style="padding:.5rem; vertical-align:top;">
            <div style="background:#d4edda; border-radius:8px; padding:.6rem; margin-bottom:.5rem;">
              <b>3. Use</b><br/>Code still uses <b>ptr</b> (dangling pointer).<br/>
              <code style="background:#fff;padding:2px 6px;">use(ptr)  // BOOM</code>
            </div>
          </td>
          <td style="padding:.5rem; vertical-align:top;">
            <div style="background:#e2e3e5; border-radius:8px; padding:.6rem; margin-bottom:.5rem;">
              <b>4. Exploit</b><br/>Heap is re-sprayed with attacker objects → control flow hijack.
            </div>
          </td>
        </tr>
      </table>
      <p style="font-size:.85rem;color:#555;">
        Heap memory (diagram): <code>[ old object ... ] → free → [ attacker object occupies the same space ]</code>.
        Because the attacker object "inhabits" the same location, the stale <code>ptr</code> is exploited
        to overwrite a pointer/function → code execution.
      </p>
    </div>
    """

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Chrome Vulnerability Check — {version_str}</title>
<style>
body {{ font-family:-apple-system,sans-serif; margin:2rem; background:#f5f7fa; color:#222; }}
h1 {{ color:#2c3e50; }}
.status {{ border-radius:10px; padding:1.5rem; color:#fff; text-align:center; margin:1rem 0; }}
.cards {{ display:flex; gap:1rem; flex-wrap:wrap; margin:1rem 0; }}
.card {{ background:#fff; border-radius:10px; padding:1rem; box-shadow:0 2px 6px rgba(0,0,0,.08); min-width:160px; }}
.card .v {{ font-size:1.6rem; font-weight:bold; color:#2980b9; }}
.card .l {{ color:#7f8c8d; font-size:.85rem; }}
</style></head><body>
<h1>🔍 Chrome Vulnerability Checker</h1>
<p><small>Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} · defensive tool</small></p>
<div class="status" style="background:{color};">
  <h2 style="margin:0;">Status: {status}</h2>
  <p style="margin:.3rem 0 0;">{status_desc}</p>
</div>
<div class="cards">
  <div class="card"><div class="v">{version_str}</div><div class="l">Installed version</div></div>
  <div class="card"><div class="v">{len(results)}</div><div class="l">Vulnerabilities checked</div></div>
  <div class="card"><div class="v">{sum(1 for r in results if r['vulnerable'])}</div><div class="l">Affected</div></div>
</div>
{vuln_blocks}
{uaf_viz}
<div style="margin-top:1.5rem; background:#eef2f7; padding:1rem; border-radius:10px;">
  <b>⚠️ Disclaimer:</b> This tool checks the version against <i>known</i> vulnerabilities.
  It does not guarantee full security. Always update software and use official sources.
</div>
</body></html>"""
    return html


def main():
    ap = argparse.ArgumentParser(description="Chrome vulnerability checker (defensive)")
    ap.add_argument("--version", metavar="VER", help="Chrome version (if auto-detect fails)")
    ap.add_argument("--html", metavar="FILE", help="save visual HTML report")
    ap.add_argument("--json", metavar="FILE", help="save JSON result")
    args = ap.parse_args()

    version_str = args.version or get_chrome_version_macos()
    if not version_str:
        print("Could not detect Chrome version. Use --version <version>")
        sys.exit(2)

    results = check_vulns(version_str)
    print(f"Chrome version : {version_str}")
    for r in results:
        flag = "VULNERABLE" if r["vulnerable"] else "safe"
        print(f"  [{flag}] {r['cve']} — {r['title']} (fixed: {r['fixed']})")

    if args.json:
        with open(args.json, "w") as f:
            json.dump({"version": version_str, "results": results}, f, indent=2)
        print(f"JSON: {args.json}")

    out = args.html or "chrome_vuln_report_en.html"
    with open(out, "w", encoding="utf-8") as f:
        f.write(render_html(version_str, results))
    print(f"HTML report: {out}")


if __name__ == "__main__":
    main()
