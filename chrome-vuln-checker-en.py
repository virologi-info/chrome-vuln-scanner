#!/usr/bin/env python3
"""English CLI wrapper for the canonical hardened Chrome checker."""

import argparse
import importlib.util
import json
from pathlib import Path
import sys

CORE_PATH = Path(__file__).with_name("chrome-vuln-checker.py")
spec = importlib.util.spec_from_file_location("chrome_vuln_core", CORE_PATH)
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)

# Re-export core helpers for callers that imported the older English module.
parse_version = core.parse_version
compare_version = core.compare_version
check_vulns = core.check_vulns
overall_status = core.overall_status
get_chrome_version = core.get_chrome_version


def main():
    parser = argparse.ArgumentParser(description="Chrome vulnerability checker (defensive)")
    parser.add_argument("--version", metavar="VER", help="Chrome version; overrides auto-detection")
    parser.add_argument("--html", metavar="FILE", help="save HTML report")
    parser.add_argument("--json", metavar="FILE", help="save JSON report")
    args = parser.parse_args()

    version = args.version or core.get_chrome_version()
    if not version:
        print("Could not detect Chrome version. Use --version <version>.")
        return 2

    results = core.check_vulns(version)
    if core.parse_version(version) is None:
        exit_code = 2
    else:
        exit_code = 1 if any(r["status"] == "VULNERABLE" for r in results) else 0

    print(f"Chrome version : {version}")
    for result in results:
        print(
            f"  [{result['status']}] {result['cve']} — {result['title']} "
            f"(fixed: {result['fixed']})"
        )

    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(
                {"version": version, "overall": core.overall_status(results), "results": results},
                handle,
                indent=2,
                ensure_ascii=False,
            )
        print(f"JSON: {args.json}")

    out = args.html or "chrome_vuln_report_en.html"
    with open(out, "w", encoding="utf-8") as handle:
        handle.write(core.render_html(version, results))
    print(f"HTML report: {out}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
