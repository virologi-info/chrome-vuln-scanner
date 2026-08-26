#!/usr/bin/env python3
"""
chrome-vuln-checker.py — Alat PERTAHANAN: memeriksa versi Google Chrome di
sistem terhadap kerentanan terkini (mis. CVE-2026-79266, use-after-free di
DevTools), lalu menghasilkan laporan HTML visual yang mudah dipahami.

Laporan visual mencakup:
  - Dashboard status (RENTAN / AMAN)
  - Timeline & detail kerentanan
  - Visualisasi edukatif Use-After-Free (CWE-416) — konsep memori, BUKAN alamat
    register asli (tidak dipublikasikan & tergantung heap layout runtime)
  - Rekomendasi tindakan

Pemakaian:
    python3 chrome-vuln-checker.py                # deteksi otomatis di macOS
    python3 chrome-vuln-checker.py --version 150.0.7871.125
    python3 chrome-vuln-checker.py --html report.html
"""

import os
import re
import sys
import json
import argparse
import datetime
import subprocess
import plistlib

# Daftar kerentanan Chrome yang diketahui (nama -> info). Tambahkan seiring waktu.
VULNS = {
    "CVE-2026-79266": {
        "title": "Use-After-Free di DevTools",
        "fixed": "152.0.7977.65",
        "cvss": "8.8 (High)",
        "cwe": "CWE-416 (Use After Free)",
        "published": "2026-08-25",
        "description": ("Use-after-free di komponen DevTools memungkinkan eksekusi "
                        "kode arbitrer di dalam sandbox via extension Chrome berbahaya "
                        "yang memanfaatkan rekayasa sosial."),
        "impact": ["Eksekusi kode arbitrer", "Kebocoran memori", "Escape sandbox (potensial)"],
        "remedy": "Update Chrome ke 152.0.7977.65 atau lebih baru; hindari extension tak tepercaya.",
    },
}


def parse_version(v):
    """'150.0.7871.125' -> (150, 0, 7871, 125). Kembalikan tuple atau None."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)\.(\d+)", v or "")
    if not m:
        return None
    return tuple(int(x) for x in m.groups())


def version_ge(v1, v2):
    """True jika versi tuple v1 >= v2."""
    return v1 >= v2


def get_chrome_version_macos():
    """Deteksi versi Chrome di /Applications (macOS)."""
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
    # fallback: pkgutil / mdfind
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
    """Evaluasi versi terhadap daftar kerentanan. Kembalikan daftar hasil."""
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
    """Buat laporan HTML visual."""
    ver = parse_version(version_str)
    any_vuln = any(r["vulnerable"] for r in results)
    status = "RENTAN" if any_vuln else "AMAN"
    color = "#e74c3c" if any_vuln else "#27ae60"
    status_desc = (
        "Chrome Anda memiliki versi yang terdampak. Segera perbarui."
        if any_vuln else
        "Chrome Anda sudah pada versi aman untuk kerentanan yang diperiksa."
    )

    vuln_blocks = ""
    for r in results:
        badge_color = "#e74c3c" if r["vulnerable"] else "#27ae60"
        badge = "TERDAMPAK" if r["vulnerable"] else "AMAN"
        impacts = "".join(f"<li>{i}</li>" for i in r["impact"])
        vuln_blocks += f"""
        <div style="border:2px solid {badge_color}; border-radius:10px; padding:1rem; margin-top:1rem;">
          <h3 style="color:{badge_color};margin:0 0 .5rem 0;">
            {r['cve']} — {r['title']}
            <span style="background:{badge_color};color:#fff;padding:2px 10px;border-radius:12px;font-size:.8rem;">{badge}</span>
          </h3>
          <p><b>Versi aman:</b> {r['fixed']} &nbsp;|&nbsp; <b>CVSS:</b> {r['cvss']} &nbsp;|&nbsp; <b>Kelas:</b> {r['cwe']}</p>
          <p>{r['description']}</p>
          <p><b>Dampak:</b></p><ul>{impacts}</ul>
          <p style="background:#fdf2e9;padding:.6rem;border-radius:6px;"><b>🛠 Tindakan:</b> {r['remedy']}</p>
        </div>"""

    # Visualisasi edukatif Use-After-Free (konsep, bukan alamat register asli)
    uaf_viz = """
    <div style="border:2px solid #2980b9; border-radius:10px; padding:1rem; margin-top:1.5rem;">
      <h3 style="color:#2980b9;">🧠 Memahami Use-After-Free (CWE-416)</h3>
      <p><b>CATATAN:</b> Diagram di bawah bersifat <b>konseptual/edukatif</b>.
      Alamat register/memori spesifik untuk eksploitasi nyata <b>tidak dipublikasikan</b>
      dan sangat bergantung pada <i>heap layout</i> saat runtime — tidak ada alamat tetap yang bisa
      didaftarkan. Yang ditampilkan adalah <b>pola</b> bagaimana bug bekerja.</p>
      <table style="border-collapse:collapse; width:100%;">
        <tr>
          <td style="padding:.5rem; vertical-align:top;">
            <div style="background:#fce4ec; border-radius:8px; padding:.6rem; margin-bottom:.5rem;">
              <b>1. Alokasi</b><br/>Objek A dialokasikan di heap.<br/>
              <code style="background:#fff;padding:2px 6px;">ptr = malloc(size)</code>
            </div>
          </td>
          <td style="padding:.5rem; vertical-align:top;">
            <div style="background:#fff3cd; border-radius:8px; padding:.6rem; margin-bottom:.5rem;">
              <b>2. Free (dilepas)</b><br/>Objek dibebaskan, tapi <b>ptr</b> masih disimpan.<br/>
              <code style="background:#fff;padding:2px 6px;">free(ptr)   // ptr tak di-null-kan</code>
            </div>
          </td>
          <td style="padding:.5rem; vertical-align:top;">
            <div style="background:#d4edda; border-radius:8px; padding:.6rem; margin-bottom:.5rem;">
              <b>3. Use (dipakai)</b><br/>Kode masih memakai <b>ptr</b> (dangling pointer).<br/>
              <code style="background:#fff;padding:2px 6px;">use(ptr)  // BOOM</code>
            </div>
          </td>
          <td style="padding:.5rem; vertical-align:top;">
            <div style="background:#e2e3e5; border-radius:8px; padding:.6rem; margin-bottom:.5rem;">
              <b>4. Exploit</b><br/>Heap di-<i>spray</i> ulang dengan objek attacker → kontrol eksekusi.
            </div>
          </td>
        </tr>
      </table>
      <p style="font-size:.85rem;color:#555;">
        Memori heap (diagram): <code>[ objek lama ... ] → free → [ objek attacker menempati ruang yang sama ]</code>.
        Karena objek attacker "menghuni" lokasi yang sama, penggunaan <code>ptr</code> yang basi
        dieksploitasi untuk overwrite pointer/fungsi → eksekusi kode.
      </p>
    </div>
    """

    html = f"""<!DOCTYPE html>
<html lang="id"><head><meta charset="utf-8">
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
<p><small>Dibuat: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} · alat defensif</small></p>
<div class="status" style="background:{color};">
  <h2 style="margin:0;">Status: {status}</h2>
  <p style="margin:.3rem 0 0;">{status_desc}</p>
</div>
<div class="cards">
  <div class="card"><div class="v">{version_str}</div><div class="l">Versi terpasang</div></div>
  <div class="card"><div class="v">{len(results)}</div><div class="l">Kerentanan diperiksa</div></div>
  <div class="card"><div class="v">{sum(1 for r in results if r['vulnerable'])}</div><div class="l">Terkena dampak</div></div>
</div>
{vuln_blocks}
{uaf_viz}
<div style="margin-top:1.5rem; background:#eef2f7; padding:1rem; border-radius:10px;">
  <b>⚠️ Disclaimer:</b> Alat ini memeriksa versi terhadap kerentanan <i>yang diketahui</i>.
  Tidak ada jaminan keamanan penuh. Selalu perbarui perangkat lunak & gunakan sumber resmi.
</div>
</body></html>"""
    return html


def main():
    ap = argparse.ArgumentParser(description="Chrome vulnerability checker (defensive)")
    ap.add_argument("--version", metavar="VER", help="versi Chrome (jika auto-detect gagal)")
    ap.add_argument("--html", metavar="FILE", help="simpan laporan HTML visual")
    ap.add_argument("--json", metavar="FILE", help="simpan hasil JSON")
    args = ap.parse_args()

    version_str = args.version or get_chrome_version_macos()
    if not version_str:
        print("Tidak dapat mendeteksi versi Chrome. Gunakan --version <versi>")
        sys.exit(2)

    results = check_vulns(version_str)
    print(f"Chrome version : {version_str}")
    for r in results:
        flag = "RENTAN" if r["vulnerable"] else "aman"
        print(f"  [{flag}] {r['cve']} — {r['title']} (fixed: {r['fixed']})")

    if args.json:
        with open(args.json, "w") as f:
            json.dump({"version": version_str, "results": results}, f, indent=2)
        print(f"JSON: {args.json}")

    out = args.html or "chrome_vuln_report.html"
    with open(out, "w", encoding="utf-8") as f:
        f.write(render_html(version_str, results))
    print(f"Laporan HTML: {out}")


if __name__ == "__main__":
    main()
