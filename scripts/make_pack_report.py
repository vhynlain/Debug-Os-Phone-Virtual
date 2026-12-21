#!/usr/bin/env python3
"""Gabungkan hasil semua job 'pack' jadi satu laporan.

Memakai: make_pack_report.py <folder artefak> <plan.json> <folder keluar>
Folder artefak berisi satu subfolder per ROM (pack-api27-arm64-v8a/) berisi manifest .json dan log.txt.
Hasil: SUMMARY.md + salinan manifest dan log (tanpa berkas paket besar) supaya zip laporan kecil.
"""
import glob, json, os, shutil, sys

KEYS = ("GAGAL", "Tidak ada image", "SHA1 tidak", "PERINGATAN", "Traceback", "Error", "error")

def tail(lines, n): return lines[-n:] if len(lines) > n else lines

def reason(lines):
    for k in KEYS:
        hit = [l for l in lines if l.startswith(k) or k in l[:40]]
        if hit: return hit[-1][:300]
    return (lines[-1][:300] if lines else "tidak ada log")

def collect(art_dir, plan):
    rows = []
    for p in plan:
        name = f"android-api{p['api']}-{p['abi']}"
        d = os.path.join(art_dir, f"pack-api{p['api']}-{p['abi']}")
        man = None
        mp = os.path.join(d, name + ".json")
        if os.path.exists(mp):
            man = json.load(open(mp))
        lp = os.path.join(d, "log.txt")
        log = open(lp, errors="replace").read().splitlines() if os.path.exists(lp) else []
        r = {"api": p["api"], "name": p["name"], "abi": p["abi"], "dir": d, "log": log, "man": man}
        if man:
            r["status"] = "OK" if man.get("complete") else "OK tidak lengkap"
            r["note"] = "; ".join(x for x in [("tanpa /init" if not man.get("has_init") else ""),
                                              (f"dilewati: {len(man.get('skipped', []))}" if man.get("skipped") else "")] if x)
        elif log or os.path.isdir(d):
            r["note"] = reason(log)
            # Google tidak menyediakan image ini = fakta katalog, bukan kegagalan kode
            r["status"] = "TIDAK TERSEDIA" if r["note"].startswith("Tidak ada image") else "GAGAL"
        else:
            r["status"] = "TIDAK ADA HASIL"; r["note"] = "job tidak menghasilkan artefak"
        rows.append(r)
    return rows

def render(rows):
    ok = sum(r["status"] == "OK" for r in rows)
    part = sum(r["status"] == "OK tidak lengkap" for r in rows)
    na = sum(r["status"] == "TIDAK TERSEDIA" for r in rows)
    L = ["# Laporan ROM Fetch + Pack\n", f"Total ROM: {len(rows)} | OK lengkap: **{ok}** | OK tidak lengkap: **{part}** | tidak tersedia di Google: **{na}** | gagal: **{len(rows) - ok - part - na}**\n",
         "| API | Android | ABI | Status | Paket (MB) | /init | Partisi terbongkar | Catatan |", "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        m = r["man"] or {}
        parts = ",".join(f"{x['name']}({x['fs']})" for x in m.get("partitions", [])) or "-"
        mb = f"{m['size'] / 2**20:.0f}" if m.get("size") else "-"
        init = {True: "ya", False: "TIDAK"}.get(m.get("has_init"), "-")
        L.append(f"| {r['api']} | {r['name']} | {r['abi']} | {r['status']} | {mb} | {init} | {parts} | {r['note'].replace('|', '/')[:160]} |")
    bad = [r for r in rows if r["status"] != "OK"]
    if bad:
        L.append("\n## Detail yang tidak OK (20 baris terakhir log)\n")
        for r in bad:
            L.append(f"### API {r['api']} {r['abi']}: {r['status']}\n\n```\n" + "\n".join(tail(r["log"], 20)) + "\n```\n")
    return "\n".join(L) + "\n"

def main():
    art, plan_path, out = sys.argv[1:4]
    plan = json.load(open(plan_path))
    rows = collect(art, plan)
    os.makedirs(out, exist_ok=True)
    txt = render(rows)
    open(os.path.join(out, "SUMMARY.md"), "w").write(txt)
    for r in rows:
        if os.path.isdir(r["dir"]):
            dst = os.path.join(out, os.path.basename(r["dir"])); os.makedirs(dst, exist_ok=True)
            for f in glob.glob(os.path.join(r["dir"], "*.json")) + glob.glob(os.path.join(r["dir"], "log.txt")):
                shutil.copy(f, dst)
    print(txt)

if __name__ == "__main__":
    main()
