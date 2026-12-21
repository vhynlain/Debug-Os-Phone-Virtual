#!/usr/bin/env python3
"""Gabungkan result.json semua ROM -> SUMMARY.md / SUMMARY.json."""
import glob, json, os

def load_rows(root="all"):
    rows = []
    for p in glob.glob(f"{root}/rom-*/results/result.json"):
        try: rows.append(json.load(open(p)))
        except Exception: pass
    rows.sort(key=lambda d: (int(d.get("api", 0)), d.get("abi", "")))
    return rows

def render(rows):
    o = ["# Ringkasan Android ROM Recon 4-15 (ARM 32/64-bit)", "", f"Total ROM diperiksa: {len(rows)}", "",
         "| API | Android | ABI | Bit | Image resmi | MB | SHA1 ok | Kernel (asli dari image) | App 32-bit | Boot | Tag AOSP | Muat build? |",
         "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for d in rows:
        img = d.get("image_tag", "") if d.get("image_found") == "ya" else "TIDAK ADA"
        o.append(f"| {d.get('api')} | {d.get('name','')} | {d.get('abi')} | {d.get('bits','')} | {img} | "
                 f"{d.get('image_mb','-')} | {d.get('image_sha_ok','-')} | {d.get('kernel_version','tidak terbaca')[:60]} | {d.get('dukung_app_32bit','-')} | {d.get('boot','-')} | "
                 f"{d.get('aosp_tag','-')} | {d.get('fits_runner','-')} |")
    o += ["", "## Kombinasi TANPA image resmi (harus build AOSP sendiri)", ""]
    miss = [d for d in rows if d.get("image_found") != "ya"]
    o += [f"- API {d['api']} {d['abi']} ({d.get('name','')})" for d in miss] or ["- tidak ada"]
    o += ["", "## Kebutuhan build AOSP sendiri (perkiraan)", "",
          "| API / ABI | Java | Python | Host | Disk GB | RAM GB | Target lunch (dugaan) |", "|---|---|---|---|---|---|---|"]
    for d in rows:
        o.append(f"| {d.get('api')} {d.get('abi')} | {d.get('req_java','-')} | {d.get('req_python','-')} | "
                 f"{d.get('req_host','-')} | {d.get('req_disk_gb','-')} | {d.get('req_ram_gb','-')} | {d.get('lunch_guess','-')} |")
    o += ["", "Runner GitHub biasa tidak muat untuk build AOSP penuh. Pakai self-hosted runner atau VPS besar bila image resmi tidak ada."]
    return "\n".join(o) + "\n"

def main():
    rows = load_rows()
    md = render(rows)
    os.makedirs("all", exist_ok=True)
    open("all/SUMMARY.md", "w").write(md)
    json.dump(rows, open("all/SUMMARY.json", "w"), indent=1, ensure_ascii=False)
    s = os.environ.get("GITHUB_STEP_SUMMARY")
    if s: open(s, "a").write(md)
    print(md)

if __name__ == "__main__":
    main()
