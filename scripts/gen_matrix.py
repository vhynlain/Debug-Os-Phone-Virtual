#!/usr/bin/env python3
"""Baca config/roms.json -> matriks GitHub Actions. Aturan 32/64-bit DIPAKSA di sini."""
import json, os, re, sys

def load(path="config/roms.json"):
    with open(path) as f:
        return json.load(f)

def validate(cfg):
    pol = cfg["policy"]; errs = []
    allowed = pol.get("allowed_abis")
    for r in cfg["roms"]:
        for abi in r["abis"]:
            if allowed and abi not in allowed:
                errs.append(f"API {r['api']}: ABI {abi} tidak diizinkan (hanya {allowed}; x86 dihapus)")
            bits = 64 if "64" in abi else 32
            if bits == 64 and r["api"] < pol["no_64bit_below_api"]:
                errs.append(f"API {r['api']} tidak boleh 64-bit ({abi})")
            if bits == 32 and r["api"] > pol["max_32bit_api"]:
                errs.append(f"API {r['api']} tidak boleh 32-bit ({abi}); Android 12+ wajib 64-bit")
        if r["api"] > pol["max_32bit_api"] and not r["abis"]:
            errs.append(f"API {r['api']} tanpa ABI")
    return errs

ALL_WORDS = ("", "all", "semua", "*")

def parse_sel(want):
    """'27, 30;33' -> {'27','30','33'}; None = semua."""
    want = (want or "all").strip().lower()
    if want in ALL_WORDS:
        return None
    return {x for x in re.split(r"[,\s;]+", want) if x}

def unknown_apis(cfg, want):
    """Token input yang tidak cocok dengan API mana pun di config (mis. salah ketik 'al' ganti 'all')."""
    sel = parse_sel(want)
    if sel is None:
        return []
    known = {str(r["api"]) for r in cfg["roms"]}
    return sorted(sel - known)

def build(cfg, want="all"):
    sel = parse_sel(want)
    inc = []
    for r in cfg["roms"]:
        if sel and str(r["api"]) not in sel:
            continue
        for abi in r["abis"]:
            inc.append({"api": str(r["api"]), "name": r["name"], "abi": abi, "bits": 64 if "64" in abi else 32})
    return inc

def main():
    cfg = load()
    errs = validate(cfg)
    if errs:
        print("\n".join(errs)); sys.exit(1)
    want = os.environ.get("APIS", "all")
    bad = unknown_apis(cfg, want)
    if bad:
        known = ", ".join(sorted({str(r["api"]) for r in cfg["roms"]}, key=int))
        print(f"Input apis tidak dikenal: {bad} (nilai diterima: 'all' atau daftar dipisah koma dari: {known})")
        sys.exit(1)
    inc = build(cfg, want)
    if not inc:
        print("Matriks kosong: cek input apis"); sys.exit(1)
    print("Total ROM di matriks:", len(inc))
    os.makedirs("catalog", exist_ok=True)
    json.dump(inc, open("catalog/plan.json", "w"), indent=1)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        open(out, "a").write("matrix=" + json.dumps({"include": inc}) + "\n")

if __name__ == "__main__":
    main()
