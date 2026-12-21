#!/usr/bin/env python3
"""Gabungkan dist/*.json (manifest per ROM) jadi satu index.json yang dibaca APK.

Dipakai: python3 make_index.py <folder manifest> <url dasar rilis> > index.json
Manifest lama (dari rilis sebelumnya) ikut dibawa bila ada di folder, jadi ROM baru tidak menghapus yang lama.
"""
import glob, json, os, sys

def build(folder, base_url):
    roms = []
    for p in sorted(glob.glob(os.path.join(folder, "*.json"))):
        if os.path.basename(p) == "index.json":
            continue
        m = json.load(open(p))
        m["url"] = f"{base_url.rstrip('/')}/{m['file']}"
        roms.append(m)
    roms.sort(key=lambda r: (r["api"], r["abi"]))
    return {"version": 1, "roms": roms}

if __name__ == "__main__":
    json.dump(build(sys.argv[1], sys.argv[2]), sys.stdout, indent=1)
