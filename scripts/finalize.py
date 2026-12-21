#!/usr/bin/env python3
"""Pastikan result.json selalu ada, walau langkah sebelumnya dilewati/gagal."""
import json, os
p = "results/result.json"
d = json.load(open(p)) if os.path.exists(p) else {"api": os.environ.get("API", "?"), "abi": os.environ.get("ABI", "?")}
d.setdefault("boot", "SKIP (tidak ada image resmi atau tes dimatikan)")
d.setdefault("image_found", "tidak")
os.makedirs("results", exist_ok=True)
json.dump(d, open(p, "w"), indent=1, ensure_ascii=False)
