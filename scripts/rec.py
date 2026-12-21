#!/usr/bin/env python3
"""Catat key=value ke results/result.json (dipakai tiap langkah job)."""
import json, os, sys
p = "results/result.json"
os.makedirs("results", exist_ok=True)
d = json.load(open(p)) if os.path.exists(p) else {}
for a in sys.argv[1:]:
    k, _, v = a.partition("=")
    d[k] = v
json.dump(d, open(p, "w"), indent=1, ensure_ascii=False)
