#!/usr/bin/env python3
"""Bandingkan dua ELF (mis. libc.so Twoyi vs libc.so stok Android 8.1) untuk menemukan apa yang dipatch.

Keluaran (markdown): ukuran, simbol hanya di satu sisi, simbol yang ukurannya berubah, dan string yang hanya
ada di Twoyi. Opsional: bongkar (disassemble) fungsi yang berubah dari berkas Twoyi.
Pakai: twoyi_libc_diff.py <twoyi.so> <ours.so> [--objdump aarch64-linux-gnu-objdump --readelf ... --disasm-dir DIR --max-disasm 40]
"""
import argparse, os, re, subprocess, sys

HINTS = ("TYLOADER", "twoyi", "io.twoyi", "rootfs", "loader", "/data/data", "/proc/self", "/system/bin", "LD_")

def dynsyms(path, readelf="readelf"):
    r = subprocess.run([readelf, "-sW", "--dyn-syms", path], capture_output=True, text=True)
    out = {}
    for line in r.stdout.splitlines():
        p = line.split()
        if len(p) < 8 or not p[0].endswith(":") or p[6] == "UND":
            continue
        try:
            size = int(p[2], 0)
        except ValueError:
            continue
        out[p[7].split("@")[0]] = (size, p[3])
    return out

def strings_of(path, minlen=5):
    with open(path, "rb") as f:
        data = f.read()
    return {m.decode("latin1") for m in re.findall(rb"[\x20-\x7e]{%d,}" % minlen, data)}

def diff(a, b, readelf="readelf"):
    sa, sb = dynsyms(a, readelf), dynsyms(b, readelf)
    both = sa.keys() & sb.keys()
    changed = sorted(((n, sa[n][0], sb[n][0]) for n in both if sa[n][0] != sb[n][0]),
                     key=lambda x: -abs(x[1] - x[2]))
    ta, tb = strings_of(a), strings_of(b)
    return {
        "only_a": sorted((n, sa[n][0]) for n in sa.keys() - sb.keys()),
        "only_b": sorted((n, sb[n][0]) for n in sb.keys() - sa.keys()),
        "changed": changed,
        "str_only_a": sorted(ta - tb),
        "str_only_b_count": len(tb - ta),
        "n_syms": (len(sa), len(sb)),
        "types": {n: sa[n][1] for n in sa},
    }

def render(d, a, b):
    L = ["# Beda libc: Twoyi vs stok\n",
         f"- Twoyi: `{a}` ({os.path.getsize(a)} byte, {d['n_syms'][0]} simbol diekspor)",
         f"- Stok : `{b}` ({os.path.getsize(b)} byte, {d['n_syms'][1]} simbol diekspor)",
         "- PERHATIAN: dua build AOSP berbeda, jadi selisih ukuran kecil bisa hanya derau kompiler. "
         "Sinyal kuat = simbol/string yang hanya ada di Twoyi.\n"]
    L.append(f"## Simbol hanya di Twoyi ({len(d['only_a'])})\n")
    L += [f"- `{n}` ({s} byte)" for n, s in d["only_a"][:150]] or ["(tidak ada)"]
    L.append(f"\n## Simbol hanya di stok ({len(d['only_b'])})\n")
    L += [f"- `{n}` ({s} byte)" for n, s in d["only_b"][:60]] or ["(tidak ada)"]
    L.append(f"\n## Ukuran fungsi berubah ({len(d['changed'])}), terbesar dulu\n")
    L.append("| simbol | Twoyi | stok | selisih |\n|---|---|---|---|")
    L += [f"| `{n}` | {x} | {y} | {x - y:+d} |" for n, x, y in d["changed"][:80]]
    L.append(f"\n## String hanya di Twoyi ({len(d['str_only_a'])}); hanya di stok: {d['str_only_b_count']}\n")
    hot = [s for s in d["str_only_a"] if any(h in s for h in HINTS)]
    L.append("### Berisi petunjuk loader/path\n")
    L += [f"- `{s[:200]}`" for s in hot[:200]] or ["(tidak ada)"]
    L.append("\n### Semua (maks 300)\n")
    L += [f"- `{s[:160]}`" for s in d["str_only_a"][:300]]
    return "\n".join(L) + "\n"

def disasm(d, twoyi, objdump, outdir, limit):
    os.makedirs(outdir, exist_ok=True)
    cand = [n for n, _x, _y in d["changed"] if d["types"].get(n) == "FUNC"]
    cand += [n for n, _s in d["only_a"] if d["types"].get(n) == "FUNC"]
    done = 0
    for n in cand[:limit]:
        r = subprocess.run([objdump, "-d", f"--disassemble={n}", twoyi], capture_output=True, text=True)
        if r.stdout.strip():
            with open(os.path.join(outdir, re.sub(r"[^\w.+-]", "_", n) + ".S"), "w") as f:
                f.write(r.stdout)
            done += 1
    return done

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("twoyi"); ap.add_argument("ours")
    ap.add_argument("--readelf", default="readelf"); ap.add_argument("--objdump")
    ap.add_argument("--disasm-dir"); ap.add_argument("--max-disasm", type=int, default=40)
    ap.add_argument("--out")
    a = ap.parse_args()
    d = diff(a.twoyi, a.ours, a.readelf)
    md = render(d, a.twoyi, a.ours)
    if a.out:
        open(a.out, "w").write(md)
    else:
        print(md)
    if a.objdump and a.disasm_dir:
        print("fungsi dibongkar:", disasm(d, a.twoyi, a.objdump, a.disasm_dir, a.max_disasm))

if __name__ == "__main__":
    main()
