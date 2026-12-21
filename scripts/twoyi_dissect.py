#!/usr/bin/env python3
"""Bongkar sebuah rootfs Android (mis. rootfs Twoyi) dan bandingkan dengan rootfs buatan kita.

Memakai: twoyi_dissect.py <folder hasil ekstrak> [--ours <rootfs kita>] [--out report.md] [--keep folder]
Hanya FAKTA yang dilaporkan (jumlah, daftar, selisih). Tidak ada tebakan; kesimpulan ditulis manusia setelah membaca laporan.
Hanya berkas teks kecil (rc, prop) yang disalin ke --keep; biner tidak pernah disalin.
"""
import argparse, collections, os, re, shutil, struct, sys

TEXT_CAP = 200_000
PROP_KEYS = ("ro.build.version.release", "ro.build.version.sdk", "ro.build.fingerprint", "ro.build.type", "ro.build.tags",
             "ro.product.cpu.abi", "ro.product.cpu.abilist", "ro.product.cpu.abilist32", "ro.product.cpu.abilist64",
             "ro.zygote", "ro.hardware", "ro.kernel.qemu", "ro.config.low_ram", "ro.sf.lcd_density", "ro.boot.hardware",
             "persist.sys.usb.config", "dalvik.vm.heapsize", "dalvik.vm.dex2oat-filter", "ro.dalvik.vm.native.bridge",
             "ro.secure", "ro.adb.secure", "ro.debuggable")
DEV_NAMES = ("binder", "hwbinder", "vndbinder", "ashmem", "goldfish_pipe", "qemu_pipe", "uinput", "kmsg", "fuse", "ion", "tun", "null")
GFX_PAT = re.compile(r"(OpenglRender|libEGL|libGLES|gralloc|hwcomposer|_enc\.so|libOpenglSystemCommon|vulkan)", re.I)

# ---------- util ----------
def elf_info(path):
    """(bits, machine) atau None bila bukan ELF."""
    try:
        with open(path, "rb") as f:
            h = f.read(20)
    except OSError:
        return None
    if len(h) < 20 or h[:4] != b"\x7fELF":
        return None
    bits = 32 if h[4] == 1 else 64
    mach = struct.unpack("<H" if h[5] == 1 else ">H", h[18:20])[0]
    return bits, {183: "aarch64", 40: "arm", 62: "x86_64", 3: "x86"}.get(mach, str(mach))

def find_root(d):
    """Folder yang berisi 'init' dan 'system' (maksimal 3 tingkat ke bawah)."""
    for cur, dirs, files in os.walk(d):
        if cur[len(d):].count(os.sep) > 3:
            dirs[:] = []; continue
        if "system" in dirs and ("init" in files or os.path.lexists(os.path.join(cur, "init"))):
            return cur
    for cur, dirs, files in os.walk(d):  # cadangan: cukup ada system/
        if "system" in dirs:
            return cur
    raise SystemExit(f"rootfs tidak ditemukan di {d}")

def dir_size(p):
    n = 0
    for cur, _, files in os.walk(p):
        for f in files:
            fp = os.path.join(cur, f)
            if not os.path.islink(fp):
                try: n += os.path.getsize(fp)
                except OSError: pass
    return n

def read_text(p):
    try:
        return open(p, "r", errors="replace").read(TEXT_CAP)
    except OSError:
        return ""

def parse_props(root):
    out = {}
    for rel in ("system/build.prop", "vendor/build.prop", "default.prop", "vendor/default.prop", "system/default.prop",
                "prop.default", "system/etc/prop.default"):
        for line in read_text(os.path.join(root, rel)).splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1); out.setdefault(k.strip(), v.strip())
    return out

def rc_files(root):
    found = []
    for cur, _, files in os.walk(root):
        for f in files:
            if f.endswith(".rc"):
                found.append(os.path.relpath(os.path.join(cur, f), root))
    return sorted(found)

def parse_services(root, rcs):
    svc = {}
    for rel in rcs:
        cur = None
        for line in read_text(os.path.join(root, rel)).splitlines():
            s = line.strip()
            if line.startswith("service "):
                p = s.split()
                cur = p[1] if len(p) > 1 else None
                if cur: svc[cur] = {"path": p[2] if len(p) > 2 else "", "disabled": False, "rc": rel}
            elif line and not line[0].isspace() and not line.startswith("#"):
                cur = None
            elif cur and s == "disabled":
                svc[cur]["disabled"] = True
    return svc

# ---------- survei ----------
def survey(root):
    r = {"root": root}
    r["top"] = sorted(((n, os.path.isdir(os.path.join(root, n)) and not os.path.islink(os.path.join(root, n)),
                        dir_size(os.path.join(root, n)) if os.path.isdir(os.path.join(root, n)) else
                        (os.path.getsize(os.path.join(root, n)) if os.path.isfile(os.path.join(root, n)) else 0))
                       for n in os.listdir(root)), key=lambda x: -x[2])
    ip = os.path.join(root, "init")
    r["init"] = {"exists": os.path.lexists(ip), "elf": elf_info(ip) if os.path.isfile(ip) else None,
                 "size": os.path.getsize(ip) if os.path.isfile(ip) else 0,
                 "script": os.path.isfile(ip) and elf_info(ip) is None}
    props = parse_props(root)
    r["props"] = {k: props[k] for k in PROP_KEYS if k in props}
    # jumlah ELF per bit per folder penting
    elf = collections.defaultdict(collections.Counter)
    for d in ("system/lib", "system/lib64", "system/bin", "system/xbin", "vendor/lib", "vendor/lib64", "vendor/bin", "system/vendor/lib", "system/vendor/lib64"):
        base = os.path.join(root, d)
        for cur, _, files in os.walk(base):
            for f in files:
                i = elf_info(os.path.join(cur, f))
                if i: elf[d][f"{i[0]}-bit {i[1]}"] += 1
    r["elf"] = {k: dict(v) for k, v in elf.items()}
    r["linkers"] = [n for n in ("system/bin/linker", "system/bin/linker64") if os.path.lexists(os.path.join(root, n))]
    rcs = rc_files(root)
    r["rcs"] = rcs
    r["zygote_rc"] = [x for x in rcs if "zygote" in os.path.basename(x)]
    r["services"] = parse_services(root, rcs)
    pre = collections.Counter(); boot_art = []
    for cur, _, files in os.walk(root):
        for f in files:
            for ext in (".odex", ".vdex", ".oat", ".art", ".apk", ".jar"):
                if f.endswith(ext): pre[ext] += 1
            if re.match(r"boot.*\.(art|oat)$", f): boot_art.append(os.path.relpath(os.path.join(cur, f), root))
    r["preopt"] = dict(pre); r["boot_images"] = sorted(boot_art)[:12]
    gfx = []
    for cur, _, files in os.walk(root):
        for f in files:
            if GFX_PAT.search(f): gfx.append(os.path.relpath(os.path.join(cur, f), root))
    r["gfx"] = sorted(gfx)
    txt = "\n".join(read_text(os.path.join(root, x)) for x in rcs)
    r["dev_refs"] = {d: len(re.findall(r"/dev/" + d + r"\b", txt)) for d in DEV_NAMES}
    r["selinux"] = {"setenforce": txt.count("setenforce"), "mentions": len(re.findall("selinux", txt, re.I)),
                    "sepolicy_files": sorted(x for x in (os.path.relpath(os.path.join(c, f), root) for c, _, fs in os.walk(root) for f in fs)
                                             if "sepolicy" in x or "selinux_policy" in x or x.endswith("file_contexts"))[:10]}
    return r

def tree_paths(root, depth=3):
    out = set()
    for base in ("system", "vendor", "."):
        b = os.path.join(root, base)
        if not os.path.isdir(b): continue
        for cur, dirs, files in os.walk(b):
            rel = os.path.relpath(cur, root)
            if rel.count(os.sep) >= depth: dirs[:] = []
            for n in dirs + files:
                out.add(os.path.normpath(os.path.join(rel, n)))
    return out

# ---------- perbandingan ----------
def compare(a, b, ra, rb):
    sa, sb = set(a["services"]), set(b["services"])
    pa, pb = a["props"], b["props"]
    ta, tb = tree_paths(ra), tree_paths(rb)
    return {"services_only_a": sorted(sa - sb), "services_only_b": sorted(sb - sa),
            "services_disabled_diff": sorted(n for n in sa & sb if a["services"][n]["disabled"] != b["services"][n]["disabled"]),
            "props_diff": {k: (pa.get(k), pb.get(k)) for k in sorted(set(pa) | set(pb)) if pa.get(k) != pb.get(k)},
            "paths_only_a": sorted(ta - tb), "paths_only_b": sorted(tb - ta),
            "dev_refs_diff": {d: (a["dev_refs"][d], b["dev_refs"][d]) for d in DEV_NAMES if a["dev_refs"][d] != b["dev_refs"][d]}}

# ---------- laporan ----------
def mb(n): return f"{n / 2**20:.1f} MB"

def section(title, s, L):
    L.append(f"## {title}\n")
    L.append(f"Lokasi rootfs: `{s['root']}`\n")
    L.append("### Isi tingkat teratas (terbesar dulu)\n")
    L.append("| nama | jenis | ukuran |\n|---|---|---|")
    for n, isdir, sz in s["top"][:25]:
        L.append(f"| {n} | {'folder' if isdir else 'berkas'} | {mb(sz)} |")
    i = s["init"]
    L.append("\n### /init (program pertama yang dijalankan)\n")
    if not i["exists"]: L.append("- TIDAK ADA")
    else:
        kind = f"ELF {i['elf'][0]}-bit {i['elf'][1]}" if i["elf"] else ("skrip/teks" if i["script"] else "bukan berkas biasa (symlink?)")
        L.append(f"- jenis: **{kind}**, ukuran {i['size']} byte")
    L.append("\n### Properti kunci\n")
    for k, v in s["props"].items(): L.append(f"- `{k}` = `{v[:110]}`")
    if not s["props"]: L.append("- (tidak ada build.prop terbaca)")
    L.append("\n### 32-bit vs 64-bit (jumlah berkas ELF)\n")
    L.append("| folder | isi |\n|---|---|")
    for d, c in s["elf"].items(): L.append(f"| {d} | " + ", ".join(f"{k}: {v}" for k, v in sorted(c.items())) + " |")
    L.append(f"\n- linker yang ada: {s['linkers'] or 'tidak ada'}")
    L.append(f"- berkas zygote rc: {s['zygote_rc'] or 'tidak ada'}")
    L.append("\n### Kecepatan boot: bahan bukti\n")
    L.append(f"- hasil pre-kompilasi (dexopt): {s['preopt'] or 'tidak ada'}")
    L.append(f"- boot image ART: {s['boot_images'] or 'tidak ada'}")
    sv = s["services"]; dis = [n for n, v in sv.items() if v["disabled"]]
    L.append(f"- layanan di berkas rc: **{len(sv)}** ({len(dis)} berstatus disabled)")
    L.append(f"- berkas rc: {len(s['rcs'])}")
    L.append("\n### Grafik (berkas terkait)\n")
    for g in s["gfx"][:40]: L.append(f"- {g}")
    if not s["gfx"]: L.append("- tidak ada")
    L.append("\n### Perangkat /dev yang dirujuk rc (jumlah penyebutan)\n")
    L.append(", ".join(f"{d}: {n}" for d, n in s["dev_refs"].items() if n) or "tidak ada")
    se = s["selinux"]
    L.append(f"\n### SELinux\n\n- 'setenforce' muncul {se['setenforce']}x, kata 'selinux' {se['mentions']}x di rc\n- berkas kebijakan: {se['sepolicy_files'] or 'tidak ada'}\n")

def render(a, name_a, b=None, name_b=None, cmp=None):
    L = [f"# Laporan bongkar rootfs\n", "Semua angka dihitung langsung dari berkas. Tidak ada tebakan di sini.\n"]
    section(name_a, a, L)
    if b:
        section(name_b, b, L)
        L.append(f"## Selisih: {name_a} vs {name_b}\n")
        L.append(f"### Layanan hanya di {name_a} ({len(cmp['services_only_a'])})\n\n" + ", ".join(cmp["services_only_a"][:200]) + "\n")
        L.append(f"### Layanan hanya di {name_b} ({len(cmp['services_only_b'])})\n\n" + ", ".join(cmp["services_only_b"][:200]) + "\n")
        L.append("### Layanan yang status disabled-nya beda\n\n" + (", ".join(cmp["services_disabled_diff"]) or "tidak ada") + "\n")
        L.append("### Properti yang beda\n")
        for k, (x, y) in cmp["props_diff"].items(): L.append(f"- `{k}`: {name_a}=`{x}` | {name_b}=`{y}`")
        L.append("\n### Rujukan /dev yang beda (jumlah)\n\n" + (", ".join(f"{d}: {x} vs {y}" for d, (x, y) in cmp["dev_refs_diff"].items()) or "tidak ada") + "\n")
        L.append(f"### Path (3 tingkat) hanya di {name_a}: {len(cmp['paths_only_a'])}\n\n```\n" + "\n".join(cmp["paths_only_a"][:400]) + "\n```\n")
        L.append(f"### Path (3 tingkat) hanya di {name_b}: {len(cmp['paths_only_b'])}\n\n```\n" + "\n".join(cmp["paths_only_b"][:400]) + "\n```\n")
    return "\n".join(L)

def keep_texts(root, rcs, keep):
    os.makedirs(keep, exist_ok=True)
    names = list(rcs) + [p for p in ("system/build.prop", "vendor/build.prop", "default.prop", "vendor/default.prop") if os.path.isfile(os.path.join(root, p))]
    for rel in names:
        src = os.path.join(root, rel)
        if os.path.isfile(src) and os.path.getsize(src) <= TEXT_CAP:
            dst = os.path.join(keep, rel); os.makedirs(os.path.dirname(dst), exist_ok=True); shutil.copyfile(src, dst)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target"); ap.add_argument("--ours"); ap.add_argument("--out", default="report.md"); ap.add_argument("--keep")
    ap.add_argument("--name", default="Twoyi"); ap.add_argument("--ours-name", default="Buatan kita")
    a = ap.parse_args()
    ra = find_root(a.target); sa = survey(ra)
    sb = cmp = rb = None
    if a.ours:
        rb = find_root(a.ours); sb = survey(rb); cmp = compare(sa, sb, ra, rb)
    open(a.out, "w").write(render(sa, a.name, sb, a.ours_name, cmp))
    if a.keep:
        keep_texts(ra, sa["rcs"], os.path.join(a.keep, "target"))
        if rb: keep_texts(rb, sb["rcs"], os.path.join(a.keep, "ours"))
    print(f"laporan: {a.out}")

if __name__ == "__main__":
    main()
