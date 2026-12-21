#!/usr/bin/env python3
"""Bongkar fungsi seccomp di libandroid_runtime.so: versi Google (base) lawan versi Twoyi (donor).

Latar: zygote Google di HP abort 'seccomp_policy.cpp:114 Could not set seccomp filter'. String itu TIDAK ada
di libandroid_runtime.so Twoyi (lihat -STRINGS-DIFF.txt), jadi Twoyi mengubah/menghapusnya. Skrip ini mencetak
disassembly fungsi terkait dari kedua pustaka, bahan untuk menambal biner Google dengan perubahan sekecil mungkin
(tanpa mencampur pustaka Twoyi yang butuh Skia lain, lihat -CHECK.txt: _Z15sk_malloc_throwmm).

Simbol: .symtab bila ada, kalau tidak .gnu_debugdata (symtab terkompresi xz di pustaka AOSP), kalau tidak .dynsym.

Pemakaian: seccomp_probe.py --out out.txt google=work/rootfs twoyi=twoyi/rootfs/rootfs [--lib system/lib64/libandroid_runtime.so]
"""
import argparse, lzma, os, re, shutil, subprocess, sys, tempfile

DEFAULT_LIB = "system/lib64/libandroid_runtime.so"
# Seccomp: sudah dibahas (lihat patch_zygote_seccomp.py). FileDescriptor*: zygote 22 Des abort di
# Zygote.cpp:523 "Unable to construct file descriptor table"; string "Not whitelisted : ", "Unsupported st_mode " dan
# ") with empty path." ada di Google tapi TIDAK di Twoyi (FileDescriptorInfo::CreateFromFd diubah Twoyi).
DEFAULT_PAT = r"seccomp|Seccomp|FileDescriptorInfo|FileDescriptorTable|FileDescriptorWhitelist|ForkAndSpecialize"


def tool(*names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


def symbols(lib, nm):
    """[(alamat, ukuran, nama)] dari .symtab, atau .gnu_debugdata, atau .dynsym (yang pertama berisi)."""
    def parse(out):
        rows = []
        for ln in out.splitlines():
            m = re.match(r"^([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+[tTwW]\s+(\S+)", ln)
            if m:
                rows.append((int(m.group(1), 16), int(m.group(2), 16), m.group(3)))
        return rows
    rows = parse(run([nm, "-S", "--defined-only", lib]))
    src = ".symtab" if rows else ""
    oc = tool("llvm-objcopy", "objcopy")
    if oc:
        with tempfile.TemporaryDirectory() as d:
            raw = os.path.join(d, "dd.xz")
            subprocess.run([oc, "--dump-section", f".gnu_debugdata={raw}", lib, os.path.join(d, "x")], capture_output=True)
            if os.path.isfile(raw) and os.path.getsize(raw):
                try:
                    open(os.path.join(d, "dd"), "wb").write(lzma.decompress(open(raw, "rb").read()))
                    dd = parse(run([nm, "-S", "--defined-only", os.path.join(d, "dd")]))
                    if dd:
                        rows, src = rows + dd, (src + "+" if src else "") + ".gnu_debugdata"
                except lzma.LZMAError:
                    pass
    # .dynsym SELALU digabung: fungsi ekspor (mis. _Z18set_seccomp_filterv) tidak ada di debugdata
    dy = parse(run([nm, "-S", "--defined-only", "-D", lib]))
    seen = {r[:3] for r in rows}
    rows += [r for r in dy if r[:3] not in seen]
    return rows, (src + "+" if src else "") + ".dynsym"


def probe(label, root, rel, pat, od, nm, out, limit=700):
    lib = os.path.join(root, rel)
    out.append(f"##### {label}: {rel}")
    if not os.path.isfile(lib):
        out.append("  (tidak ada)")
        return
    os.chmod(lib, os.stat(lib).st_mode | 0o400)
    rows, src = symbols(lib, nm)
    hit = [r for r in rows if re.search(pat, r[2])]
    out.append(f"  simbol dari {src}: {len(rows)}; cocok '{pat}': {len(hit)}")
    for addr, size, name in sorted(hit):
        out.append(f"  {addr:#x} size={size} {name}")
    for addr, size, name in sorted(hit):
        out.append(f"\n=== {name} @ {addr:#x} (+{size})")
        if not size:
            continue
        dis = run([od, "-d", f"--start-address={addr:#x}",
                   f"--stop-address={addr + size:#x}", lib])
        lines = [x for x in dis.splitlines() if re.match(r"^\s+[0-9a-f]+:", x)]
        out.extend(lines[:limit])
        if len(lines) > limit:
            out.append(f"  ... {len(lines) - limit} instruksi lagi")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("roots", nargs="+", help="LABEL=PATH, mis. google=work/rootfs twoyi=twoyi/rootfs/rootfs")
    ap.add_argument("--lib", default=DEFAULT_LIB)
    ap.add_argument("--pattern", default=DEFAULT_PAT)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    od = tool("aarch64-linux-gnu-objdump", "llvm-objdump", "objdump")
    nm = tool("aarch64-linux-gnu-nm", "llvm-nm", "nm")
    if not od or not nm:
        sys.exit("butuh objdump dan nm (binutils-aarch64-linux-gnu atau llvm)")
    out = []
    for r in a.roots:
        label, _, path = r.partition("=")
        probe(label, path, a.lib, a.pattern, od, nm, out)
    open(a.out, "w").write("\n".join(out) + "\n")
    print("\n".join(out[:40]))


if __name__ == "__main__":
    main()
