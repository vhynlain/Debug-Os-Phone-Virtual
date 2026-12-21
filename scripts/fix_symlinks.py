#!/usr/bin/env python3
"""Pulihkan symlink absolut yang ditulis ulang 7-Zip saat ekstrak.

Masalah: 7-Zip (Linux, 25+) dengan -snld mengubah target symlink absolut di arsip
(mis. `/sbin/charger`) menjadi `<folder keluaran>/sbin/charger`. Hasilnya menunjuk path runner CI
dan dangling, jadi peta isi rootfs (manifest) tidak setia pada arsip aslinya.

Perbaikan: target yang diawali `<folder keluaran>/` dikembalikan menjadi `/<sisanya>`.
Hanya target dengan awalan itu yang disentuh; symlink relatif dan absolut lain dibiarkan.

Pakai:
  fix_symlinks.py <folder keluaran 7z> <rootfs> [--tsv laporan.tsv] [--dry-run] [--strict]

--strict : keluar dengan kode 1 bila setelah perbaikan masih ada target berisi path runner
           (/home/runner atau $GITHUB_WORKSPACE).
Kode keluar 0 = bersih. Selalu mencetak ringkasan jumlah.
"""
import argparse, os, sys


def iter_links(root):
    for d, dirs, files in os.walk(root, followlinks=False):
        for x in dirs + files:
            p = os.path.join(d, x)
            if os.path.islink(p):
                yield p


def restore(out_dir, rootfs, dry_run=False):
    """Kembalikan daftar (path relatif, target lama, target baru) yang diubah."""
    prefix = os.path.realpath(out_dir).rstrip("/")
    changed = []
    for p in iter_links(rootfs):
        old = os.readlink(p)
        if old.startswith(prefix + "/"):
            new = old[len(prefix):]            # tetap berawalan "/"
            changed.append((os.path.relpath(p, rootfs), old, new))
            if not dry_run:
                os.unlink(p)
                os.symlink(new, p)
    return changed


def leftovers(rootfs, extra=()):
    """Symlink yang masih menunjuk path runner CI."""
    marks = ["/home/runner"] + [m for m in extra if m]
    bad = []
    for p in iter_links(rootfs):
        t = os.readlink(p)
        if any(m in t for m in marks):
            bad.append((os.path.relpath(p, rootfs), t))
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out_dir"); ap.add_argument("rootfs")
    ap.add_argument("--tsv"); ap.add_argument("--dry-run", action="store_true"); ap.add_argument("--strict", action="store_true")
    a = ap.parse_args(argv)
    changed = restore(a.out_dir, a.rootfs, a.dry_run)
    total = sum(1 for _ in iter_links(a.rootfs))
    print("symlink total: %d | %s: %d" % (total, "akan dipulihkan" if a.dry_run else "dipulihkan", len(changed)))
    for rel, old, new in changed:
        print("  %s: %s -> %s" % (rel, old, new))
    if a.tsv:
        with open(a.tsv, "w") as f:
            f.write("path\ttarget_hasil_7z\ttarget_pulih\n")
            for rel, old, new in changed:
                f.write("%s\t%s\t%s\n" % (rel, old, new))
    bad = [] if a.dry_run else leftovers(a.rootfs, [os.environ.get("GITHUB_WORKSPACE", "")])
    if bad:
        print("MASIH menunjuk path runner: %d" % len(bad))
        for rel, t in bad[:20]:
            print("  %s -> %s" % (rel, t))
    return 1 if (bad and a.strict) else 0


if __name__ == "__main__":
    sys.exit(main())
