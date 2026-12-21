#!/usr/bin/env python3
"""Uji mutasi untuk harness: suntik bug ke salinan tp.c, pastikan verify.py menangkapnya.
Bila ada mutan lolos, harness terlalu lemah dan parity 0-selisih tidak bisa dipercaya."""
import json, os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); libc = sys.argv[1]; n = sys.argv[2] if len(sys.argv) > 2 else "800"
src = open(os.path.join(HERE, "tp.c")).read()
M = {
 "join: batas -1": ("if (lb + la + 2 > MAXLEN)", "if (lb + la + 3 > MAXLEN)"),
 "komponen >255 bukan >254": ("if (len > 254)", "if (len > 255)"),
 "titik akhir dibuang": ("if (flags & TP_DROP_DOT) {", "if (1) {"),
 "pop tanpa slash sisa": ("    out[l] = 0;\n    if (l == 0)", "    if (l>1) l--; out[l] = 0;\n    if (l == 0)"),
 "slash penutup hilang": ('if (last && slash && strcmp(comp, "."))', "if (0)"),
 "ENOTDIR salah": ("return -ENOTDIR;", "return -EBADF;"),
 "/dev/log tidak diterjemah": ('if (in(p, "/dev/log")) return 1;', ""),
 "logdw dihapus": ('if (tp_compare_paths(p, "/dev/socket/logdw") == 0) return 0;', ""),
 "/sys/class/android_usb": ('return in(p, "/sys/class/android_usb");', "return 0;"),
 "strstr rootfs dihapus": ("if (strstr(p, TP_ROOTFS)) return 0;", ""),
 "compare: slash akhir b": ("if (b[lb - 1] == '/') lb--;", ""),
 "cwd relatif salah": ("int r = ops->getcwd(ops->ctx, base, TP_PATH_MAX);\n        if (r < 0) return r;", "strcpy(base, TP_ROOTFS);"),
 "dirfd gagal bukan EBADF": ("if (r < 0) return -EBADF;", "if (r < 0) return -ENOENT;"),
}
rows, caught = [], 0
for name, (a, b) in M.items():
    assert a in src, "pola mutan tidak ditemukan: " + name
    d = tempfile.mkdtemp(); shutil.copytree(HERE, d + "/t", ignore=shutil.ignore_patterns("*.so", "__pycache__", "out"))
    open(d + "/t/tp.c", "w").write(src.replace(a, b, 1))
    subprocess.run(["gcc", "-O2", "-shared", "-fPIC", "-o", d + "/t/libtp.so", d + "/t/tp.c"], check=True)
    subprocess.run([sys.executable, d + "/t/verify.py", "--libc", libc, "--out", d + "/o", "--n", n], capture_output=True)
    r = json.load(open(d + "/o/results.json")); nd = len(r["need"]["diff"]) + len(r["tp"]["diff"]) + len(r["cmp"]["diff"])
    caught += nd > 0; rows.append((name, nd)); shutil.rmtree(d)
out = ["# Uji mutasi harness", "", "| mutan | selisih terdeteksi | status |", "|---|---|---|"]
out += ["| %s | %d | %s |" % (k, v, "tertangkap" if v else "**LOLOS**") for k, v in rows]
out += ["", "**%d dari %d mutan tertangkap.**" % (caught, len(M))]
open(sys.argv[3] if len(sys.argv) > 3 else "MUTATION.md", "w").write("\n".join(out) + "\n"); print("\n".join(out))
sys.exit(0 if caught == len(M) else 1)
