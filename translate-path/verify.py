#!/usr/bin/env python3
"""Uji beda (differential): kode asli Twoyi (oracle, Unicorn) vs implementasi referensi kita (tp.c).
Keluaran: REPORT.md + results.json. Kode keluar 0 bila parity penuh, 1 bila ada selisih."""
import argparse, ctypes, json, os, random, sys, time, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oracle import Oracle, FakeFS, ROOTFS, AT_FDCWD

HERE = os.path.dirname(os.path.abspath(__file__))
OPS_READLINK = ctypes.CFUNCTYPE(ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t)
OPS_GETCWD   = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)
OPS_GETPID   = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)
class Ops(ctypes.Structure):
    _fields_ = [("readlink", OPS_READLINK), ("getcwd", OPS_GETCWD), ("getpid", OPS_GETPID), ("ctx", ctypes.c_void_p)]

class Ref:
    def __init__(self, fs):
        self.lib = ctypes.CDLL(os.path.join(HERE, "libtp.so")); self.fs = fs
        def rl(ctx, path, buf, n):
            p = path.decode()
            if p.startswith("/proc/%d/fd/" % fs.pid):
                t = fs.fds.get(int(p.rsplit("/", 1)[1]))
                if t is None: return -9
            else:
                t = fs.readlink(p)
                if isinstance(t, int): return t
            b = t.encode()[:n]; ctypes.memmove(buf, b, len(b)); return len(b)
        def gc(ctx, buf, n):
            b = fs.cwd.encode() + b"\0"; ctypes.memmove(buf, b, len(b)); return len(b)
        self._cb = (OPS_READLINK(rl), OPS_GETCWD(gc), OPS_GETPID(lambda c: fs.pid))
        self.ops = Ops(*self._cb, None)
        self.lib.tp_translate_path.argtypes = [ctypes.POINTER(Ops), ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint]
        self.lib.tp_is_need_translate.argtypes = [ctypes.c_char_p]
        self.lib.tp_compare_paths.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    def need(self, p): return self.lib.tp_is_need_translate(p.encode())
    def tp(self, path, dirfd=AT_FDCWD, follow=False, flags=0):
        out = ctypes.create_string_buffer(576)
        r = self.lib.tp_translate_path(ctypes.byref(self.ops), out, dirfd, path.encode(), 1 if follow else 0, flags)
        return r, (out.value.decode(errors="replace") if r == 0 else None)

# ---------------- pembangkit kasus ----------------
NAMES = ["a", "b", "c", "system", "bin", "etc", "x", "y", ".", "..", "..", "...", "..x", "x.", ".h", "proc", "dev", "sys", "data", "rootfs"]
def rpath(rng, mode):
    comps = []
    for _ in range(rng.randint(0, 8)):
        r = rng.random()
        if r < 0.02: comps.append("q" * rng.choice([253, 254, 255, 256]))
        elif r < 0.04: comps.append("n" * rng.randint(40, 120))
        else: comps.append(rng.choice(NAMES))
    seps = ["/", "/", "/", "//", "///"]
    s = "".join(c + rng.choice(seps) for c in comps[:-1]) + (comps[-1] if comps else "")
    if comps and rng.random() < 0.3: s += rng.choice(seps)
    if mode == "abs": s = rng.choice(["/", "/", "//"]) + s
    return s
def tp_cases(rng, n):
    for _ in range(n):
        mode = rng.choice(["abs", "abs", "abs", "rel"])
        dirfd = AT_FDCWD if mode == "abs" else rng.choice([AT_FDCWD, AT_FDCWD, 3, 4, 5, 9])
        yield rpath(rng, mode), dirfd, rng.random() < 0.5
def boundary_cases():
    for L in range(540, 590):                       # sekitar batas 575
        for mode in ("abs", "rel"):
            body = "/".join(["z" * 49] * (L // 50)) + "z" * (L % 50)
            yield (("/" + body) if mode == "abs" else body), AT_FDCWD, False
ENTRIES = ["/proc", "/dev", "/dev/.coldboot_done", "/dev/__properties__", "/dev/input", "/dev/__kmsg__", "/dev/__kmsg2__", "/dev/log",
           "/dev/socket", "/dev/socket/logd", "/dev/socket/logdw", "/dev/socket/logdr", "/dev/socket/log", "/dev/vbinder",
           "/dev/vndbinder", "/dev/hwbinder", "/dev/vid", "/sys", "/sys/fs/selinux", "/sys/class/android_usb", "/system", "/data", "/etc", ROOTFS]
def need_cases(rng, n):
    for e in ENTRIES:
        for v in (e, e + "/", e + "/x", e + "/x/y", e + "x", e[:-1] if len(e) > 1 else e, "//" + e.lstrip("/"), e + "//", e + "/.", e + "/..", ROOTFS + e):
            yield v
    for p in ("", "/", "x", "sh", "./proc", "proc", "dev/vid", "/Proc", "/dev/vid/1234", "/dev/vid1", "/dev/vbinder2", "/sys/class", "/sys/class/android_usb/x"):
        yield p
    for _ in range(n): yield rpath(rng, "abs")

def run(libc, n, seed, outdir):
    rng = random.Random(seed)
    # FS berisi symlink pada nama-nama yang dipakai pembangkit (a,b,c,system,etc,x), absolut dan relatif,
    # supaya "resolusi symlink adalah kode mati" benar-benar diuji, bukan sekadar diasumsikan.
    fs = FakeFS({ROOTFS + "/a": ("link", "/b"), ROOTFS + "/b": ("link", "c"), ROOTFS + "/c": "dir", ROOTFS + "/system": ("link", "/x"),
                 ROOTFS + "/etc": ("link", "/system/etc"), ROOTFS + "/x": ("link", "../x"), ROOTFS + "/y": ("link", "/y")},
                cwd=ROOTFS + "/system/bin", fds={3: ROOTFS + "/system/etc", 4: "pipe:[1]", 5: "/" + "x" * 600})
    orc, ref = Oracle(libc, fs), Ref(fs)
    res = {"seed": seed, "need": {"n": 0, "diff": []}, "tp": {"n": 0, "diff": [], "by_ret": collections.Counter()}, "flags": {}}
    t0 = time.time()
    for p in need_cases(rng, max(n // 2, 200)):
        a, b = orc.is_need_translate(p), ref.need(p); res["need"]["n"] += 1
        if a != b: res["need"]["diff"].append({"path": p[:120], "oracle": a, "ref": b})
    res["cmp"] = {"n": 0, "diff": []}
    pool = ["", "/", "//", "/a", "/a/", "/a//", "/a/b", "/a/b/", "/ab", "/a/bc", "a", "a/b", "/A", "/a/./b", "/dev", "/dev/", "/dev/x", "/devx", "/dev/vid/1"] + [rpath(rng, "abs") for _ in range(40)]
    for x in pool:
        for y in pool:
            a, b = orc.compare_paths(x, y), ref.lib.tp_compare_paths(x.encode(), y.encode()); res["cmp"]["n"] += 1
            if a != b: res["cmp"]["diff"].append({"a": x[:60], "b": y[:60], "oracle": a, "ref": b})
    orc.trace = []
    cases = list(tp_cases(rng, n)) + list(boundary_cases())
    for p, fd, fol in cases:
        a, b = orc.translate_path(p, fd, fol), ref.tp(p, fd, fol); res["tp"]["n"] += 1
        res["tp"]["by_ret"][str(a[0])] += 1
        if a != b: res["tp"]["diff"].append({"path": p[:120], "len": len(p), "dirfd": fd, "follow": fol, "oracle": list(a), "ref": list(b)})
    res["readlink_nonproc"] = len([t for t in orc.trace if not t.startswith("/proc/")])
    # bendera perbaikan: properti (hanya implementasi kita, tidak ada oracle)
    esc_o = esc_c = 0; m = 0
    for p, fd, fol in cases:
        if fd != AT_FDCWD: continue
        r0 = ref.tp(p, fd, fol, 0); r1 = ref.tp(p, fd, fol, 1)
        if p.startswith("/") and r0[0] == 0 and not (r0[1] + "/").startswith(ROOTFS + "/"): esc_o += 1
        if p.startswith("/") and r1[0] == 0 and not (r1[1] + "/").startswith(ROOTFS + "/"): esc_c += 1
        m += 1
    res["flags"] = {"checked": m, "escape_parity": esc_o, "escape_with_CLAMP_ROOT": esc_c}
    res["secs"] = round(time.time() - t0, 1); res["tp"]["by_ret"] = dict(res["tp"]["by_ret"])
    os.makedirs(outdir, exist_ok=True)
    json.dump(res, open(os.path.join(outdir, "results.json"), "w"), indent=1)
    return res

def report(res, libc, outdir):
    nd, td, cd = res["need"], res["tp"], res["cmp"]; ok = not nd["diff"] and not td["diff"] and not cd["diff"]
    L = ["# Verifikasi translate_path: kode asli Twoyi vs implementasi kita", "",
         "Oracle = fungsi asli dari `%s` dijalankan di Unicorn (arm64). Pembanding = `tp.c`. Seed %d, %ss." % (os.path.basename(libc), res["seed"], res["secs"]), "",
         "## Hasil", "", "| uji | kasus | selisih |", "|---|---|---|",
         "| `compare_paths` (pasangan sembarang) | %d | %d |" % (cd["n"], len(cd["diff"])),
         "| `is_need_translate` | %d | %d |" % (nd["n"], len(nd["diff"])),
         "| `translate_path` (canonicalize, join, dirfd, cwd) | %d | %d |" % (td["n"], len(td["diff"])), "",
         "**Kesimpulan: %s**" % ("PARITY PENUH pada semua kasus uji." if ok else "ADA SELISIH, implementasi belum sesuai."), "",
         "Sebaran kode kembali dari oracle: `%s`" % json.dumps(td["by_ret"], sort_keys=True), "",
         "Resolusi symlink: FS uji berisi symlink absolut dan relatif pada nama yang sering muncul; panggilan `readlink` pada path non-`/proc` oleh kode asli = **%d** dari %d kasus (0 berarti cabang itu memang mati)." % (res["readlink_nonproc"], td["n"]), "",
         "## Mode perbaikan (bukan parity)", "",
         "Dari %d path absolut: jalur keluar rootfs (`..` melewati akar) pada parity = **%d**, dengan `TP_CLAMP_ROOT` = **%d**." % (res["flags"]["checked"], res["flags"]["escape_parity"], res["flags"]["escape_with_CLAMP_ROOT"]), ""]
    for title, d in (("compare_paths", cd["diff"]), ("is_need_translate", nd["diff"]), ("translate_path", td["diff"])):
        if d:
            L += ["## Selisih %s (maks 25)" % title, "", "```"] + [json.dumps(x, ensure_ascii=False) for x in d[:25]] + ["```", ""]
    open(os.path.join(outdir, "REPORT.md"), "w").write("\n".join(L))
    return ok

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--libc", required=True); ap.add_argument("--out", default="out")
    ap.add_argument("--n", type=int, default=3000); ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    res = run(a.libc, a.n, a.seed, a.out); ok = report(res, a.libc, a.out)
    print(open(os.path.join(a.out, "REPORT.md")).read()); sys.exit(0 if ok else 1)
