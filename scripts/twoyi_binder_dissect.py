#!/usr/bin/env python3
"""Bongkar CARA TWOYI MENANGANI BINDER dari rootfs-nya (hanya REFERENSI; tidak ada kode Twoyi yang masuk produk).

Memakai: twoyi_binder_dissect.py <rootfs twoyi> [--ours <rootfs kita>] [--out out/binder]
                                 [--objdump aarch64-linux-gnu-objdump] [--readelf readelf] [--full]

Yang dikerjakan (semua FAKTA dari berkas, kesimpulan ditulis manusia setelah membaca laporan):
  1. Pindai SEMUA berkas rootfs (biner maupun teks) untuk: vbinder, vhwbinder, vndbinder, hwbinder, /dev/binder,
     binderfs, /dev/vid, TYLOADER. Bandingkan dengan rootfs kita.
  2. Untuk tiap ELF aarch64 yang relevan: NEEDED/SONAME, simbol, impor sistem per fungsi.
  3. Mesin xref sendiri (tanpa objdump): decode adrp/add/adr/ldr/bl dari byte mentah, jadi tahu FUNGSI MANA yang
     merujuk string /dev/vbinder dst, dan SIAPA yang memanggil translate_path / is_need_translate / canonicalize dst.
  4. Bongkar (disassemble) fungsi kunci + pemanggilnya, dengan komentar string/tabel pointer di barisnya.
  5. --full: simpan disassembly penuh (xz) untuk ELF terpilih.
"""
import argparse, bisect, collections, json, lzma, os, re, struct, subprocess, sys

PAT = re.compile(rb"(vhwbinder|vbinder|vndbinder|hwbinder|/dev/binder|binderfs|/dev/vid|TYLOADER)")
STRONG = (b"vbinder", b"vhwbinder", b"vndbinder", b"/dev/vid", b"TYLOADER", b"/dev/hwbinder", b"/dev/binder")
BINDER_STR = re.compile(r"binder|/dev/vid|vid/%d|/maps|TYLOADER|media_video|servicemanager")
KEY_NAMES = re.compile(r"translate|canonicaliz|join_paths|read_xid|getvuid|fxxk|exec_shebang|compare_paths|__openat3|"
                       r"syscall_finder|vbinder|vhwbinder|open_?driver")
IO_IMPORTS = {"ioctl", "open", "openat", "__open_2", "__openat_2", "socket", "socketpair", "connect", "bind", "listen",
              "accept", "accept4", "sendmsg", "recvmsg", "sendto", "recvfrom", "mmap", "munmap", "eventfd", "epoll_ctl",
              "epoll_wait", "mkdir", "readlink", "readlinkat", "symlink", "dlopen", "dlsym", "ptrace", "prctl", "syscall",
              "fork", "execve", "chroot", "mount", "unshare", "setns", "pipe", "pipe2", "dup", "dup2", "fcntl"}
ALWAYS = ("system/lib64/libc.so", "system/bin/linker64", "init", "system/lib64/libbinder.so", "system/lib64/libhwbinder.so",
          "system/lib64/libvbinder.so", "system/lib64/libvhwbinder.so", "system/bin/servicemanager",
          "system/bin/hwservicemanager", "system/vendor/bin/vndservicemanager", "vendor/bin/vndservicemanager",
          "system/lib64/libhidlbase.so", "system/lib64/libutils.so")
MAX_FILE = 150 * 1024 * 1024
MAX_FUNC_LINES = 1500


def run(cmd, timeout=600):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


# ---------------------------------------------------------------- 1. pindai rootfs
def around(data, pos, n):
    s = pos
    while s > 0 and pos - s < 300 and 0x20 <= data[s - 1] < 0x7F:
        s -= 1
    e = pos + n
    while e < len(data) and e - pos < 300 and 0x20 <= data[e] < 0x7F:
        e += 1
    return data[s:e].decode("latin1")


def scan_tree(root):
    """{relpath: {'elf': bool, 'size': int, 'hits': [(offset, istilah, teks)]}} hanya berkas yang kena."""
    res = {}
    for cur, dirs, files in os.walk(root):
        for f in files:
            p = os.path.join(cur, f)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            try:
                if os.path.getsize(p) > MAX_FILE:
                    continue
                with open(p, "rb") as fh:
                    d = fh.read()
            except OSError:
                continue
            hits, seen = [], set()
            for m in PAT.finditer(d):
                t = around(d, m.start(), len(m.group(0)))
                if t in seen:
                    continue
                seen.add(t)
                hits.append((m.start(), m.group(0).decode(), t))
                if len(hits) >= 40:
                    break
            if hits:
                res[os.path.relpath(p, root)] = {"elf": d[:4] == b"\x7fELF", "size": len(d), "hits": hits}
    return res


# ---------------------------------------------------------------- 2. ELF
class Elf:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.data = d = f.read()
        if d[:4] != b"\x7fELF" or d[4] != 2 or d[5] != 1:
            raise ValueError("bukan ELF64 little-endian")
        self.machine = struct.unpack_from("<H", d, 18)[0]
        phoff, shoff = struct.unpack_from("<QQ", d, 32)
        phes, phn, shes, shn, shstr = struct.unpack_from("<HHHHH", d, 54)
        self.loads = []
        for i in range(phn):
            t, fl, off, va, _pa, fsz, msz, _al = struct.unpack_from("<IIQQQQQQ", d, phoff + i * phes)
            if t == 1:
                self.loads.append((va, off, fsz, msz, fl))
        self.sections = {}
        if shoff and shn and shstr < shn:
            secs = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shes) for i in range(shn)]
            so = secs[shstr][4]
            for sh in secs:
                n = d[so + sh[0]:d.find(b"\0", so + sh[0])].decode("latin1")
                self.sections[n] = (sh[3], sh[4], sh[5])

    def off(self, va):
        for v, o, fsz, _m, _f in self.loads:
            if v <= va < v + fsz:
                return o + va - v
        return None

    def cstr(self, va, maxn=200):
        """(teks, teks_lengkap_atau_None) bila va menunjuk C-string yang bisa dibaca, else None."""
        o = self.off(va)
        if o is None:
            return None
        d = self.data
        e = o
        while e < len(d) and e - o < maxn and d[e] != 0:
            if not (0x20 <= d[e] < 0x7F or d[e] in (9, 10)):
                return None
            e += 1
        if e - o < 3 or e >= len(d) or d[e] != 0:
            return None
        s = o
        while s > 0 and o - s < 200 and 0x20 <= d[s - 1] < 0x7F:
            s -= 1
        whole = d[s:e].decode("latin1") if s < o else None
        return d[o:e].decode("latin1"), whole

    def code_segments(self):
        return [(v, o, fsz) for v, o, fsz, _m, fl in self.loads if fl & 1]


def read_symbols(readelf, path):
    res = {}
    for line in run([readelf, "-sW", path]).splitlines():
        p = line.split()
        if len(p) >= 8 and p[0].endswith(":") and p[3] == "FUNC" and p[6] != "UND":
            try:
                va, sz = int(p[1], 16), int(p[2], 0)
            except ValueError:
                continue
            if va and va not in res:
                res[va] = (sz, p[7].split("@")[0])
    return res


def read_relocs(readelf, path):
    ptr, got = {}, {}
    for line in run([readelf, "-rW", path]).splitlines():
        p = line.split()
        if len(p) >= 4 and re.fullmatch(r"[0-9a-f]{8,16}", p[0]):
            off, t = int(p[0], 16), p[2]
            if t == "R_AARCH64_RELATIVE":
                try:
                    ptr[off] = int(p[-1], 16)
                except ValueError:
                    pass
            elif t in ("R_AARCH64_JUMP_SLOT", "R_AARCH64_GLOB_DAT", "R_AARCH64_ABS64") and len(p) >= 5:
                got[off] = p[4].split("@")[0]
    return ptr, got


def read_dynamic(readelf, path):
    out = run([readelf, "-dW", path])
    return (re.findall(r"\(NEEDED\)\s+Shared library: \[(.+?)\]", out),
            re.findall(r"\(SONAME\)\s+Library soname: \[(.+?)\]", out))


def read_undefined(readelf, path):
    s = set()
    for line in run([readelf, "-sW", "--dyn-syms", path]).splitlines():
        p = line.split()
        if len(p) >= 8 and p[0].endswith(":") and p[6] == "UND":
            s.add(p[7].split("@")[0])
    return s


# ---------------------------------------------------------------- 3. decoder AArch64 minimal + xref
def sx(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def is_prologue(w):
    return ((w & 0xFFC003E0) == 0xA98003E0            # stp xA,xB,[sp,#-N]!
            or (w & 0xFF8003FF) == 0xD10003FF          # sub sp,sp,#N
            or ((w & 0xFFE00C00) == 0xF8000C00 and ((w >> 5) & 31) == 31 and ((w >> 12) & 0x100)))  # str xN,[sp,#-N]!


def decode(elf):
    """-> (events [(pc, jenis, target)], heur_starts [alamat]). jenis: adrp+add|adr|ldr|bl|b."""
    ev, starts = [], []
    for va, off, fsz in elf.code_segments():
        n = fsz // 4
        words = struct.unpack_from("<%dI" % n, elf.data, off)
        regs = {}
        for i, w in enumerate(words):
            pc = va + i * 4
            if (w & 0x9F000000) == 0x90000000:                      # adrp
                imm = sx((((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3), 21)
                regs[w & 31] = ((pc & ~0xFFF) + (imm << 12), i)
            elif (w & 0x9F000000) == 0x10000000:                    # adr
                imm = sx((((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3), 21)
                ev.append((pc, "adr", pc + imm))
            elif (w & 0xFF000000) == 0x91000000:                    # add xd, xn, #imm
                rn, rd = (w >> 5) & 31, w & 31
                if rn != 31 and rn in regs and i - regs[rn][1] <= 24:
                    t = regs[rn][0] + (((w >> 10) & 0xFFF) << (12 if (w >> 22) & 1 else 0))
                    ev.append((pc, "adrp+add", t))
                    regs[rd] = (t, i)
            elif (w & 0xFFC00000) in (0xF9400000, 0xB9400000):      # ldr xd/wd, [xn, #imm]
                rn, rd = (w >> 5) & 31, w & 31
                if rn != 31 and rn in regs and i - regs[rn][1] <= 24:
                    sc = 3 if (w & 0xFFC00000) == 0xF9400000 else 2
                    ev.append((pc, "ldr", regs[rn][0] + (((w >> 10) & 0xFFF) << sc)))
                regs.pop(rd, None)
            elif (w & 0xFC000000) == 0x94000000:                    # bl
                ev.append((pc, "bl", pc + sx(w & 0x3FFFFFF, 26) * 4))
            elif (w & 0xFC000000) == 0x14000000:                    # b
                ev.append((pc, "b", pc + sx(w & 0x3FFFFFF, 26) * 4))
            if is_prologue(w):
                starts.append(pc)
    return ev, sorted(set(starts))


class Analysis:
    def __init__(self, path, readelf):
        self.elf = Elf(path)
        self.path = path
        self.syms = read_symbols(readelf, path)
        self.keys = sorted(self.syms)
        self.ptr, self.got = read_relocs(readelf, path)
        self.ev, self.heur = decode(self.elf) if self.elf.machine == 183 else ([], [])
        self.plt_name = {}
        for sec in (".plt", ".plt.sec"):
            if sec in self.elf.sections:
                a, _o, sz = self.elf.sections[sec]
                for pc, k, t in self.ev:
                    if k == "ldr" and a <= pc < a + sz and t in self.got:
                        self.plt_name[pc - 4] = self.plt_name[pc - 8] = self.got[t]
        self.by_pc = collections.defaultdict(list)
        for pc, k, t in self.ev:
            self.by_pc[pc].append((k, t))

    def func_of(self, a):
        """(awal, akhir, nama, perkiraan?)"""
        i = bisect.bisect_right(self.keys, a) - 1
        if i >= 0:
            s = self.keys[i]
            sz, name = self.syms[s]
            if a < s + max(sz, 4):
                return s, s + max(sz, 4), name, False
        j = bisect.bisect_right(self.heur, a) - 1
        if j >= 0 and a - self.heur[j] <= 0x2000:
            s = self.heur[j]
            e = self.heur[j + 1] if j + 1 < len(self.heur) else s + 0x400
            nk = bisect.bisect_right(self.keys, s)
            if nk < len(self.keys):
                e = min(e, self.keys[nk])
            return s, e, "sub_%x" % s, True
        return a, a + 4, "?", True

    def name_of(self, t):
        if t in self.syms:
            return self.syms[t][1]
        if t in self.plt_name:
            return self.plt_name[t]
        return "sub_%x" % t

    def describe(self, t):
        """Penjelasan target: string, atau pointer reloc -> string, atau tabel pointer. None bila bukan apa-apa."""
        s = self.elf.cstr(t)
        if s:
            return '"%s"' % s[0] + (' (dalam "%s")' % s[1] if s[1] else "")
        if t in self.ptr:
            tbl, a = [], t
            while a in self.ptr and len(tbl) < 16:
                x = self.elf.cstr(self.ptr[a])
                tbl.append('"%s"' % x[0] if x else "0x%x" % self.ptr[a])
                a += 8
            return "ptr/tabel[%d]: %s" % (len(tbl), ", ".join(tbl))
        return None

    def notes(self, lo, hi):
        """{alamat_insn: teks} untuk semua xref string/tabel di dalam [lo,hi)."""
        out = {}
        for pc in range(lo, hi, 4):
            for k, t in self.by_pc.get(pc, ()):
                if k in ("bl", "b"):
                    if k == "bl" or t in self.syms or t in self.plt_name:
                        out.setdefault(pc, []).append("-> " + self.name_of(t))
                else:
                    d = self.describe(t)
                    if d:
                        out.setdefault(pc, []).append(d)
        return {pc: " | ".join(v) for pc, v in out.items()}

    def string_xrefs(self):
        """[(pc, teks, awal_fungsi, nama_fungsi)] untuk setiap xref ke string yang terbaca."""
        rows = []
        for pc, k, t in self.ev:
            if k in ("bl", "b"):
                continue
            s = self.elf.cstr(t)
            if s:
                fs, _fe, fn, _ap = self.func_of(pc)
                rows.append((pc, s[1] or s[0], fs, fn))
        return rows

    def callers(self, target):
        res = collections.Counter()
        for pc, k, t in self.ev:
            if k in ("bl", "b") and t == target:
                fs, _fe, fn, _ap = self.func_of(pc)
                if fs != target:
                    res[(fs, fn)] += 1
        return res

    def callees(self, fs, fe):
        res = collections.Counter()
        for pc in range(fs, fe, 4):
            for k, t in self.by_pc.get(pc, ()):
                if k == "bl" or (k == "b" and (t in self.syms or t in self.plt_name) and not (fs <= t < fe)):
                    res[self.name_of(t)] += 1
        return res


class Disasm:
    def __init__(self, objdump, path):
        self.lines, self.addrs = [], []
        if not objdump:
            return
        for ln in run([objdump, "-d", path], timeout=900).splitlines():
            m = re.match(r"^\s*([0-9a-f]+):\s", ln)
            if m:
                self.addrs.append(int(m.group(1), 16))
                self.lines.append(ln)

    def ok(self):
        return bool(self.lines)

    def slice(self, lo, hi):
        return list(zip(self.addrs[bisect.bisect_left(self.addrs, lo):bisect.bisect_left(self.addrs, hi)],
                        self.lines[bisect.bisect_left(self.addrs, lo):bisect.bisect_left(self.addrs, hi)]))


def demangle(names):
    names = list(names)
    if not names:
        return {}
    try:
        r = subprocess.run(["c++filt"], input="\n".join(names), capture_output=True, text=True, timeout=60)
        dm = r.stdout.splitlines()
        if len(dm) == len(names):
            return dict(zip(names, dm))
    except (OSError, subprocess.SubprocessError):
        pass
    return {n: n for n in names}


# ---------------------------------------------------------------- 4. analisis satu ELF
def safe(name):
    return re.sub(r"[^A-Za-z0-9_.@-]+", "_", name)[:90]


def write_func(an, dis, fs, fe, fname, outdir):
    notes = an.notes(fs, fe)
    rows = []
    if dis and dis.ok():
        for a, ln in dis.slice(fs, fe):
            rows.append(ln + (("    ; " + notes[a]) if a in notes else ""))
    else:
        o = an.elf.off(fs)
        if o is not None:
            for i, a in enumerate(range(fs, fe, 4)):
                w = struct.unpack_from("<I", an.elf.data, o + i * 4)[0]
                rows.append("  %x:\t%08x\t.word%s" % (a, w, ("    ; " + notes[a]) if a in notes else ""))
    cut = len(rows) > MAX_FUNC_LINES
    rows = rows[:MAX_FUNC_LINES]
    os.makedirs(outdir, exist_ok=True)
    p = os.path.join(outdir, "%x-%s.S" % (fs, safe(fname)))
    with open(p, "w") as f:
        f.write("# %s  [%x..%x) %d byte%s\n" % (fname, fs, fe, fe - fs, "  (DIPOTONG)" if cut else ""))
        f.write("\n".join(rows) + "\n")
    return p, len(rows)


def analyse_elf(rel, path, readelf, objdump, out, full, hitinfo):
    L = []
    try:
        an = Analysis(path, readelf)
    except (ValueError, OSError, struct.error) as e:
        return ["### `%s`\n\n(dilewati: %s)\n" % (rel, e)], {}
    needed, soname = read_dynamic(readelf, path)
    base = safe(rel)
    L.append("### `%s`  (%d byte, mesin=%d)\n" % (rel, len(an.elf.data), an.elf.machine))
    L.append("- SONAME: %s | NEEDED: %s" % (", ".join(soname) or "-", ", ".join(needed) or "-"))
    L.append("- simbol fungsi: %d | xref terdecode: %d | tanda fungsi (heuristik prolog): %d" % (len(an.syms), len(an.ev), len(an.heur)))
    L.append("- kena pindai: " + "; ".join("`%s`" % h[2][:80] for h in hitinfo["hits"][:8]))
    info = {"file": rel, "needed": needed, "soname": soname, "string_xrefs": [], "key_callers": {}}
    if an.elf.machine != 183:
        L.append("\n(bukan aarch64: xref dilewati)\n")
        return L, info
    dis = Disasm(objdump, path) if objdump else None
    L.append("- disassembler: %s\n" % ("objdump OK" if dis and dis.ok() else "TIDAK ADA (hanya xref + .word)"))

    # (a) string binder-terkait yang dirujuk kode
    rows = [r for r in an.string_xrefs() if BINDER_STR.search(r[1])]
    dm = demangle({r[3] for r in rows})
    if rows:
        L.append("**Kode yang merujuk string binder/vid/maps** (siapa yang memakai `/dev/vbinder` dst.):\n")
        L.append("| insn | fungsi | string |\n|---|---|---|")
        seen = set()
        for pc, s, fs, fn in sorted(rows):
            if (pc, s) in seen:
                continue
            seen.add((pc, s))
            L.append("| `%x` | `%s` (`%x`) | `%s` |" % (pc, dm.get(fn, fn), fs, s.replace("|", "\\|")[:100]))
            info["string_xrefs"].append({"insn": pc, "func": fn, "func_start": fs, "str": s})
        L.append("")
    else:
        L.append("(tidak ada kode yang merujuk string binder lewat adrp/add/adr/ldr di ELF ini)\n")

    # (b) fungsi kunci
    key = {s: n for s, (_z, n) in an.syms.items() if KEY_NAMES.search(n)}
    kd = demangle(key.values())
    emit = {}
    if key:
        L.append("**Fungsi kunci** (nama cocok translate/canonicalize/vbinder/dst.), pemanggil, dan panggilan keluar:\n")
        L.append("| fungsi | ukuran | dipanggil dari | memanggil |\n|---|---|---|---|")
        for s in sorted(key):
            sz = an.syms[s][0]
            cl = an.callers(s)
            ce = an.callees(s, s + max(sz, 4))
            L.append("| `%s` (`%x`) | %d | %s | %s |" % (
                kd.get(key[s], key[s]), s, sz,
                ", ".join("`%s`" % c[1] + ("x%d" % n if n > 1 else "") for c, n in cl.most_common(40)) or "-",
                ", ".join("`%s`" % c for c in list(ce)[:25]) or "-"))
            info["key_callers"][key[s]] = [c[1] for c in cl]
            emit[s] = (s + max(sz, 4), key[s])
            for (cs, cn), _n in list(cl.items())[:40]:
                ce_ = an.func_of(cs)
                emit.setdefault(cs, (ce_[1], cn))
        L.append("")
        # semua string yang dirujuk fungsi kunci (ini yang menjelaskan aturan terjemahan)
        L.append("**Semua string/tabel yang dirujuk fungsi kunci** (aturan terjemahan path ada di sini):\n")
        for s in sorted(key):
            nt = an.notes(s, s + max(an.syms[s][0], 4))
            vals = [v for v in nt.values() if not v.startswith("-> ")]
            if vals:
                L.append("- `%s`:" % kd.get(key[s], key[s]))
                for pc in sorted(nt):
                    for part in nt[pc].split(" | "):
                        if not part.startswith("-> "):
                            L.append("  - `%x` %s" % (pc, part))
        L.append("")

    # (c) fungsi yang merujuk string binder
    for pc, s, fs, fn in rows[:60]:
        f = an.func_of(pc)
        emit.setdefault(f[0], (f[1], f[2]))

    # (d) impor sistem per fungsi (terutama pustaka binder)
    if re.search(r"binder|servicemanager|hidlbase", rel):
        per = collections.defaultdict(set)
        for pc, k, t in an.ev:
            if k in ("bl", "b") and an.name_of(t) in IO_IMPORTS:
                f = an.func_of(pc)
                per[(f[0], f[1], f[2])].add(an.name_of(t))
        if per:
            dd = demangle({k[2] for k in per})
            L.append("**Fungsi yang memanggil impor sistem penting** (ioctl/open/socket/mmap/...):\n")
            L.append("| fungsi | impor |\n|---|---|")
            for (fs, fe, fn), imps in sorted(per.items())[:80]:
                L.append("| `%s` (`%x`) | %s |" % (dd.get(fn, fn)[:110], fs, ", ".join(sorted(imps))))
                if "ioctl" in imps or "socket" in imps or "open" in imps or "openat" in imps:
                    emit.setdefault(fs, (fe, fn))
            L.append("")

    # tulis disassembly fungsi terpilih
    files = []
    d_out = os.path.join(out, "disasm", base)
    for fs, (fe, fn) in sorted(emit.items())[:120]:
        files.append(write_func(an, dis, fs, fe, fn, d_out))
    if files:
        L.append("**Disassembly fungsi** (dengan komentar `; string`): folder `disasm/%s/` (%d fungsi)\n" % (base, len(files)))
    if full and dis and dis.ok():
        os.makedirs(os.path.join(out, "full"), exist_ok=True)
        with lzma.open(os.path.join(out, "full", base + ".S.xz"), "wt") as f:
            f.write("\n".join(dis.lines) + "\n")
        L.append("- disassembly penuh: `full/%s.S.xz`\n" % base)
    return L, info


# ---------------------------------------------------------------- 5. laporan
def pick(tw):
    """ELF yang dianalisis mendalam: yang kena pindai kuat + daftar wajib, maksimal 30."""
    def prio(rel):
        h = tw[rel]["hits"]
        s = 0
        if any("vbinder" in x[2] or "vhwbinder" in x[2] for x in h):
            s += 4
        if any(x[1] == "TYLOADER" for x in h):
            s += 3
        if any(x[1] == "/dev/vid" for x in h):
            s += 2
        return -s, rel
    chosen = [r for r in sorted(tw, key=prio) if tw[r]["elf"]][:30]
    return chosen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--ours")
    ap.add_argument("--out", default="out/binder")
    ap.add_argument("--objdump", default="")
    ap.add_argument("--readelf", default="readelf")
    ap.add_argument("--full", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    root = a.root
    if os.path.isdir(os.path.join(root, "rootfs", "system")):
        root = os.path.join(root, "rootfs")
    od = a.objdump if a.objdump and (os.path.isabs(a.objdump) or subprocess.run(["which", a.objdump], capture_output=True).returncode == 0) else ""

    print("memindai Twoyi:", root, flush=True)
    tw = scan_tree(root)
    ours = scan_tree(a.ours) if a.ours and os.path.isdir(a.ours) else {}

    R = ["# Binder di Twoyi: bukti dari berkas\n",
         "Hanya FAKTA (pindai byte + decode instruksi). Kesimpulan ditulis manusia. xref = heuristik adrp+add/adr/ldr dalam jendela 24 instruksi.\n",
         "## 1. Berkas Twoyi yang menyebut binder/vbinder/vid/TYLOADER (%d berkas)\n" % len(tw),
         "| berkas | jenis | istilah | di rootfs kita? |\n|---|---|---|---|"]
    for rel in sorted(tw):
        terms = sorted({h[1] for h in tw[rel]["hits"]})
        o = ours.get(rel)
        R.append("| `%s` | %s | %s | %s |" % (rel, "ELF" if tw[rel]["elf"] else "teks/data", ", ".join(terms),
                                             ("ya: " + ", ".join(sorted({h[1] for h in o["hits"]}))) if o else "tidak ada istilah ini"))
    R.append("\n## 2. String lengkap yang ditemukan (per berkas)\n")
    for rel in sorted(tw):
        if any(x in tw[rel]["hits"][i][2].encode() for i in range(len(tw[rel]["hits"])) for x in (b"vbinder", b"vhwbinder", b"/dev/vid", b"TYLOADER")):
            R.append("**`%s`**" % rel)
            for off, term, txt in tw[rel]["hits"]:
                if term in ("vbinder", "vhwbinder", "/dev/vid", "TYLOADER", "vndbinder", "binderfs"):
                    R.append("- `0x%x` `%s`" % (off, txt.replace("`", "'")[:160]))
            R.append("")
    only_tw = sorted(r for r in tw if r not in ours and any(h[1] in ("vbinder", "vhwbinder") for h in tw[r]["hits"]))
    R.append("## 3. Berkas dengan vbinder/vhwbinder yang TIDAK ada istilahnya di rootfs kita\n")
    R += ["- `%s`" % r for r in only_tw] or ["(tidak ada)"]
    R.append("")
    # berkas yang ada di Twoyi tapi tidak ada di kita (untuk lib binder tambahan)
    for lib in ("system/lib64/libvbinder.so", "system/lib64/libvhwbinder.so", "system/lib64/libbinder.so", "system/lib64/libhwbinder.so"):
        t, o = os.path.join(root, lib), os.path.join(a.ours or "/nonexistent", lib)
        R.append("- `%s`: Twoyi=%s, kita=%s" % (lib, ("%d byte" % os.path.getsize(t)) if os.path.exists(t) else "tidak ada",
                                                ("%d byte" % os.path.getsize(o)) if os.path.exists(o) else "tidak ada"))
    R.append("\n## 4. Analisis per ELF\n")

    chosen = pick(tw)
    for rel in ALWAYS:
        p = os.path.join(root, rel)
        if rel not in chosen and os.path.isfile(p) and not os.path.islink(p):
            chosen.append(rel)
            tw.setdefault(rel, {"elf": True, "size": os.path.getsize(p), "hits": [(0, "-", "(daftar wajib)")]})
    infos = []
    for rel in chosen:
        print("bongkar", rel, flush=True)
        lines, info = analyse_elf(rel, os.path.join(root, rel), a.readelf, od, a.out, a.full, tw[rel])
        R += lines
        infos.append(info)
    with open(os.path.join(a.out, "BINDER-REPORT.md"), "w") as f:
        f.write("\n".join(R) + "\n")
    with open(os.path.join(a.out, "binder-refs.json"), "w") as f:
        json.dump({"twoyi_hits": {k: v["hits"][:20] for k, v in tw.items()}, "ours_hits": {k: v["hits"][:20] for k, v in ours.items()},
                   "elf": infos}, f, indent=1)
    print("selesai ->", os.path.join(a.out, "BINDER-REPORT.md"))


if __name__ == "__main__":
    main()
