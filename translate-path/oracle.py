#!/usr/bin/env python3
"""Oracle: menjalankan translate_path / is_need_translate ASLI dari libc.so Twoyi (aarch64)
di emulator Unicorn, sebagai "kunci jawaban" untuk membandingkan implementasi kita.

Yang dijalankan adalah kode mesin asli. Yang di-emulasi (hook) hanya hal di luar fungsi:
fungsi string libc (strlen, strcmp, ...), readlinkat/getcwd mentah (diganti filesystem palsu).
"""
import struct, sys
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UcError
from unicorn.arm64_const import *

BASE   = 0x10000000
STACK  = 0x7f000000; STACK_SZ = 0x100000
SCR    = 0x20000000; SCR_SZ   = 0x10000      # string/buffer scratch
TLS    = 0x30000000
SENT   = 0x0f000000                          # alamat kembali palsu
ROOTFS = "/data/data/io.twoyi/rootfs"
AT_FDCWD = -100

# alamat PLT yang terlihat di disassembly -> nama (dipakai untuk memastikan peta PLT benar)
PLT_ASSERT = {0x18db0:"strlen", 0x18e00:"strncmp", 0x18e40:"strstr", 0x18de0:"__stack_chk_fail",
              0x19140:"getpid", 0x19590:"memset", 0x18f90:"strcmp", 0x1a6a0:"strnlen",
              0x1aa00:"__strcat_chk", 0x1a080:"__strncpy_chk", 0x196e0:"__strcpy_chk", 0x18ec0:"__errno"}

class FakeFS:
    """Filesystem palsu pada sisi HOST (path sudah berawalan rootfs). Entri: 'dir' | 'file' | ('link', target)."""
    def __init__(self, entries=None, cwd=None, fds=None, pid=1234):
        self.e = {}; self.cwd = cwd or ROOTFS; self.fds = fds or {}; self.pid = pid
        for p, v in (entries or {}).items(): self.add(p, v)
    def add(self, path, v):
        self.e[path] = v
        parts = path.strip("/").split("/")
        for i in range(1, len(parts)): self.e.setdefault("/" + "/".join(parts[:i]), "dir")
    def readlink(self, path):
        v = self.e.get(path)
        if v is None: return -2                    # ENOENT
        if isinstance(v, tuple) and v[0] == "link": return v[1]
        return -22                                 # EINVAL: ada tapi bukan symlink

class Oracle:
    def __init__(self, libc_path, fs=None):
        self.fs = fs or FakeFS()
        f = open(libc_path, "rb"); self.elf = ELFFile(f)
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self._load(); self._symbols(); self._plt()
        uc = self.uc
        uc.mem_map(STACK, STACK_SZ); uc.mem_map(SCR, SCR_SZ); uc.mem_map(TLS, 0x1000); uc.mem_map(SENT, 0x1000)
        uc.mem_write(TLS + 40, struct.pack("<Q", 0x1122334455667788))   # canary
        uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1, 0x300000)                  # aktifkan SIMD/FP
        self.calls = 0
        self.hooked = {}                                                # alamat -> pemroses
        for a, n in self.plt_names.items(): self.hooked[a] = getattr(self, "h_" + n, None) or self._missing(n)
        for sym, h in (("fxxk_readlinkat", self.h_readlinkat), ("real__getcwd", self.h_getcwd),
                       ("_ZL8snprintfPcU17pass_object_size1mPKcz", self.h_snprintf)):
            for a in self.symall[sym]: self.hooked[a] = h
        self.trace = []
        self.pending = None
        uc.hook_add(UC_HOOK_CODE, self._code_hook)

    # ---------- pemuatan ----------
    def _load(self):
        for seg in self.elf.iter_segments():
            if seg["p_type"] != "PT_LOAD": continue
            va = BASE + (seg["p_vaddr"] & ~0xfff); end = BASE + ((seg["p_vaddr"] + seg["p_memsz"] + 0xfff) & ~0xfff)
            try: self.uc.mem_map(va, end - va)
            except UcError: pass
            self.uc.mem_write(BASE + seg["p_vaddr"], seg.data())
        for secname in (".rela.dyn",):
            sec = self.elf.get_section_by_name(secname)
            if not sec: continue
            for r in sec.iter_relocations():
                if r["r_info_type"] == 1027:                              # R_AARCH64_RELATIVE
                    self.uc.mem_write(BASE + r["r_offset"], struct.pack("<Q", BASE + r["r_addend"]))
    def _symbols(self):
        self.sym = {}; self.symall = {}
        for secname in (".symtab", ".dynsym"):
            sec = self.elf.get_section_by_name(secname)
            if not sec: continue
            for s in sec.iter_symbols():
                if s.name and s["st_value"]:
                    self.sym.setdefault(s.name, BASE + s["st_value"])
                    self.symall.setdefault(s.name, set()).add(BASE + s["st_value"])
        need = ["_Z14translate_pathPciPKcb", "_Z17is_need_translatePKc", "fxxk_readlinkat", "real__getcwd",
                "_ZL8snprintfPcU17pass_object_size1mPKcz", "_Z13compare_pathsPKcS0_"]
        miss = [n for n in need if n not in self.sym]
        if miss: raise SystemExit("simbol tidak ada di libc.so: %s (libc ini tidak sama dengan yang dianalisis?)" % miss)
    def _plt(self):
        plt = self.elf.get_section_by_name(".plt"); rela = self.elf.get_section_by_name(".rela.plt")
        dynsym = self.elf.get_section_by_name(".dynsym")
        self.plt_names = {}
        for i, r in enumerate(rela.iter_relocations()):
            name = dynsym.get_symbol(r["r_info_sym"]).name
            self.plt_names[BASE + plt["sh_addr"] + 32 + 16 * i] = name
        for a, n in PLT_ASSERT.items():
            got = self.plt_names.get(BASE + a)
            if got != n: raise SystemExit("peta PLT salah di 0x%x: harusnya %s, dapat %s" % (a, n, got))

    # ---------- eksekusi ----------
    def _code_hook(self, uc, addr, size, ud):
        if addr in self.hooked:
            self.pending = addr; uc.emu_stop()
    def _run(self, func, args):
        uc = self.uc
        for i, a in enumerate(args): uc.reg_write(UC_ARM64_REG_X0 + i, a & 0xffffffffffffffff)
        sp = STACK + STACK_SZ - 0x1000
        uc.reg_write(UC_ARM64_REG_SP, sp); uc.reg_write(UC_ARM64_REG_X30, SENT)
        pc = func
        for _ in range(100000):
            self.pending = None
            uc.emu_start(pc, SENT)
            if self.pending is None: break                                 # sampai SENT
            h = self.hooked[self.pending]
            ret = h(*[uc.reg_read(UC_ARM64_REG_X0 + i) for i in range(6)])
            uc.reg_write(UC_ARM64_REG_X0, (ret or 0) & 0xffffffffffffffff)
            pc = uc.reg_read(UC_ARM64_REG_X30); self.calls += 1
        else: raise RuntimeError("terlalu banyak hook")
        return uc.reg_read(UC_ARM64_REG_X0)

    # ---------- helper memori ----------
    def cstr(self, a, mx=4096):
        out = bytearray()
        while len(out) < mx:
            b = self.uc.mem_read(a + len(out), 1)[0]
            if b == 0: break
            out.append(b)
        return bytes(out)
    def put(self, a, b): self.uc.mem_write(a, b)
    def _missing(self, n):
        def h(*a): raise RuntimeError("hook belum ada untuk fungsi: " + n)
        return h

    # ---------- hook fungsi libc ----------
    def h_strlen(self, s, *_): return len(self.cstr(s))
    def h_strnlen(self, s, n, *_): return min(len(self.cstr(s, n)), n)
    def h_strcmp(self, a, b, *_):
        x, y = self.cstr(a), self.cstr(b); return (x > y) - (x < y)
    def h_strncmp(self, a, b, n, *_):
        x, y = self.cstr(a, n)[:n], self.cstr(b, n)[:n]; return (x > y) - (x < y)
    def h_strstr(self, h, n, *_):
        i = self.cstr(h).find(self.cstr(n)); return 0 if i < 0 else h + i
    def h___strcat_chk(self, d, s, n, *_):
        cur = self.cstr(d); self.put(d + len(cur), self.cstr(s) + b"\0"); return d
    def h___strcpy_chk(self, d, s, n, *_): self.put(d, self.cstr(s) + b"\0"); return d
    def h___strncpy_chk(self, d, s, n, *_):
        b = self.cstr(s, n)[:n]; self.put(d, b + b"\0" * (n - len(b))); return d
    def h_memset(self, d, c, n, *_): self.put(d, bytes([c & 0xff]) * n); return d
    def h_getpid(self, *_): return self.fs.pid
    def h___errno(self, *_): return SCR + SCR_SZ - 8
    def h___stack_chk_fail(self, *_): raise RuntimeError("stack canary rusak")
    def h_snprintf(self, buf, size, bos, fmt, a, b, *_):
        f = self.cstr(fmt).decode()
        s = f.replace("%d", "{}").format(a & 0xffffffff, b & 0xffffffff) if f == "/proc/%d/fd/%d" else None
        if s is None: raise RuntimeError("snprintf format tak didukung: " + f)
        self.put(buf, s.encode()[:size - 1] + b"\0"); return len(s)
    def h_readlinkat(self, dirfd, path, buf, n, *_):
        p = self.cstr(path).decode(); self.trace.append(p)
        if p.startswith("/proc/%d/fd/" % self.fs.pid):
            fd = int(p.rsplit("/", 1)[1]); t = self.fs.fds.get(fd)
            if t is None: return (-9) & 0xffffffffffffffff              # EBADF
        else:
            t = self.fs.readlink(p)
            if isinstance(t, int): return t & 0xffffffffffffffff
        b = t.encode()[:n]; self.put(buf, b); return len(b)           # readlink: tanpa NUL
    def h_getcwd(self, buf, n, *_):
        b = self.fs.cwd.encode() + b"\0"; self.put(buf, b); return len(b)

    # ---------- API ----------
    def compare_paths(self, a, b):
        self.put(SCR, a.encode() + b"\0"); self.put(SCR + 0x1000, b.encode() + b"\0")
        return self._run(self.sym["_Z13compare_pathsPKcS0_"], [SCR, SCR + 0x1000]) & 0xff
    def is_need_translate(self, path):
        self.put(SCR, path.encode() + b"\0")
        return self._run(self.sym["_Z17is_need_translatePKc"], [SCR]) & 0xff
    def translate_path(self, path, dirfd=AT_FDCWD, follow=False, outsz=0x240):
        out = SCR + 0x2000; inp = SCR + 0x1000
        self.put(out, b"\xAA" * outsz); self.put(inp, path.encode() + b"\0")
        r = self._run(self.sym["_Z14translate_pathPciPKcb"], [out, dirfd, inp, 1 if follow else 0])
        r = struct.unpack("<i", struct.pack("<I", r & 0xffffffff))[0]
        return r, (self.cstr(out, outsz).decode(errors="replace") if r == 0 else None)

if __name__ == "__main__":
    o = Oracle(sys.argv[1])
    for p in sys.argv[2:]: print(p, "->", o.is_need_translate(p), o.translate_path(p))
