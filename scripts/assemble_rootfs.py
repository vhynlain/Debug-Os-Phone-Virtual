#!/usr/bin/env python3
"""Rakit paket rootfs (.tar.gz + .json) = system/vendor image resmi Google + biner mesin Twoyi (donor).

Kenapa: image Google mentah tidak bisa jalan di Virtual-Phone. init/libc/linker/binder-nya stok, bukan versi
bertanda TYLOADER yang membuat guest jalan tanpa root dan memakai binder virtual (vbinder). Skrip ini menimpa
HANYA biner yang terbukti terkait, sisanya tetap dari Google. Daftar timpaan dihitung dari isi donor, bukan
ditulis tangan, dan dicatat lengkap supaya iterasi berikutnya tahu apa yang diganti.

Lima kelompok timpaan:
  marker : berkas donor yang memuat TYLOADER / io.twoyi / vbinder / vhwbinder (init, linker64, libc, adbd, mdnsd,
           charger, su, libbinder, libhwbinder, libvbinder, libvhwbinder, servicemanager, *_servicemanager, egl klien)
  gfx    : klien grafis guest (egl, gralloc, *_enc, libOpenglSystemCommon). Harus cocok dengan libOpenglRender di APK.
  dep    : pustaka yang DIBUTUHKAN biner marker/gfx (DT_NEEDED, transitif) dan ada di donor. Tanpa ini biner Twoyi
           bertemu pustaka Google yang kurang simbol (mis. hwservicemanager butuh setRequestingSid di libhidlbase).
  rc     : system/etc/init/*.rc milik donor (hanya bila --boot twoyi). Twoyi mengubah rc netd/vold menjadi
           'class svc', lmkd/gatekeeperd 'disabled', dst. rc Google yang tertinggal membuat netd/vold dimulai
           sebagai 'class main' lalu mati signal 1 berulang (terlihat di boot log 21 Des 2026).
  policy : system/etc/seccomp_policy/* milik donor (mediaextractor.policy donor menambah syscall yang dipakai libc Twoyi).
  boot   : berkas tingkat atas (init*.rc, ueventd*.rc, default.prop, sepolicy, *_contexts, rom.ini) dan sbin/.
           Dimatikan dengan --boot google.

Selain timpaan, libandroid_runtime.so Google DITAMBAL 4 byte (patch_zygote_seccomp.py) supaya zygote tidak memasang
filter seccomp. Gagal menambal = skrip berhenti dengan kode 6 (paket tidak boleh dipakai).

Keluaran di --dist:
  <nama>.tar.gz   paket (format yang diterima RomPack.gate di app)
  <nama>.json     manifest (api, abi, bits, sha256, has_init, complete, ...)
  <nama>-OVERLAY.tsv  setiap berkas yang ditimpa/ditambah + sha256 lama dan baru
  <nama>-CHECK.txt    cek hasil rakitan: ro.zygote, dan simbol yang tak terpenuhi untuk biner kunci (meniru linker)
  <nama>-DIFF.tsv     berkas yang ada di kedua sisi, isinya beda, TIDAK ditimpa (bahan tebakan iterasi berikutnya)

Pemakaian:
  assemble_rootfs.py --api 27 --abi arm64-v8a --donor twoyi/rootfs/rootfs --catalog catalog/catalog.json
  assemble_rootfs.py --base-dir work/rootfs ...   (pakai pohon base yang sudah dibongkar, lewati unduhan)

CATATAN JUJUR: belum pernah dijalankan pada image Google dan rootfs Twoyi asli. Belum ada bukti hasilnya booting.
"""
import argparse, fnmatch, hashlib, json, os, re, shlex, shutil, stat, struct, subprocess, sys, zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import patch_zygote_seccomp as psz  # noqa: E402
import patch_zygote_fd as pfd  # noqa: E402
import rom_pack as rp  # noqa: E402  (pakai ulang: unduh, sparse, GPT, ext4, ramdisk, hitung arsip)

MARKERS = (b"TYLOADER", b"io.twoyi", b"vbinder", b"vhwbinder")
SKIP_EXT = (".apk", ".jar", ".odex", ".oat", ".vdex", ".art", ".dex", ".png", ".ogg", ".mp3", ".ttf", ".otf")
MAX_SCAN = 64 << 20
EXCLUDE_TOP = ("data/", "dev/", "proc/", "sys/", "sdcard/", "cache/", "mnt/", "storage/", "lost+found/")
GFX_GLOBS = (
    "system/vendor/lib*/egl/*", "vendor/lib*/egl/*",
    "*/hw/gralloc.*", "*/hw/hwcomposer.twoyi.so", "*/libOpenglSystemCommon.so", "*/lib_renderControl_enc.so",
    "*/libGLESv1_enc.so", "*/libGLESv2_enc.so", "*/libandroidemu.so", "*/libvulkan_enc.so",
)


RC_GLOB = "system/etc/init/*"
# seccomp_policy donor: libc Twoyi memakai syscall tambahan (memfd_create, sendto, ...) yang diblok policy Google
# -> mediaextractor mati. Terbukti di -STRINGS-DIFF: donor menambah "# for twoyi" + 6 syscall.
POLICY_GLOB = "system/etc/seccomp_policy/*"
ZYGOTE_LIB = "system/lib64/libandroid_runtime.so"
# Berkas yang dilaporkan beda string/isinya (-STRINGS-DIFF.txt), dibaca SEBELUM ditimpa. Bahan tebakan iterasi berikutnya.
INTEREST = (
    "system/lib64/libandroid_runtime.so", "system/lib64/libprocessgroup.so", "system/lib64/libhardware_legacy.so",
    "system/lib64/libpower.so", "system/lib64/libmemtrack.so",
    "system/lib64/libsurfaceflinger.so", "system/lib64/libhwui.so", "system/lib64/libui.so", "system/lib64/libgui.so",
    "system/lib64/libEGL.so", "system/lib64/libart.so", "system/lib64/libinputflinger.so",
    "system/etc/ld.config.txt", "system/etc/seccomp_policy/mediaextractor.policy", "system/build.prop",
)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def kind_of(path):
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        return "link"
    if stat.S_ISREG(st.st_mode):
        return "file"
    return None  # folder, soket, node perangkat: tidak ditimpa


def walk_donor(donor):
    """[(rel, 'file'|'link')] semua berkas dan symlink di donor (symlink ke folder dihitung link, tidak diikuti)."""
    out = []
    for d, dirs, files in os.walk(donor, followlinks=False):
        rd = os.path.relpath(d, donor)
        rd = "" if rd == "." else rd
        names = list(files) + [x for x in dirs if os.path.islink(os.path.join(d, x))]
        for n in names:
            rel = os.path.join(rd, n) if rd else n
            k = kind_of(os.path.join(donor, rel))
            if k:
                out.append((rel.replace(os.sep, "/"), k))
    out.sort()
    return out


def scan_markers(donor, entries):
    hits = []
    for rel, k in entries:
        if k != "file" or rel.lower().endswith(SKIP_EXT):
            continue
        p = os.path.join(donor, rel)
        try:
            size = os.path.getsize(p)
            if size == 0 or size > MAX_SCAN:
                continue
            os.chmod(p, os.stat(p).st_mode | 0o400)
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if any(m in data for m in MARKERS):
            hits.append(rel)
    return hits


def classify(donor, entries, boot):
    """{rel: kelompok}. Urutan prioritas: marker, gfx, rc, policy, boot."""
    plan = {}
    marker =set(scan_markers(donor, [e for e in entries if not e[0].startswith(EXCLUDE_TOP)]))
    for rel, k in entries:
        if rel.startswith(EXCLUDE_TOP):
            continue
        if rel in marker:
            plan[rel] = "marker"
        elif any(fnmatch.fnmatch(rel, g) for g in GFX_GLOBS):
            plan[rel] = "gfx"
        elif boot == "twoyi" and fnmatch.fnmatch(rel, RC_GLOB):
            plan[rel] = "rc"
        elif boot == "twoyi" and fnmatch.fnmatch(rel, POLICY_GLOB):
            plan[rel] = "policy"
        elif boot == "twoyi" and ("/" not in rel or rel.startswith("sbin/")):
            plan[rel] = "boot"
    return plan


LIB_DIRS = ("system/lib64", "system/vendor/lib64", "vendor/lib64", "system/lib64/vndk-sp", "system/lib64/vndk")
KEY_BINS = ("system/bin/hwservicemanager", "system/bin/servicemanager", "system/bin/surfaceflinger",
            "system/bin/app_process64", "system/bin/vold", "system/bin/netd",
            "system/vendor/bin/vndservicemanager", "vendor/bin/vndservicemanager")


def elf_needed(path):
    """DT_NEEDED dari ELF64 little-endian. [] bila bukan ELF64."""
    try:
        with open(path, "rb") as f:
            h = f.read(64)
            if h[:4] != b"\x7fELF" or h[4] != 2 or h[5] != 1:
                return []
            phoff = struct.unpack_from("<Q", h, 32)[0]
            phentsize, phnum = struct.unpack_from("<HH", h, 54)
            f.seek(phoff)
            ph = f.read(phentsize * phnum)
            loads, dyn = [], None
            for i in range(phnum):
                p_type, _fl, p_off, p_va, _pa, p_fsz, _ms, _al = struct.unpack_from("<IIQQQQQQ", ph, i * phentsize)
                if p_type == 1:
                    loads.append((p_va, p_off, p_fsz))
                elif p_type == 2:
                    dyn = (p_off, p_fsz)
            if not dyn:
                return []
            f.seek(dyn[0])
            d = f.read(dyn[1])
            needed, strtab = [], None
            for i in range(0, len(d) - 15, 16):
                tag, val = struct.unpack_from("<qQ", d, i)
                if tag == 0:
                    break
                if tag == 1:
                    needed.append(val)
                elif tag == 5:
                    strtab = val
            if strtab is None:
                return []
            off = None
            for va, po, fsz in loads:
                if va <= strtab < va + fsz:
                    off = strtab - va + po
                    break
            if off is None:
                return []
            out = []
            for n in needed:
                f.seek(off + n)
                out.append(f.read(256).split(b"\0", 1)[0].decode("ascii", "replace"))
            return out
    except (OSError, struct.error):
        return []


def elf_syms(path):
    """(simbol terdefinisi, simbol GLOBAL tak terdefinisi) dari .dynsym ELF64. Kosong bila gagal."""
    try:
        with open(path, "rb") as f:
            h = f.read(64)
            if h[:4] != b"\x7fELF" or h[4] != 2 or h[5] != 1:
                return set(), set()
            shoff = struct.unpack_from("<Q", h, 40)[0]
            shentsize, shnum = struct.unpack_from("<HH", h, 58)
            if not shoff or not shnum:
                return set(), set()
            f.seek(shoff)
            sh = f.read(shentsize * shnum)
            secs = [struct.unpack_from("<IIQQQQIIQQ", sh, i * shentsize) for i in range(shnum)]
            for sec in secs:
                if sec[1] == 11:  # SHT_DYNSYM
                    link = secs[sec[6]]
                    f.seek(link[4])
                    strs = f.read(link[5])
                    f.seek(sec[4])
                    raw = f.read(sec[5])
                    defined, undef = set(), set()
                    for i in range(0, len(raw) - 23, 24):
                        name, info, _o, shndx = struct.unpack_from("<IBBH", raw, i)
                        if name == 0:
                            continue
                        nm = strs[name:strs.find(b"\0", name)].decode("ascii", "replace")
                        if shndx != 0:
                            defined.add(nm)
                        elif (info >> 4) == 1:
                            undef.add(nm)
                    return defined, undef
    except (OSError, struct.error):
        pass
    return set(), set()


def add_deps(donor, files, plan):
    """Tambah ke rencana semua pustaka yang dibutuhkan (transitif) biner marker/gfx, bila ada di donor."""
    queue = [r for r, g in plan.items() if g in ("marker", "gfx")]
    seen = set(queue)
    added = 0
    while queue:
        rel = queue.pop()
        d = os.path.dirname(rel)
        for n in elf_needed(os.path.join(donor, rel)):
            for cand in [f"{d}/{n}" if d else n] + [f"{x}/{n}" for x in LIB_DIRS]:
                if cand in files:
                    if cand not in seen:
                        seen.add(cand)
                        queue.append(cand)
                        if cand not in plan:
                            plan[cand] = "dep"
                            added += 1
                    break
    return added


def resolve_parent(root, rel):
    """Folder induk NYATA untuk rel, gaya chroot: symlink folder (mis. system/vendor -> /vendor) diikuti DI DALAM root.
    Wajib: path absolut seperti /vendor tidak boleh lepas ke sistem runner."""
    parts = [x for x in rel.split("/")]
    todo = parts[:-1]
    cur, hops = [], 0
    while todo:
        c = todo.pop(0)
        if c in ("", "."):
            continue
        if c == "..":
            if cur:
                cur.pop()
            continue
        p = os.path.join(root, *cur, c)
        if os.path.islink(p):
            hops += 1
            if hops > 20:
                raise RuntimeError(f"symlink berantai terlalu dalam: {rel}")
            t = os.readlink(p)
            if t.startswith("/"):
                cur = []
            todo = [x for x in t.split("/") if x] + todo
            continue
        cur.append(c)
    return os.path.join(root, *cur)


def resolve_full(root, rel):
    """Path nyata berkas rel di dalam root (symlink diikuti gaya chroot, juga komponen terakhir) atau None."""
    for _ in range(20):
        parent = resolve_parent(root, rel)
        p = os.path.join(parent, rel.split("/")[-1])
        if not os.path.lexists(p):
            return None
        if not os.path.islink(p):
            return p if os.path.isfile(p) else None
        t = os.readlink(p)
        if t.startswith("/"):
            rel = t.lstrip("/")
        else:
            rel = os.path.normpath(os.path.join(os.path.relpath(parent, root), t)).replace(os.sep, "/")
    return None


def symcheck(base, binrel, lines):
    """Tiru linker: simbol GLOBAL tak terdefinisi pada biner + pustaka dependensinya yang tidak diekspor siapa pun."""
    queue, seen, exports, undef = [binrel], {binrel}, set(), set()
    while queue:
        rel = queue.pop()
        p = resolve_full(base, rel)
        if not p:
            lines.append(f"  HILANG {rel}")
            continue
        dsym, usym = elf_syms(p)
        exports |= dsym
        undef |= usym
        d = os.path.dirname(rel)
        for n in elf_needed(p):
            for cand in [f"{d}/{n}" if d else n] + [f"{x}/{n}" for x in LIB_DIRS]:
                if resolve_full(base, cand):
                    if cand not in seen:
                        seen.add(cand)
                        queue.append(cand)
                    break
            else:
                lines.append(f"  TAK-DITEMUKAN {n} (dibutuhkan {rel})")
    return sorted(undef - exports)


def fix_props(base, boot):
    """Samakan properti dengan donor. Kembalikan daftar perubahan."""
    done = []
    if boot == "twoyi":
        # init 8.1 membaca /system/etc/prop.default LEBIH DULU; kalau ada, /default.prop donor diabaikan.
        pd = os.path.join(resolve_parent(base, "system/etc/prop.default"), "prop.default")
        dp = os.path.join(base, "default.prop")
        if os.path.lexists(pd) and os.path.isfile(dp) and not os.path.islink(dp):
            os.remove(pd)
            done.append("hapus system/etc/prop.default")
    bp = os.path.join(resolve_parent(base, "system/build.prop"), "build.prop")
    if os.path.isfile(bp) and resolve_full(base, "system/vendor/lib64/hw/hwcomposer.twoyi.so"):
        os.chmod(bp, os.stat(bp).st_mode | 0o600)
        with open(bp, "rb") as f:
            lines = [x for x in f.read().splitlines() if not x.startswith(b"ro.hardware.hwcomposer=")]
        with open(bp, "wb") as f:
            f.write(b"\n".join(lines + [b"ro.hardware.hwcomposer=twoyi"]) + b"\n")
        done.append("set ro.hardware.hwcomposer=twoyi")
    return done


def use_donor_vendor(base, donor, entries, plan):
    """Vendor Google (untuk emulator) dikosongkan, diganti seluruh system/vendor donor."""
    src = os.path.join(donor, "system/vendor")
    if not os.path.isdir(src) or os.path.islink(src):
        return 0
    dst = resolve_parent(base, "system/vendor/_")  # ikut symlink system/vendor -> /vendor
    if os.path.realpath(dst) == os.path.realpath(base):
        raise SystemExit("vendor base menunjuk ke akar rootfs, batal")
    if os.path.isdir(dst):
        for d, _dirs, _files in os.walk(dst):
            os.chmod(d, os.stat(d).st_mode | 0o700)
        shutil.rmtree(dst)
    os.makedirs(dst)
    n = 0
    for rel, _k in entries:
        if rel.startswith("system/vendor/"):
            plan[rel] = "vendor"
            n += 1
    plan.pop("vendor", None)  # symlink /vendor donor: tata letak base yang dipakai
    return n


def match_donor_selinux(base, donor):
    """Buang berkas system/etc/selinux yang tidak ada di donor.

    Kalau plat_*_contexts Google tertinggal, libselinux memakai tata letak terpisah dan mencari
    nonplat_* di /vendor (tidak ada di vendor donor), lalu servicemanager abort.
    """
    d = os.path.join(resolve_parent(base, "system/etc/selinux/_"))
    if not os.path.isdir(d) or not os.path.isfile(os.path.join(donor, "plat_service_contexts")):
        return []
    os.chmod(d, os.stat(d).st_mode | 0o700)
    gone = []
    for n in sorted(os.listdir(d)):
        p = os.path.join(d, n)
        if not os.path.isdir(p) and not os.path.lexists(os.path.join(donor, "system/etc/selinux", n)):
            os.remove(p)
            gone.append(n)
    return gone


def check_tree(base, out_path):
    lines, warn = [], 0
    dp = os.path.join(base, "default.prop")
    for first in ("system/etc/prop.default", "prop.default"):  # urutan baca init
        p = resolve_full(base, first)
        if p:
            dp = p
            break
    lines.append(f"properti boot dibaca dari: /{os.path.relpath(dp, base)}")
    zy = None
    if os.path.isfile(dp):
        for ln in open(dp, errors="replace"):
            if ln.startswith("ro.zygote="):
                zy = ln.strip().split("=", 1)[1]
    lines.append(f"ro.zygote={zy!r}")
    if not zy:
        lines.append("  PERINGATAN: ro.zygote tidak ada. init tidak akan menemukan zygote.")
        warn += 1
    elif not os.path.exists(os.path.join(base, f"init.{zy}.rc")):
        lines.append(f"  PERINGATAN: /init.{zy}.rc tidak ada")
        warn += 1
    for k in ("file", "service", "hwservice", "property"):
        split = resolve_full(base, f"system/etc/selinux/plat_{k}_contexts")
        if split and not resolve_full(base, f"vendor/etc/selinux/nonplat_{k}_contexts"):
            lines.append(f"  PERINGATAN: plat_{k}_contexts ada di /system tanpa pasangan nonplat di /vendor")
            warn += 1
    for b in KEY_BINS:
        if not resolve_full(base, b):
            continue
        lines.append(f"[{b}]")
        miss = symcheck(base, b, lines)
        if miss:
            warn += 1
            lines.append(f"  SIMBOL TAK TERPENUHI ({len(miss)}), contoh: " + ", ".join(miss[:12]))
        else:
            lines.append("  ok: semua simbol terpenuhi (perkiraan)")
    lines.append(f"RINGKASAN: {warn} peringatan")
    open(out_path, "w").write("\n".join(lines) + "\n")
    print("## cek:", f"{warn} peringatan, lihat -CHECK.txt")
    for ln in lines:
        if "PERINGATAN" in ln or "SIMBOL" in ln or "HILANG" in ln or "TAK-DITEMUKAN" in ln:
            print(ln)
    return warn


def put(src, dst):
    """Salin berkas/symlink src ke dst. Mengembalikan 'ok' atau alasan lewat."""
    parent = os.path.dirname(dst)
    os.makedirs(parent, exist_ok=True)
    os.chmod(parent, os.stat(parent).st_mode | 0o300)
    if os.path.lexists(dst):
        if os.path.isdir(dst) and not os.path.islink(dst):
            return "konflik: tujuan adalah folder"
        os.remove(dst)
    if os.path.islink(src):
        os.symlink(os.readlink(src), dst)
    else:
        os.chmod(src, os.stat(src).st_mode | 0o400)
        shutil.copyfile(src, dst)
        shutil.copymode(src, dst)
    return "ok"


def apply_overlay(base, donor, plan, log):
    rows = []
    for rel in sorted(plan):
        src = os.path.join(donor, rel)
        dst = os.path.join(resolve_parent(base, rel), rel.split("/")[-1])
        dst_rel = os.path.relpath(dst, base)
        old = "-"
        existed = os.path.lexists(dst)
        if existed and os.path.isfile(dst) and not os.path.islink(dst):
            try:
                os.chmod(dst, os.stat(dst).st_mode | 0o400)
                old = sha256(dst)
            except OSError:
                old = "tak-terbaca"
        res = put(src, dst)
        new = sha256(dst) if res == "ok" and os.path.isfile(dst) and not os.path.islink(dst) else "-"
        action = ("ditimpa" if existed else "ditambah") if res == "ok" else res
        if old != "-" and old == new:
            action = "sama"
        rows.append((plan[rel], rel, dst_rel, action, old, new))
    return rows


def _strings(path, minlen=6):
    try:
        data = open(path, "rb").read()
    except OSError:
        return None
    return set(m.group().decode("ascii", "replace") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data))


def strings_diff(base, donor, rels, out_path, per_file=150):
    """Untuk tiap berkas di rels yang ada di kedua sisi: string yang hanya ada di base (-) atau donor (+).
    Dijalankan SEBELUM overlay supaya base masih asli."""
    lines = []
    for rel in rels:
        b = os.path.join(resolve_parent(base, rel), rel.split("/")[-1])
        d = os.path.join(donor, rel)
        if not (os.path.isfile(b) and os.path.isfile(d)):
            lines.append(f"=== {rel}: tidak ada di salah satu sisi (base={os.path.isfile(b)} donor={os.path.isfile(d)})")
            continue
        os.chmod(b, os.stat(b).st_mode | 0o400)
        os.chmod(d, os.stat(d).st_mode | 0o400)
        sb, sd = _strings(b), _strings(d)
        if sb is None or sd is None:
            continue
        only_b, only_d = sorted(sb - sd), sorted(sd - sb)
        lines.append(f"=== {rel}  base={os.path.getsize(b)}B donor={os.path.getsize(d)}B  hanya-base={len(only_b)} hanya-donor={len(only_d)}")
        for tag, items in (("-", only_b), ("+", only_d)):
            for x in items[:per_file]:
                lines.append(f"{tag} {x[:200]}")
            if len(items) > per_file:
                lines.append(f"{tag} ... {len(items) - per_file} lagi")
    open(out_path, "w").write("\n".join(lines) + "\n")
    return len([x for x in lines if x.startswith("===")])


def diff_untouched(base, donor, entries, plan, limit=4000):
    """Berkas di system/ dan vendor/ yang ada di kedua sisi, beda isi, dan tidak ditimpa."""
    rows = []
    for rel, k in entries:
        if k != "file" or rel in plan or not rel.startswith(("system/", "vendor/")):
            continue
        dst = os.path.join(resolve_parent(base, rel), rel.split("/")[-1])
        if not os.path.isfile(dst) or os.path.islink(dst):
            continue
        src = os.path.join(donor, rel)
        try:
            if os.path.getsize(src) == os.path.getsize(dst):
                os.chmod(src, os.stat(src).st_mode | 0o400)
                os.chmod(dst, os.stat(dst).st_mode | 0o400)
                if sha256(src) == sha256(dst):
                    continue
            rows.append((rel, os.path.getsize(dst), os.path.getsize(src)))
        except OSError:
            continue
        if len(rows) >= limit:
            break
    return rows


def build_base(api, abi, work, catalog):
    cat = json.load(open(catalog))["images"]
    m = rp.pick_image(cat, api, abi)
    if not m:
        raise SystemExit(f"Tidak ada image resmi Google untuk API {api} {abi}")
    img = m[0]
    print(f"## base: {img['tag']} {img['size'] // 2**20} MB\n   {img['url']}")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    zpath = os.path.join(work, "img.zip")
    rp.download(img["url"], zpath)
    got = rp.sha1(zpath)
    if got != img["sha1"]:
        raise SystemExit(f"SHA1 tidak cocok: katalog {img['sha1']} vs unduhan {got}")
    zdir = os.path.join(work, "zip")
    zipfile.ZipFile(zpath).extractall(zdir)
    os.remove(zpath)
    rootfs = os.path.join(work, "rootfs")
    os.makedirs(rootfs)
    rep = rp.unpack_images(zdir, rootfs)
    shutil.rmtree(zdir, ignore_errors=True)
    if not any(p["name"] == "system" for p in rep["partitions"]):
        raise SystemExit(f"GAGAL: partisi system tidak terbongkar: {rep['skipped']}")
    return rootfs, img, rep


def pack_gz(rootfs, out):
    """tar GNU + gzip. Pakai sudo bila ada supaya berkas bermode 000 ikut. Gagal KERAS bila ada yang tak terbaca."""
    cmd = (f"set -o pipefail; {rp._tar_prefix()} --format=gnu --owner=0 --group=0 --numeric-owner "
           f"-C {shlex.quote(rootfs)} -cf - . | gzip -6 -c > {shlex.quote(out)}")
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"pengemasan gagal (exit {r.returncode}): {r.stderr[-400:]}")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--api", required=True)
    ap.add_argument("--abi", default="arm64-v8a")
    ap.add_argument("--donor", required=True, help="pohon rootfs Twoyi yang sudah diekstrak (berisi init dan system/)")
    ap.add_argument("--catalog", default="catalog/catalog.json")
    ap.add_argument("--base-dir", default="", help="pohon base yang sudah dibongkar (lewati unduhan image)")
    ap.add_argument("--work", default="work")
    ap.add_argument("--dist", default="dist")
    ap.add_argument("--boot", choices=("twoyi", "google"), default="twoyi",
                    help="twoyi = ambil berkas tingkat atas (rc, prop, sepolicy) dari donor; google = biarkan milik Google")
    ap.add_argument("--name", default="")
    a = ap.parse_args()

    if not os.path.isfile(os.path.join(a.donor, "init")):
        raise SystemExit(f"donor tidak punya /init: {a.donor}")
    name = a.name or f"android-api{a.api}-{a.abi}-twoyi"
    os.makedirs(a.dist, exist_ok=True)

    if a.base_dir:
        base, img, rep = a.base_dir, {"url": "(base-dir)", "sha1": "", "tag": "(base-dir)"}, {"partitions": [], "skipped": []}
    else:
        base, img, rep = build_base(a.api, a.abi, a.work, a.catalog)
    base_had_init = os.path.exists(os.path.join(base, "init"))

    entries = walk_donor(a.donor)
    plan = classify(a.donor, entries, a.boot)
    if a.boot == "twoyi":
        print(f"## vendor donor dipakai penuh: {use_donor_vendor(base, a.donor, entries, plan)} berkas")
    n_dep = add_deps(a.donor, {r for r, k in entries if k == "file"}, plan)
    print(f"## dependensi (DT_NEEDED) ditambah: {n_dep}")
    by = {}
    for g in plan.values():
        by[g] = by.get(g, 0) + 1
    print(f"## donor: {len(entries)} berkas/symlink; rencana timpa: {by}")

    n_sd = strings_diff(base, a.donor, INTEREST, os.path.join(a.dist, name + "-STRINGS-DIFF.txt"))
    print(f"## laporan beda string (sebelum timpa): {n_sd} berkas (lihat -STRINGS-DIFF.txt)")
    # Disassembly fungsi seccomp Google lawan Twoyi, SEBELUM timpa (base masih asli). Bahan tambalan biner.
    try:
        subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "seccomp_probe.py"),
                        "--out", os.path.join(a.dist, name + "-SECCOMP-PROBE.txt"),
                        f"google={base}", f"twoyi={a.donor}"], check=False, capture_output=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as e:
        print(f"PERINGATAN: seccomp_probe gagal: {e}")
    rows = apply_overlay(base, a.donor, plan, print)
    acts = {}
    for r in rows:
        acts[r[3]] = acts.get(r[3], 0) + 1
    print(f"## hasil timpa: {acts}")
    patches = []
    if a.boot == "twoyi":
        zl = os.path.join(resolve_parent(base, ZYGOTE_LIB), ZYGOTE_LIB.split("/")[-1])
        if not os.path.isfile(zl):
            raise SystemExit(f"GAGAL: {ZYGOTE_LIB} tidak ada di base, tidak bisa ditambal")
        os.chmod(zl, os.stat(zl).st_mode | 0o600)
        old = sha256(zl)
        status, at = psz.patch_file(zl)
        print(f"## tambalan zygote seccomp: {status}" + (f" @ {at:#x}" if at is not None else ""))
        if status not in ("ditambal", "sudah"):
            raise SystemExit(f"GAGAL: tanda-tangan Seccomp_setPolicy {status} di {ZYGOTE_LIB}. Lihat -SECCOMP-PROBE.txt")
        rows.append(("patch", ZYGOTE_LIB, os.path.relpath(zl, base), "ditambal" if status == "ditambal" else "sudah-ditambal", old, sha256(zl)))
        patches.append({"file": ZYGOTE_LIB, "status": status, "offset": at})
        old = sha256(zl)
        ok, res = pfd.patch_file(zl)
        print(f"## tambalan whitelist fd zygote: {res}")
        if not ok:
            raise SystemExit(f"GAGAL: tanda-tangan CreateFromFd tidak cocok di {ZYGOTE_LIB}: {res}")
        rows.append(("patch-fd", ZYGOTE_LIB, os.path.relpath(zl, base), "ditambal", old, sha256(zl)))
        patches.append({"file": ZYGOTE_LIB, "status": "fd-whitelist", "offset": [a_ for _, a_ in res.values()]})
    with open(os.path.join(a.dist, name + "-OVERLAY.tsv"), "w") as f:
        f.write("kelompok\tpath_donor\tpath_tujuan\taksi\tsha256_lama\tsha256_baru\n")
        for r in rows:
            f.write("\t".join(r) + "\n")

    diff = diff_untouched(base, a.donor, entries, plan)
    with open(os.path.join(a.dist, name + "-DIFF.tsv"), "w") as f:
        f.write("path\tukuran_base\tukuran_donor\n")
        for r in diff:
            f.write(f"{r[0]}\t{r[1]}\t{r[2]}\n")
    print(f"## beda isi tapi tidak ditimpa: {len(diff)} berkas (lihat -DIFF.tsv)")

    print(f"## properti: {fix_props(base, a.boot)}")
    for r in rows:
        if r[3].startswith("konflik"):
            print(f"PERINGATAN: tidak tersalin: {r[1]} ({r[3]})")

    if a.boot == "twoyi":
        print(f"## selinux disamakan dengan donor, dibuang: {match_donor_selinux(base, a.donor)}")

    check_warn = check_tree(base, os.path.join(a.dist, name + "-CHECK.txt"))
    has_init = os.path.exists(os.path.join(base, "init"))
    if not has_init:
        print("PERINGATAN: /init tidak ada setelah perakitan. Paket TIDAK lengkap.")
    n_root = rp.count_rootfs(base)
    out = pack_gz(base, os.path.join(a.dist, name + ".tar.gz"))
    n_tar = rp.count_archive(out)
    if n_tar != n_root:
        print(f"PERINGATAN: isi arsip ({n_tar}) tidak sama dengan isi rootfs ({n_root}). Ada berkas yang tidak ikut.")
    size = os.path.getsize(out)
    man = {"name": name, "api": int(a.api), "abi": a.abi, "bits": 64 if "64" in a.abi else 32,
           "file": os.path.basename(out), "size": size, "sha256": sha256(out),
           "source_url": img["url"], "source_sha1": img["sha1"], "source_tag": img["tag"],
           "partitions": rep["partitions"], "skipped": rep["skipped"],
           "boot": a.boot, "patches": patches, "check_warnings": check_warn, "overlay": {"by_group": by, "by_action": acts},
           "base_had_init": base_had_init, "has_init": has_init,
           "rootfs_entries": n_root, "archive_entries": n_tar,
           "complete": bool(has_init and n_tar == n_root), "boot_verified": False}
    json.dump(man, open(os.path.join(a.dist, name + ".json"), "w"), indent=1)
    print(f"OK: {out} ({size / 2**20:.0f} MB)")
    if size > 1_900_000_000:
        print("PERINGATAN: > 1.9 GB, melewati batas 2 GB per berkas di GitHub Releases")
        sys.exit(5)


if __name__ == "__main__":
    main()
