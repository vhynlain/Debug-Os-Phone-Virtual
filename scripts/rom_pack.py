#!/usr/bin/env python3
"""Unduh image resmi Google untuk SATU ROM (API+ABI), bongkar jadi rootfs, kemas jadi satu berkas.

Tahap: unduh -> cek SHA1 -> bongkar (sparse, GPT, ext4) -> optimasi (config/optimize.json) -> kemas + SHA256.
Hasil: dist/<nama>.tar.zst (atau .tar.gz bila zstd tidak ada) dan dist/<nama>.json (manifest).
Tanpa mount/root: ext4 dibaca dengan debugfs, jadi bisa jalan di runner GitHub biasa.

CATATAN JUJUR: belum pernah dijalankan pada image Google asli (jaringan Google dari lingkungan dev tidak
tersedia). Bagian yang dites: sparse, GPT, ext4, optimasi, kemasan (tests/test_rom_pack.py).
"""
import fnmatch, glob, gzip, hashlib, json, os, shutil, struct, subprocess, sys, tarfile, urllib.request, zipfile

SPARSE_MAGIC = 0xED26FF3A
KNOWN_PARTS = ("system", "vendor", "product", "system_ext", "odm")

# ---------- format image ----------
def is_sparse(path):
    with open(path, "rb") as f:
        h = f.read(4)
    return len(h) == 4 and struct.unpack("<I", h)[0] == SPARSE_MAGIC

def unsparse(src, dst):
    """Android sparse image -> raw. (setara simg2img, tanpa dependensi)"""
    with open(src, "rb") as f, open(dst, "wb") as o:
        (magic, _maj, _min, fh_sz, ch_sz, blk, tot_blks, tot_chunks, _crc) = struct.unpack("<IHHHHIIII", f.read(28))
        if magic != SPARSE_MAGIC:
            raise ValueError("bukan sparse image")
        f.seek(fh_sz)
        for _ in range(tot_chunks):
            ctype, _r, csz, tsz = struct.unpack("<HHII", f.read(12))
            f.seek(ch_sz - 12, 1)
            if ctype == 0xCAC1:    # RAW
                o.write(f.read(csz * blk))
            elif ctype == 0xCAC2:  # FILL
                pat = f.read(4)
                o.write(pat * (csz * blk // 4))
            elif ctype == 0xCAC3:  # DONT_CARE
                o.seek(csz * blk, 1)
            elif ctype == 0xCAC4:  # CRC32
                f.read(tsz - ch_sz)
            else:
                raise ValueError(f"chunk sparse tak dikenal: {ctype:#x}")
        o.truncate(tot_blks * blk)

def gpt_partitions(path):
    """[(nama, byte_awal, byte_panjang)] bila ada GPT, selain itu []."""
    with open(path, "rb") as f:
        f.seek(512)
        h = f.read(92)
        if h[:8] != b"EFI PART":
            return []
        ent_lba, n, esz = struct.unpack("<QII", h[72:88])
        f.seek(ent_lba * 512)
        out = []
        for _ in range(n):
            e = f.read(esz)
            if len(e) < 128 or e[:16] == b"\0" * 16:
                continue
            first, last = struct.unpack("<QQ", e[32:48])
            name = e[56:128].decode("utf-16le").split("\0")[0]
            out.append((name, first * 512, (last - first + 1) * 512))
        return out

def carve(src, off, length, dst):
    with open(src, "rb") as f, open(dst, "wb") as o:
        f.seek(off)
        left = length
        while left:
            b = f.read(min(left, 1 << 22))
            if not b:
                break
            o.write(b); left -= len(b)

LZ4_LEGACY_MAGIC = b"\x02\x21\x4c\x18"   # 0x184C2102 little-endian: ramdisk Android 12+ (lz4 -l)
LP_GEOMETRY_MAGIC = 0x616C4467            # "gDla": awal metadata dynamic partitions (super)
LP_HEADER_MAGIC = 0x414C5030              # "0PLA"
LP_RESERVED = 4096

def lz4_block(src, max_out=1 << 26):
    """Dekompres SATU blok LZ4 (format blok standar). Python murni, tanpa dependensi."""
    out = bytearray(); i = 0; n = len(src)
    while i < n:
        tok = src[i]; i += 1
        ll = tok >> 4
        if ll == 15:
            while True:
                b = src[i]; i += 1; ll += b
                if b != 255: break
        out += src[i:i + ll]; i += ll
        if i >= n:
            break  # urutan terakhir hanya berisi literal
        off = src[i] | (src[i + 1] << 8); i += 2
        if off == 0 or off > len(out):
            raise ValueError(f"offset LZ4 tidak sah ({off}) pada keluaran {len(out)} byte")
        ml = tok & 15
        if ml == 15:
            while True:
                b = src[i]; i += 1; ml += b
                if b != 255: break
        ml += 4
        start = len(out) - off
        if off >= ml:
            out += out[start:start + ml]
        else:  # salinan tumpang-tindih = pola berulang
            out += (bytes(out[start:]) * (ml // off + 1))[:ml]
        if len(out) > max_out:
            raise ValueError("keluaran LZ4 melebihi batas")
    return bytes(out)

def lz4_legacy(data):
    """Format 'legacy' (lz4 -l): magic 02 21 4c 18, lalu blok [ukuran u32][data]. Dipakai ramdisk.img Android 12+."""
    if data[:4] != LZ4_LEGACY_MAGIC:
        raise ValueError(f"bukan LZ4 legacy; 16 byte awal={data[:16].hex()}")
    pos, out = 4, bytearray()
    while pos + 4 <= len(data):
        if data[pos:pos + 4] == LZ4_LEGACY_MAGIC:  # bingkai berurutan
            pos += 4; continue
        (csz,) = struct.unpack_from("<I", data, pos); pos += 4
        if csz == 0 or pos + csz > len(data):
            raise ValueError(f"blok LZ4 rusak di offset {pos - 4} (ukuran {csz})")
        out += lz4_block(data[pos:pos + csz], 8 << 20); pos += csz
    return bytes(out)

def is_lp(path):
    """Apakah berkas ini image 'super' (dynamic partitions)?"""
    with open(path, "rb") as f:
        f.seek(LP_RESERVED)
        h = f.read(4)
    return len(h) == 4 and struct.unpack("<I", h)[0] == LP_GEOMETRY_MAGIC

def lp_partitions(path):
    """Baca metadata super (liblp, slot 0). -> {nama: [(sektor_awal|None, jumlah_sektor), ...]}; None = nol."""
    with open(path, "rb") as f:
        f.seek(LP_RESERVED)
        g = f.read(52)
        if len(g) < 52 or struct.unpack_from("<I", g, 0)[0] != LP_GEOMETRY_MAGIC:
            raise RuntimeError("bukan image super (geometri LP tidak ada)")
        max_size = struct.unpack_from("<I", g, 40)[0]
        f.seek(LP_RESERVED + 2 * 4096)  # metadata primer, slot 0
        h = f.read(128)
        if struct.unpack_from("<I", h, 0)[0] != LP_HEADER_MAGIC:
            raise RuntimeError(f"header metadata LP tidak dikenal: {h[:8].hex()}")
        hdr_size, tables_size = struct.unpack_from("<I", h, 8)[0], struct.unpack_from("<I", h, 44)[0]
        if tables_size > max_size:
            raise RuntimeError("ukuran tabel metadata LP tidak masuk akal")
        desc = {n: struct.unpack_from("<III", h, o) for n, o in (("part", 80), ("ext", 92), ("grp", 104), ("dev", 116))}
        f.seek(LP_RESERVED + 2 * 4096 + hdr_size)
        tables = f.read(tables_size)
    if desc["dev"][1] > 1:
        raise RuntimeError("super dengan banyak block device belum didukung")
    exts = []
    off, num, esz = desc["ext"]
    for i in range(num):
        ns, ttype, tdata, tsrc = struct.unpack_from("<QIQI", tables, off + i * esz)
        if tsrc != 0:
            raise RuntimeError("extent LP menunjuk block device lain (belum didukung)")
        exts.append((tdata if ttype == 0 else None, ns))
    out = {}
    off, num, esz = desc["part"]
    for i in range(num):
        e = tables[off + i * esz: off + (i + 1) * esz]
        name = e[:36].split(b"\0")[0].decode("ascii", "replace")
        first, count = struct.unpack_from("<II", e, 40)
        out[name] = exts[first:first + count]
    return out

def lp_extract(path, tmp, log=print):
    """Keluarkan partisi logis yang kita kenal dari super -> [(nama_bersih, berkas)]. Sufiks _a dipakai, _b dilewati."""
    jobs = []
    for name, extents in lp_partitions(path).items():
        if name.endswith("_b"):
            continue
        clean = name[:-2] if name.endswith("_a") else name
        if clean not in KNOWN_PARTS or not sum(n for _, n in extents):
            continue
        dst = os.path.join(tmp, f"super.{clean}.part")
        with open(path, "rb") as f, open(dst, "wb") as o:
            for start, nsec in extents:
                left = nsec * 512
                if start is None:
                    o.write(b"\0" * left); continue
                f.seek(start * 512)
                while left:
                    b = f.read(min(left, 1 << 22))
                    if not b:
                        raise RuntimeError(f"super terpotong saat membaca {name}")
                    o.write(b); left -= len(b)
        jobs.append((clean, dst))
    return jobs

def fs_type(path):
    with open(path, "rb") as f:
        head = f.read(4)
        f.seek(1024)
        sb = f.read(64)
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head == LZ4_LEGACY_MAGIC:
        return "lz4"
    if len(sb) >= 58 and struct.unpack("<H", sb[56:58])[0] == 0xEF53:
        return "ext4"
    if len(sb) >= 4 and struct.unpack("<I", sb[:4])[0] == 0xE0F5E1E2:
        return "erofs"
    size = os.path.getsize(path)
    if size >= 2112 and (size % 2112 == 0 or size % 528 == 0):  # YAFFS2: chunk 2048+64 atau 512+16
        return "yaffs2"
    return "unknown"

def extract_newc(data, dest):
    """Bongkar arsip cpio format newc (070701/070702) ke dest. Perangkat (device node) dilewati."""
    import stat
    if data[:6] not in (b"070701", b"070702"):
        raise RuntimeError(f"bukan cpio newc; 16 byte awal (hex): {data[:16].hex()}")
    pos, n, skipped = 0, 0, 0
    while True:
        h = data[pos:pos + 110]
        if len(h) < 110 or h[:6] not in (b"070701", b"070702"):
            raise RuntimeError(f"header cpio rusak di offset {pos}: {h[:16].hex()}")
        f = [int(h[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        mode, fsize, nsize = f[1], f[6], f[11]
        name = data[pos + 110:pos + 110 + nsize - 1].decode("utf-8", "replace")
        pos += (110 + nsize + 3) & ~3
        body = data[pos:pos + fsize]
        pos += (fsize + 3) & ~3
        if name == "TRAILER!!!":
            return "newc"
        root = os.path.abspath(dest)
        target = os.path.abspath(os.path.join(root, name.lstrip("/")))
        if target != root and not target.startswith(root + os.sep):
            raise RuntimeError(f"path berbahaya di cpio: {name}")
        if name in (".", ""):
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if stat.S_ISDIR(mode):
            os.makedirs(target, exist_ok=True)
        elif stat.S_ISLNK(mode):
            if os.path.lexists(target): os.remove(target)
            os.symlink(body.decode("utf-8", "replace"), target)
        elif stat.S_ISREG(mode):
            with open(target, "wb") as o: o.write(body)
            os.chmod(target, mode & 0o7777)
        else:
            skipped += 1
        n += 1

def extract_yaffs2(img, dest):
    """Android 4.0 memakai YAFFS2. Dibongkar dengan unyaffs. Pesan error memuat diagnostik lengkap."""
    size = os.path.getsize(img)
    head = open(img, "rb").read(32).hex()
    diag = (f"yaffs2: ukuran={size} (mod 2112={size % 2112}, mod 528={size % 528}), 32 byte awal={head}")
    tool = shutil.which("unyaffs")
    if not tool:
        raise RuntimeError(diag + " | alat unyaffs tidak terpasang")
    r = subprocess.run([tool, img, dest], capture_output=True, text=True)
    n = sum(len(f) for _, _, f in os.walk(dest))
    if n == 0:
        raise RuntimeError(f"{diag} | unyaffs exit={r.returncode} stdout={r.stdout[:300]!r} stderr={r.stderr[:300]!r}")
    return "yaffs2"

def extract_fs(img, dest):
    """Bongkar filesystem ke dest. Kembalikan nama format, atau lempar error yang jelas."""
    t = fs_type(img)
    os.makedirs(dest, exist_ok=True)
    if t == "ext4":
        r = subprocess.run(["debugfs", "-R", f"rdump / {dest}", img], capture_output=True, text=True)
        if r.returncode != 0 or not os.listdir(dest):
            raise RuntimeError(f"debugfs gagal: {r.stderr[-300:]}")
        return t
    if t == "erofs":
        tool = shutil.which("fsck.erofs")
        if not tool:
            raise RuntimeError("erofs butuh paket erofs-utils (fsck.erofs), tidak ditemukan")
        r = subprocess.run([tool, f"--extract={dest}", img], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"fsck.erofs gagal: {r.stderr[-300:]}")
        return t
    if t == "gzip":  # ramdisk.img = cpio (newc) terkompres; dibongkar dengan kode sendiri (tanpa mknod/root)
        with gzip.open(img, "rb") as g:
            data = g.read()
        for _ in range(2):  # kadang gzip bersarang
            if data[:2] == b"\x1f\x8b":
                data = gzip.decompress(data)
        return "ramdisk-" + extract_newc(data, dest)
    if t == "lz4":  # ramdisk Android 12+: cpio newc terkompres LZ4 legacy
        with open(img, "rb") as fh:
            data = lz4_legacy(fh.read())
        if data[:2] == b"\x1f\x8b":
            data = gzip.decompress(data)
        return "ramdisk-" + extract_newc(data, dest)
    if t == "yaffs2":
        return extract_yaffs2(img, dest)
    raise RuntimeError(f"format filesystem tidak dikenal; ukuran={os.path.getsize(img)}, 16 byte awal={open(img,'rb').read(16).hex()}")

# ---------- bongkar satu zip image ----------
def unpack_images(zip_dir, rootfs, log=print):
    """Cari *.img di zip_dir, hasilkan rootfs/{ramdisk?,system,vendor,...}. Kembalikan laporan."""
    report = {"partitions": [], "skipped": []}
    tmp = os.path.join(zip_dir, "_raw")
    os.makedirs(tmp, exist_ok=True)
    for img in sorted(glob.glob(os.path.join(zip_dir, "**", "*.img"), recursive=True)):
        base = os.path.splitext(os.path.basename(img))[0]
        if base == "userdata" or base == "encryptionkey" or base.startswith("userdata"):
            report["skipped"].append(f"{base}.img (data kosong)"); continue
        raw = img
        if is_sparse(img):
            raw = os.path.join(tmp, base + ".raw"); unsparse(img, raw)
        parts = gpt_partitions(raw)
        jobs = []
        def add_super(path, label):
            try:
                got = lp_extract(path, tmp)
                jobs.extend(got)
                log(f"  super ({label}): partisi logis {[n for n, _ in got]}")
            except Exception as e:
                report["skipped"].append(f"{label}: {e}")
                log(f"  GAGAL   super       <- {label}: {e}")
        if parts:
            for name, off, ln in parts:
                if name in KNOWN_PARTS:
                    p = os.path.join(tmp, f"{base}.{name}.part"); carve(raw, off, ln, p)
                    jobs.append((name, p))
                elif name == "super":
                    p = os.path.join(tmp, f"{base}.super.part"); carve(raw, off, ln, p)
                    add_super(p, f"{base}.img:super")
                else:
                    report["skipped"].append(f"{base}.img:{name}")
        elif is_lp(raw):
            add_super(raw, f"{base}.img")
        else:
            jobs.append((base, raw))
        for name, path in jobs:
            if name in KNOWN_PARTS and any(q["name"] == name for q in report["partitions"]):
                report["skipped"].append(f"{name}: sudah ada dari image lain ({os.path.basename(img)} dilewati)")
                continue
            dest = rootfs if name == "ramdisk" else os.path.join(rootfs, name)
            try:
                kind = extract_fs(path, dest)
                report["partitions"].append({"name": name, "from": os.path.basename(img), "fs": kind})
                log(f"  bongkar {name:<11} <- {os.path.basename(img)} ({kind})")
            except Exception as e:
                report["skipped"].append(f"{name}: {e}")
                log(f"  GAGAL   {name:<11} <- {os.path.basename(img)}: {e}")
    shutil.rmtree(tmp, ignore_errors=True)
    return report

# ---------- optimasi (aturan ada di config/optimize.json) ----------
def optimize(rootfs, cfg, log=print):
    done = {"removed": [], "props": {}}
    for pat in cfg.get("remove", []):
        for p in glob.glob(os.path.join(rootfs, pat), recursive=True):
            if os.path.isdir(p) and not os.path.islink(p): shutil.rmtree(p)
            else: os.remove(p)
            done["removed"].append(os.path.relpath(p, rootfs))
    props = cfg.get("props", {})
    if props:
        bp = os.path.join(rootfs, "system", "build.prop")
        if not os.path.exists(bp):
            log("  peringatan: system/build.prop tidak ada, props dilewati")
        else:
            lines = open(bp).read().splitlines()
            keep = [l for l in lines if l.split("=", 1)[0] not in props]
            keep += [f"{k}={v}" for k, v in props.items()]
            open(bp, "w").write("\n".join(keep) + "\n")
            done["props"] = props
    log(f"  optimasi: {len(done['removed'])} berkas/folder dibuang, {len(done['props'])} properti diubah")
    return done

# ---------- kemas ----------
def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

def _tar_prefix():
    """Berkas Android sering bermode 000 (mis. fs_config_dirs). Pengguna biasa tidak bisa membacanya,
    jadi tar diam-diam melewatkannya. Pakai sudo (root) bila ada supaya SEMUA berkas ikut."""
    if os.geteuid() == 0:
        return "tar"
    if shutil.which("sudo") and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
        return "sudo -n tar"
    return "tar"

def pack(rootfs, out_base):
    """tar (+zstd, atau gzip bila zstd tidak ada). Gagal KERAS bila ada berkas yang tidak terbaca."""
    if shutil.which("zstd"):
        out, comp = out_base + ".tar.zst", "zstd -T0 -19 -q -o"
    else:
        out, comp = out_base + ".tar.gz", "gzip -6 -c >"
    cmd = f"set -o pipefail; {_tar_prefix()} --owner=0 --group=0 --numeric-owner -C '{rootfs}' -cf - . | {comp} '{out}'"
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"pengemasan gagal (exit {r.returncode}): {r.stderr[-400:]}")
    return out

def count_rootfs(rootfs):
    n = 1  # folder akar
    for _, dirs, files in os.walk(rootfs):
        n += len(dirs) + len(files)
    return n

def count_archive(path):
    dec = "zstd -dc" if path.endswith(".zst") else "gzip -dc"
    r = subprocess.run(["bash", "-c", f"set -o pipefail; {dec} '{path}' | tar -tf - | wc -l"], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"gagal membaca arsip: {r.stderr[-300:]}")
    return int(r.stdout.strip())

# ---------- orkestrasi ----------
def pick_image(images, api, abi):
    order = {"default": 0, "google_apis": 1, "google_apis_playstore": 2}
    m = [c for c in images if str(c["api"]) == str(api) and c["abi"] == abi]
    m.sort(key=lambda c: (order.get(c["tag"], 3), c["size"]))
    return m

def download(url, dst):
    with urllib.request.urlopen(url, timeout=60) as r, open(dst, "wb") as o:
        shutil.copyfileobj(r, o, 1 << 20)

def sha1(path):
    h = hashlib.sha1()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

def main():
    api, abi = os.environ["API"], os.environ["ABI"]
    work = os.environ.get("WORK", "work"); dist = os.environ.get("DIST", "dist")
    cat = json.load(open(os.environ.get("CATALOG", "catalog/catalog.json")))["images"]
    cfg_path = os.environ.get("OPTIMIZE", "config/optimize.json")
    opt = json.load(open(cfg_path)) if os.path.exists(cfg_path) else {}
    m = pick_image(cat, api, abi)
    if not m:
        print(f"Tidak ada image resmi untuk API {api} {abi}"); sys.exit(2)
    img = m[0]
    name = f"android-api{api}-{abi}"
    print(f"## {name}: {img['tag']} {img['size']//2**20} MB\n   {img['url']}")
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work); os.makedirs(dist, exist_ok=True)
    zpath = os.path.join(work, "img.zip")
    download(img["url"], zpath)
    got = sha1(zpath)
    if got != img["sha1"]:
        print(f"SHA1 tidak cocok: katalog {img['sha1']} vs unduhan {got}"); sys.exit(3)
    zdir = os.path.join(work, "zip"); zipfile.ZipFile(zpath).extractall(zdir); os.remove(zpath)
    rootfs = os.path.join(work, "rootfs"); os.makedirs(rootfs)
    rep = unpack_images(zdir, rootfs)
    if not any(p["name"] == "system" for p in rep["partitions"]):
        print("GAGAL: partisi system tidak berhasil dibongkar:", rep["skipped"]); sys.exit(4)
    has_init = os.path.exists(os.path.join(rootfs, "init")) or os.path.exists(os.path.join(rootfs, "system", "init"))
    if not has_init:
        print("PERINGATAN: /init tidak ada di rootfs (ramdisk gagal dibongkar). Paket ini TIDAK lengkap untuk booting.")
    done = optimize(rootfs, opt)
    n_root = count_rootfs(rootfs)
    out = pack(rootfs, os.path.join(dist, name))
    n_tar = count_archive(out)
    if n_tar != n_root:
        print(f"PERINGATAN: isi arsip ({n_tar}) tidak sama dengan isi rootfs ({n_root}). Ada berkas yang tidak ikut.")
    size = os.path.getsize(out)
    man = {"name": name, "api": int(api), "abi": abi, "bits": 64 if "64" in abi else 32,
           "file": os.path.basename(out), "size": size, "sha256": sha256(out),
           "source_url": img["url"], "source_sha1": img["sha1"], "source_tag": img["tag"],
           "partitions": rep["partitions"], "skipped": rep["skipped"], "optimize": done,
           "has_init": has_init, "rootfs_entries": n_root, "archive_entries": n_tar,
           "complete": bool(has_init and n_tar == n_root), "boot_verified": False}
    json.dump(man, open(os.path.join(dist, name + ".json"), "w"), indent=1)
    print(f"OK: {out} ({size/2**20:.0f} MB)")
    if size > 1_900_000_000:
        print("PERINGATAN: > 1.9 GB, melewati batas 2 GB per berkas di GitHub Releases"); sys.exit(5)

if __name__ == "__main__":
    main()
