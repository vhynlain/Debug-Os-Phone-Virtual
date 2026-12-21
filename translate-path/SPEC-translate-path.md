# Spesifikasi `translate_path` (lapisan path rootfs ala Twoyi)

Sumber pengamatan: `libc.so` dari Twoyi `1.0.0-20220321182552` (aarch64, Android 8.1), sha256 APK
`ca5e25b3…1a71b5`. Dokumen ini **spesifikasi perilaku**, bukan salinan kode: `tp.c` ditulis dari
perilaku yang diamati, lalu dibuktikan sama dengan kode asli lewat `verify.py`.

Tingkat keyakinan tiap bagian: **[T]** terverifikasi (uji beda lawan kode asli, 0 selisih),
**[D]** dari pembacaan disassembly saja, **[?]** belum diperiksa.

## 1. Ide dasar

Proses guest berjalan sebagai proses Linux biasa dengan UID aplikasi. Tidak ada chroot, ptrace, atau
namespace. Yang membuat `/` terasa seperti rootfs adalah libc (dan linker) yang di-patch: setiap
wrapper syscall berbasis path memanggil `is_need_translate(path)`, dan bila hasilnya benar,
path diganti dengan hasil `translate_path(...)` sebelum syscall asli dijalankan. [D]

Konsekuensi desain: biner yang melakukan `svc` mentah atau membawa libc statis sendiri **tidak**
terlindungi kecuali libc-nya ikut di-patch. Itu sebabnya `init`, `charger`, `adbd`, `mdnsd`, `su`
(statis) dan `linker64` ikut ditandai `TYLOADER`. [D]

## 2. `is_need_translate(path)`: gerbang [T]

Mengembalikan 1 bila path harus diawali rootfs, 0 bila dibiarkan ke host. Urutan:

1. `path == NULL` atau mengandung `/data/data/io.twoyi/rootfs` di mana pun → **0** (cegah dua kali).
2. Sama dengan atau di dalam `/proc` → **0**.
3. Sama dengan `/dev` → **0**. Di dalam `/dev`, berurutan:

| path | hasil |
|---|---|
| `/dev/.coldboot_done` (persis) | 1 |
| `/dev/__properties__` (+ isi) | 1 |
| `/dev/input` (+ isi) | 1 |
| `/dev/__kmsg__`, `/dev/__kmsg2__` (persis) | 1 |
| `/dev/log` (+ isi) | 1 |
| `/dev/socket/logd`, `logdw`, `logdr` (persis) | **0** (socket log milik host) |
| `/dev/socket` (+ isi) | 1 |
| `/dev/vbinder`, `/dev/vndbinder`, `/dev/hwbinder` (+ isi) | 1 |
| `/dev/vid` (+ isi) | 1 |
| lainnya di `/dev` | 0 |

4. Di luar `/dev`: bila **bukan** di dalam `/sys` → **1** (inilah jalur utama: `/system`, `/data`, `/etc`, path relatif).
5. Di dalam `/sys`: hanya `/sys/fs/selinux` dan `/sys/class/android_usb` (+ isi) → 1, sisanya 0.

"Di dalam X" = `compare_paths` ∈ {0, 2}. `compare_paths(a,b)`: 0 sama, 1 a induk b, 2 a di dalam b, 3 tak
berhubungan; satu slash penutup diabaikan; dibandingkan per komponen (`/procx` bukan `/proc`). Teks kosong → 3. [T]

Catatan: `/dev/binder` **tidak** ada di daftar, jadi akses ke binder host tidak diterjemahkan. Rootfs
memakai `vbinder`/`vndbinder`/`hwbinder` miliknya sendiri. Arti persisnya belum dibedah [?].

## 3. `translate_path(out, dirfd, path, follow)` [T]

Buffer `out` 576 byte, isi maksimum 575 byte. Mengembalikan 0 atau galat negatif.

1. **Basis**
   - `path` diawali `/` → basis = `/data/data/io.twoyi/rootfs`.
   - `dirfd == AT_FDCWD (-100)` → basis = `getcwd()` mentah (sudah berawalan rootfs).
   - selain itu → basis = `readlink("/proc/<pid>/fd/<dirfd>")`. Gagal → **-EBADF (-9)**;
     panjang ≥ 576 → **-ENAMETOOLONG (-36)**; hasil tidak diawali `/` (mis. `pipe:[1]`) → **-ENOTDIR (-20)**.
2. **Gabung**: `basis + "/" + path` dengan tepat satu `/` di sambungan (dua slash dilebur). Hasil >575 → -36.
   `path` kosong tetap menambah `/` penutup.
3. **Kanonikalisasi** (dimulai dari `/`), per komponen:
   - slash ganda dilebur; komponen >254 byte → -36; panjang total >575 → -36.
   - `.` di tengah dibuang. **`.` di komponen terakhir ditulis literal** (`/a/.` → `<R>/a/.`) (keanehan asli).
   - `..` membuang komponen terakhir dan **menyisakan slash** (`/a/b/..` → `<R>/a/`).
   - komponen biasa ditambahkan; slash penutup input dipertahankan (`/a/b/` → `<R>/a/b/`), kecuali setelah `.`.
4. Kode kembali dinormalisasi ke `min(r, 0)`.

## 4. Temuan yang mengubah cara kita membangun rootfs

**4.1 Resolusi symlink adalah kode mati.** Di `canonicalize` (0x7a714), panggilan `fxxk_readlinkat`
(0x7a940) dijaga `cbz w0` (0x7a92c) tempat `w0` selalu 0 (hasil sukses `join_paths`). Oracle: nol
panggilan `readlink` pada path non-`/proc` di seluruh kasus uji, dengan FS berisi symlink absolut dan relatif
(angka persisnya ada di `REPORT.md`). [T]

Akibatnya symlink dibiarkan ke kernel host. Symlink **absolut** (`/system/etc`) akan dibaca dari `/`
milik host, bukan rootfs. Bukti bahwa pembuat Twoyi tahu ini: dari 332 symlink di rootfs, 326
**relatif** (`etc -> system/etc`, `sbin/ueventd -> ../init`). Enam sisanya menunjuk path runner CI
kita (kemungkinan hasil penulisan ulang 7-Zip saat ekstrak, belum dipastikan [?]).

> **Aturan untuk OS kita:** semua symlink di rootfs harus relatif, atau resolusi symlink harus
> diimplementasikan (cabang yang mati itu ada, tinggal dihidupkan dan diuji).

**4.2 `..` bisa keluar dari rootfs.** `/../x` → `/data/data/io.twoyi/x`; lima `..` → `/x`.
Pada 16.816 path absolut acak, 1.288 (7,7 %) keluar rootfs. [T] Bukan batas keamanan di Twoyi karena
guest dan app satu UID, tetapi itu bukan semantik chroot. Kita sediakan `TP_CLAMP_ROOT` (hasil selalu
di dalam rootfs: 0 keluar dari 16.816). Perbaikan ini sengaja **tidak parity** dan diuji sebagai properti.

**4.3 `follow` tidak berpengaruh** (konsekuensi 4.1). Parameternya tetap ada demi kompatibilitas.

## 5. Yang belum diperiksa [?]

- `TP_DROP_DOT` belum diuji sama sekali (hanya dikompilasi); jangan dipakai sebelum ada uji.
- Cabang `getcwd` gagal dengan `errno <= 0` (asli melanjutkan dengan buffer tak terdefinisi; kita mengembalikan galat).
- `translate_socket`, `exec_shebang`, `read_xid`/`/dev/vid`, dan `loader64` (alasan keberadaannya).
- Keseluruhan lapisan wrapper (~20 syscall) hanya dilihat dari xref, belum diuji per syscall.
- `linker64` dan biner statis membawa salinan sendiri; kesamaannya dengan libc belum dibandingkan.

## 6. Cara membuktikan ulang

`verify.py --libc <libc.so asli> --n 20000` menjalankan fungsi asli di Unicorn dan membandingkan
dengan `tp.c`: `compare_paths` (pasangan sembarang), `is_need_translate` (semua entri + variasi),
`translate_path` (acak + batas panjang 540–589). Uji mutasi: 13 dari 13 bug yang disuntikkan ke
`tp.c` tertangkap, jadi 0 selisih berarti sesuai, bukan harness yang buta.
