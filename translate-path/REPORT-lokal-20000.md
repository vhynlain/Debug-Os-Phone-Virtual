# Verifikasi translate_path: kode asli Twoyi vs implementasi kita

Oracle = fungsi asli dari `rootfs-libc.so` dijalankan di Unicorn (arm64). Pembanding = `tp.c`. Seed 11, 96.8s.

## Hasil

| uji | kasus | selisih |
|---|---|---|
| `compare_paths` (pasangan sembarang) | 3481 | 0 |
| `is_need_translate` | 10277 | 0 |
| `translate_path` (canonicalize, join, dirfd, cwd) | 20100 | 0 |

**Kesimpulan: PARITY PENUH pada semua kasus uji.**

Sebaran kode kembali dari oracle: `{"-20": 818, "-36": 1599, "-9": 827, "0": 16856}`

Resolusi symlink: FS uji berisi symlink absolut dan relatif pada nama yang sering muncul; panggilan `readlink` pada path non-`/proc` oleh kode asli = **0** dari 20100 kasus (0 berarti cabang itu memang mati).

## Mode perbaikan (bukan parity)

Dari 16721 path absolut: jalur keluar rootfs (`..` melewati akar) pada parity = **1348**, dengan `TP_CLAMP_ROOT` = **0**.
