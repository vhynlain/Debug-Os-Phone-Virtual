# Android ROM Factory

Pabrik ROM Android **4.0 sampai 12L**, **32-bit dan 64-bit**, dari source resmi AOSP.
Tidak memakai kode Twoyi atau proyek lain. Hanya skrip dan konfigurasi milik repo ini.

| Android | 32-bit | 64-bit |
|---|---|---|
| 4.0 - 4.4 | ya | tidak ada |
| 5.0 - 11 | ya | ya |
| 12 / 12L | tidak | wajib |

Total **56** kombinasi ROM (18 versi x ABI). Lihat `docs/ARSITEKTUR.md`.

## Mulai dalam 3 langkah
1. Push repo ini ke GitHub.
2. **Actions > ROM Recon 4-12 > Run workflow.**
   Uji kecil dulu: `apis` = `19,27,30`. Hemat menit: `boot_test` = `false`.
3. Buka artefak **ALL-LOGS**: `SUMMARY.md` memuat tabel seluruh ROM, daftar yang tidak punya image resmi, dan kebutuhan build per versi. Log lengkap tiap ROM ada di foldernya (`logs/`, `results/`, `shots/`).

## Build ROM sendiri
**Actions > Build AOSP (self-hosted)** dengan input `api` dan `abi`. Butuh runner berlabel `self-hosted, linux, x64, aosp` dengan Docker, git, python3, zip, disk 100-400 GB.
Aturan 32/64-bit divalidasi otomatis: kombinasi terlarang ditolak.

## Tes lokal
```
python3 -m unittest discover -s tests -v
```

## Struktur
```
config/roms.json        sumber data tunggal
scripts/                logika (recon, probe, build, laporan)
docker/Dockerfile.aosp  lingkungan build per era
.github/workflows/      rom-recon, build-aosp, selftest
tests/                  unit test
docs/ARSITEKTUR.md      alur dan batas yang diketahui
NOTICE.md               lisensi pihak ketiga
```

## Status
Skrip dan logika dites unit. Bagian yang butuh jaringan Google (unduh image, sdkmanager, emulator) dan build AOSP penuh **belum pernah dijalankan**: jalankan recon dulu, hasilnya menentukan langkah berikutnya.

## Lisensi
Apache-2.0 (`LICENSE`). Komponen pihak ketiga: `NOTICE.md`.
