# Arsitektur

## Tujuan
Pabrik ROM: untuk setiap Android 4.0 sampai 15, ARM 32-bit dan 64-bit saja (x86 dihapus), ketahui **sejak awal** apa yang tersedia, apa yang dibutuhkan, dan apa yang gagal. Setelah itu, bangun ROM sendiri dari source AOSP resmi.

## Aturan bit (dipaksa di `scripts/gen_matrix.py`, dites di `tests/`)
| Android | API | 32-bit | 64-bit |
|---|---|---|---|
| 4.0 - 4.4 | 14 - 19 | ya | **tidak ada** (64-bit baru ada sejak 5.0) |
| 5.0 - 11 | 21 - 30 | ya | ya |
| 12 - 15 | 31 - 35 | **tidak** (kebijakan repo) | ya (wajib) |

Sumber aturan: `config/roms.json` blok `policy`. Mengubah aturan = ubah satu file, tes langsung memberi tahu bila ada yang melanggar.

## Alur
1. **Recon** (`rom-recon.yml`, runner GitHub biasa) -> `ALL-LOGS/SUMMARY.md`: image resmi mana yang ada, mana yang boot, tag AOSP, kebutuhan build, apakah muat di runner.
2. **Keputusan per ROM**: pakai image resmi Google (cepat, hanya untuk uji) atau **build sendiri** (untuk ROM yang kamu distribusikan).
3. **Build** (`build-aosp.yml`, self-hosted): `repo sync` di host, kompilasi di container Docker era yang cocok, hasil dikemas ke zip + SHA256.
4. **Konsumsi**: aplikasi/engine membaca zip hasil build. (Di luar repo ini.)

## Berkas
| Path | Fungsi |
|---|---|
| `config/roms.json` | Sumber data tunggal: versi, tag AOSP, ABI, target lunch, kebutuhan build |
| `scripts/` | Seluruh logika (dites lokal, workflow hanya memanggil) |
| `docker/Dockerfile.aosp` | Lingkungan build per era (parameter dari `roms.json`) |
| `.github/workflows/` | `rom-recon`, `build-aosp`, `selftest` |
| `tests/` | Unit test aturan 32/64-bit, parser katalog, laporan |

## Batas yang diketahui (jujur)
- Nilai `build` di `roms.json` adalah **perkiraan** dari dokumentasi AOSP (`verified: false`). Ubah ke `true` setelah build nyata berhasil.
- Android 4.x butuh toolchain lama (JDK 6, Ubuntu 12.04/14.04). Dockerfile sudah disiapkan tetapi **belum pernah dijalankan**; kemungkinan butuh penyesuaian per versi.
- Build AOSP tidak muat di runner GitHub gratis. Butuh VPS/self-hosted: 100-400 GB disk, 16-32 GB RAM.
- Image goldfish/ranchu butuh emulator Google atau fork QEMU-nya; QEMU biasa tidak cukup. Hasil recon akan menunjukkan mana yang benar-benar booting.
- Tes booting di runner tanpa KVM sangat lambat atau gagal untuk x86.
