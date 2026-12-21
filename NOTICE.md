# NOTICE — lisensi pihak ketiga

Repo ini **tidak memuat** kode Twoyi, AndroidP7zip, atau kode aplikasi lain. Isinya hanya skrip dan konfigurasi milik repo ini (Apache-2.0, lihat `LICENSE`).

Komponen yang **dijalankan atau diunduh** saat workflow berjalan (tidak disalin ke repo):

| Komponen | Lisensi | Catatan |
|---|---|---|
| AOSP (Android Open Source Project) | Apache-2.0 (sebagian komponen lain: GPL-2.0, BSD, dll. per proyek) | Hasil build wajib menyertakan lisensi tiap komponen. Folder `NOTICE`/`MODULE_LICENSE_*` ada di source AOSP. |
| Kernel Linux (goldfish, common) | GPL-2.0 | Bila kernel didistribusikan, source dan konfigurasinya wajib tersedia. |
| QEMU | GPL-2.0 | Sama seperti di atas bila biner didistribusikan. |
| Android SDK system images (Google) | **Android Software Development Kit License Agreement** | Dipakai HANYA untuk recon/uji di CI. **Jangan** mendistribusikan ulang image ini di dalam aplikasimu tanpa membaca syarat lisensinya. Untuk ROM yang kamu bagikan, build sendiri dari source AOSP. |
| Google Mobile Services / Play Store | Proprietari | Bukan bagian AOSP. Tidak disertakan. |

Catatan: nama dan logo "Android" adalah merek dagang Google.
