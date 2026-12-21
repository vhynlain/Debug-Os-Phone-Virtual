# Uji mutasi harness

| mutan | selisih terdeteksi | status |
|---|---|---|
| join: batas -1 | 1 | tertangkap |
| komponen >255 bukan >254 | 11 | tertangkap |
| titik akhir dibuang | 15 | tertangkap |
| pop tanpa slash sisa | 40 | tertangkap |
| slash penutup hilang | 180 | tertangkap |
| ENOTDIR salah | 26 | tertangkap |
| /dev/log tidak diterjemah | 7 | tertangkap |
| logdw dihapus | 2 | tertangkap |
| /sys/class/android_usb | 8 | tertangkap |
| strstr rootfs dihapus | 33 | tertangkap |
| compare: slash akhir b | 225 | tertangkap |
| cwd relatif salah | 61 | tertangkap |
| dirfd gagal bukan EBADF | 25 | tertangkap |

**13 dari 13 mutan tertangkap.**
