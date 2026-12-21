/* tp.h: implementasi referensi translate_path (clean-room, dari perilaku yang diamati).
 *
 * Mode PARITY (flags = 0): meniru libc Twoyi 1.0.0-20220321182552 apa adanya, termasuk keanehannya.
 * Mode kita (flags != 0): perbaikan yang SENGAJA berbeda; tiap bendera didokumentasikan di SPEC.
 * Tidak memanggil syscall sendiri: semua akses sistem lewat tp_ops, jadi bisa diuji tanpa device. */
#ifndef TP_H
#define TP_H
#include <stddef.h>
#include <sys/types.h>

#define TP_ROOTFS   "/data/data/io.twoyi/rootfs"   /* di OS kita: dibuat configurable, lihat SPEC */
#define TP_PATH_MAX 576                             /* ukuran buffer keluaran; isi maksimum 575 byte */
#define TP_AT_FDCWD (-100)

/* bendera perbaikan (bukan parity) */
#define TP_CLAMP_ROOT   0x1   /* ".." tidak boleh keluar dari rootfs */
#define TP_DROP_DOT     0x2   /* komponen "." di akhir dibuang, tidak ditulis literal */

typedef struct tp_ops {
    ssize_t (*readlink)(void *ctx, const char *path, char *buf, size_t n); /* >=0 panjang, <0 -errno */
    int     (*getcwd)(void *ctx, char *buf, size_t n);                     /* >=0 ok, <0 -errno */
    int     (*getpid)(void *ctx);
    void    *ctx;
} tp_ops;

/* 1 = path harus diterjemahkan ke rootfs, 0 = biarkan (host) */
int tp_is_need_translate(const char *path);

/* hasil di out (TP_PATH_MAX byte). Return 0 atau -errno (-EBADF, -ENOTDIR, -ENAMETOOLONG). */
int tp_translate_path(const tp_ops *ops, char *out, int dirfd, const char *path, int follow, unsigned flags);

/* terekspos hanya untuk uji */
int tp_compare_paths(const char *a, const char *b);
#endif
