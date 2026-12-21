#include "tp.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

#define MAXLEN 0x23f            /* 575 */
#define ROOTLEN 26

/* compare_paths: 0 sama, 1 a induk dari b, 2 a di dalam b, 3 tidak berhubungan.
 * Slash penutup (satu) diabaikan; pembandingan per-komponen, bukan sekadar awalan. */
int tp_compare_paths(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    if (la == 0 || lb == 0) return 3;
    if (a[la - 1] == '/') la--;
    if (b[lb - 1] == '/') lb--;
    char c = (la < lb) ? b[la] : a[lb];
    if (c != '/' && c != 0) return 3;
    size_t m = la < lb ? la : lb;
    if (strncmp(a, b, m) != 0) return 3;
    if (la > lb) return 2;
    return la != lb ? 1 : 0;
}
static int in(const char *p, const char *e) { int r = tp_compare_paths(p, e); return r == 0 || r == 2; }

int tp_is_need_translate(const char *p) {
    if (!p) return 0;
    if (strstr(p, TP_ROOTFS)) return 0;          /* sudah berawalan rootfs: jangan dua kali */
    if (in(p, "/proc")) return 0;
    int r = tp_compare_paths(p, "/dev");
    if (r == 0) return 0;
    if (r == 2) {                                /* di dalam /dev */
        if (tp_compare_paths(p, "/dev/.coldboot_done") == 0) return 1;
        if (in(p, "/dev/__properties__")) return 1;
        if (in(p, "/dev/input")) return 1;
        if (tp_compare_paths(p, "/dev/__kmsg__") == 0) return 1;
        if (tp_compare_paths(p, "/dev/__kmsg2__") == 0) return 1;
        if (in(p, "/dev/log")) return 1;
        if (tp_compare_paths(p, "/dev/socket/logd") == 0) return 0;
        if (tp_compare_paths(p, "/dev/socket/logdw") == 0) return 0;
        if (tp_compare_paths(p, "/dev/socket/logdr") == 0) return 0;
        if (in(p, "/dev/socket")) return 1;
        if (in(p, "/dev/socket/log")) return 1;
        if (in(p, "/dev/vbinder")) return 1;
        if (in(p, "/dev/vndbinder")) return 1;
        if (in(p, "/dev/hwbinder")) return 1;
        return in(p, "/dev/vid");
    }
    if (!in(p, "/sys")) return 1;                /* di luar /proc /dev /sys: selalu masuk rootfs */
    if (in(p, "/sys/fs/selinux")) return 1;
    return in(p, "/sys/class/android_usb");
}

/* ---- join_paths(2, out, a, b): gabung dengan tepat satu '/' di sambungan ---- */
static int join2(char *out, const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    if (la + 1 > TP_PATH_MAX) return -ENAMETOOLONG;
    memmove(out, a, la + 1);                     /* a boleh sama dengan out */
    if (la == 0) {                               /* elemen pertama: salin apa adanya */
        if (lb + 1 > MAXLEN) return -ENAMETOOLONG;
        memcpy(out, b, lb + 1); return 0;
    }
    if (out[la - 1] == '/' && b[0] == '/') {     /* dua slash: buang satu */
        if (lb + la > MAXLEN) return -ENAMETOOLONG;
        memcpy(out + la, b + 1, lb); return 0;
    }
    if (out[la - 1] == '/' || b[0] == '/') {     /* sudah ada satu slash */
        if (lb + la + 1 > MAXLEN) return -ENAMETOOLONG;
        memcpy(out + la, b, lb + 1); return 0;
    }
    if (lb + la + 2 > MAXLEN) return -ENAMETOOLONG;  /* perlu menyisipkan '/' */
    out[la] = '/'; memcpy(out + la + 1, b, lb + 1); return 0;
}

/* buang komponen terakhir dari out, sisakan slash di belakang induknya */
static void pop(char *out) {
    size_t l = strlen(out);
    if (l > 1 && out[l - 1] == '/') out[--l] = 0;
    while (l > 1 && out[l - 1] != '/') l--;
    out[l] = 0;
    if (l == 0) { out[0] = '/'; out[1] = 0; }
}

static int canon(const char *in, char *out, unsigned flags, size_t floor_len) {
    if (strnlen(in, TP_PATH_MAX) > MAXLEN) return -ENAMETOOLONG;
    char comp[256], tmp[TP_PATH_MAX];
    const char *p = in;
    out[0] = '/'; out[1] = 0;
    for (;;) {
        while (*p == '/') p++;
        if (*p == 0) return 0;
        const char *s = p;
        while (*p && *p != '/') p++;
        size_t len = (size_t)(p - s);
        if (len > 254) return -ENAMETOOLONG;
        memcpy(comp, s, len); comp[len] = 0;
        int slash = (*p == '/');
        while (*p == '/') p++;
        int last = (*p == 0);
        if (!strcmp(comp, ".")) {
            if (!last) continue;
            if (flags & TP_DROP_DOT) { if (slash && strcmp(out, "/")) { /* tetap beri slash penutup */ } continue; }
        } else if (!strcmp(comp, "..")) {
            if ((flags & TP_CLAMP_ROOT) && strlen(out) <= floor_len + 1) continue;
            pop(out);
            continue;
        }
        int r = join2(tmp, out, comp);
        if (r) return r;
        strcpy(out, tmp);
        if (last && slash && strcmp(comp, ".")) {
            size_t l = strlen(out);
            if (l + 1 > MAXLEN) return -ENAMETOOLONG;
            out[l] = '/'; out[l + 1] = 0;
        }
    }
}

int tp_translate_path(const tp_ops *ops, char *out, int dirfd, const char *path, int follow, unsigned flags) {
    (void)follow;   /* di libc asli, cabang resolusi symlink adalah kode mati; lihat SPEC bagian 4 */
    char base[TP_PATH_MAX], joined[TP_PATH_MAX];
    if (path[0] == '/') {
        strcpy(base, TP_ROOTFS);
    } else if (dirfd == TP_AT_FDCWD) {
        int r = ops->getcwd(ops->ctx, base, TP_PATH_MAX);
        if (r < 0) return r;
    } else {
        char pp[32];
        int n = snprintf(pp, sizeof pp, "/proc/%d/fd/%d", ops->getpid(ops->ctx), dirfd);
        if (n > 31) return -EBADF;
        ssize_t r = ops->readlink(ops->ctx, pp, base, TP_PATH_MAX);
        if (r < 0) return -EBADF;
        if (r >= TP_PATH_MAX) return -ENAMETOOLONG;
        base[r] = 0;
        if (base[0] != '/') return -ENOTDIR;     /* mis. "pipe:[123]" / "socket:[45]" */
    }
    int r = join2(joined, base, path);
    if (r) return r;
    r = canon(joined, out, flags, ROOTLEN);
    return r < 0 ? r : 0;
}
