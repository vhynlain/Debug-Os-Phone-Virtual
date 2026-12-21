// Uji 5: apa yang boleh dilakukan proses app biasa. ASCII murni.
// Tidak memakai binder. Fokus: exec lewat linker, seccomp, syscall yang dibutuhkan guest.
#include "sandbox_probe.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <functional>
#include <string>

#ifndef __NR_memfd_create
#if defined(__aarch64__)
#define __NR_memfd_create 279
#elif defined(__x86_64__)
#define __NR_memfd_create 319
#elif defined(__arm__)
#define __NR_memfd_create 385
#elif defined(__i386__)
#define __NR_memfd_create 356
#endif
#endif

extern "C" char** environ;

namespace {

struct Out {
    std::string s;
    void p(const char* fmt, ...) __attribute__((format(printf, 2, 3))) {
        char buf[1024];
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(buf, sizeof buf, fmt, ap);
        va_end(ap);
        s += buf;
        s += '\n';
    }
};

std::string errname(int e) {
    switch (e) {
        case 0: return "OK";
        case EPERM: return "EPERM";
        case EACCES: return "EACCES";
        case ENOSYS: return "ENOSYS";
        case EINVAL: return "EINVAL";
        case ENOENT: return "ENOENT";
        case ENOMEM: return "ENOMEM";
        case EBUSY: return "EBUSY";
        case ENODEV: return "ENODEV";
        case EOPNOTSUPP: return "EOPNOTSUPP";
        case EROFS: return "EROFS";
        case EAFNOSUPPORT: return "EAFNOSUPPORT";
        case EADDRINUSE: return "EADDRINUSE";
        default: {
            char b[24];
            snprintf(b, sizeof b, "errno%d", e);
            return b;
        }
    }
}

std::string read_status_field(const char* key) {
    FILE* f = fopen("/proc/self/status", "r");
    if (!f) return "tidak-terbaca";
    char line[256];
    size_t kl = strlen(key);
    std::string v = "tidak-ada";
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, key, kl) == 0 && line[kl] == ':') {
            char* p = line + kl + 1;
            while (*p == ' ' || *p == '\t') p++;
            v = p;
            while (!v.empty() && (v.back() == '\n' || v.back() == '\r')) v.pop_back();
            break;
        }
    }
    fclose(f);
    return v;
}

// Jalankan fn di proses anak. Hasil: "OK", nama errno, "SIGxxx", atau "TIMEOUT".
// fn mengembalikan 0 untuk sukses, atau nilai errno (1..120) untuk gagal.
std::string in_child(const std::function<int()>& fn, int timeout_s = 4) {
    int pfd[2];
    if (pipe(pfd) != 0) return "pipe-gagal";
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return "fork-" + errname(errno);
    }
    if (pid == 0) {
        close(pfd[0]);
        int r = fn();
        unsigned char c = (unsigned char)(r & 0xff);
        ssize_t w = write(pfd[1], &c, 1);
        (void)w;
        _exit(0);
    }
    close(pfd[1]);
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int status = 0;
    bool done = false;
    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) { done = true; break; }
        struct timespec t1;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if (t1.tv_sec - t0.tv_sec >= timeout_s) break;
        usleep(20000);
    }
    if (!done) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        close(pfd[0]);
        return "TIMEOUT";
    }
    std::string res;
    if (WIFSIGNALED(status)) {
        int sg = WTERMSIG(status);
        res = (sg == SIGSYS) ? "SIGSYS(seccomp)" : (std::string("sinyal") + std::to_string(sg));
    } else {
        unsigned char c = 255;
        ssize_t n = read(pfd[0], &c, 1);
        res = (n == 1) ? errname(c) : "tanpa-hasil";
    }
    close(pfd[0]);
    return res;
}

bool copy_file(const char* src, const char* dst) {
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) return false;
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (out < 0) { close(in); return false; }
    char buf[65536];
    ssize_t n;
    bool ok = true;
    while ((n = read(in, buf, sizeof buf)) > 0) {
        if (write(out, buf, (size_t)n) != n) { ok = false; break; }
    }
    close(in);
    close(out);
    chmod(dst, 0755);
    return ok;
}

// execve argv di anak. Mengembalikan 0 bila exec berhasil DAN anak keluar dengan kode 0.
// Bila exec gagal, mengembalikan errno-nya. Bila exec berhasil tetapi program gagal, 120 + (kode & 7).
int exec_and_wait(const char* path, char* const argv[]) {
    int ep[2];
    if (pipe2(ep, O_CLOEXEC) != 0) return errno;
    pid_t pid = fork();
    if (pid < 0) return errno;
    if (pid == 0) {
        close(ep[0]);
        execve(path, argv, environ);
        int e = errno;
        ssize_t w = write(ep[1], &e, sizeof e);
        (void)w;
        _exit(127);
    }
    close(ep[1]);
    int e = 0;
    ssize_t n = read(ep[0], &e, sizeof e);
    close(ep[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    if (n == (ssize_t)sizeof e) return e ? e : EINVAL;
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return 0;
    if (WIFSIGNALED(st)) return 126;
    return 120 + (WEXITSTATUS(st) & 7);
}

std::string exec_result_name(int r) {
    if (r == 126) return "exec-OK-tapi-program-mati-sinyal";
    if (r >= 120) return "exec-OK-tapi-program-gagal-kode" + std::to_string(r - 120);
    return errname(r);
}

}  // namespace

namespace bp {

std::string test5_sandbox(const std::string& files_dir) {
    Out o;
    o.p("== UJI 5: sandbox app (seccomp, exec lewat linker, syscall guest) ==");
    o.p("Tujuan: memastikan desain rootfs-di-folder-data + loader masih hidup di versi Android ini.");

    // 5a. seccomp / no_new_privs
    std::string sc = read_status_field("Seccomp");
    std::string scf = read_status_field("Seccomp_filters");
    std::string nnp = read_status_field("NoNewPrivs");
    o.p("-- 5a. status proses ini");
    o.p("   Seccomp=%s Seccomp_filters=%s NoNewPrivs=%s", sc.c_str(), scf.c_str(), nnp.c_str());
    o.p("   (Seccomp 2 = ada filter BPF; Seccomp_filters = jumlah filter; kolom baru hanya ada di kernel >= 4.17)");
    o.p("KV sbx.seccomp=%s", sc.c_str());
    o.p("KV sbx.seccomp_filters=%s", scf.c_str());
    o.p("KV sbx.nonewprivs=%s", nnp.c_str());

    // 5b. exec biner di folder data, langsung dan lewat linker
    o.p("-- 5b. exec biner di folder data app");
    std::string bin = files_dir + "/sbx_sh";
    const char* linker = nullptr;
    if (access("/system/bin/linker64", X_OK) == 0) linker = "/system/bin/linker64";
    else if (access("/system/bin/linker", X_OK) == 0) linker = "/system/bin/linker";
    o.p("   linker pembanding: %s", linker ? linker : "tidak-ada");
    if (!copy_file("/system/bin/sh", bin.c_str())) {
        o.p("   salin /system/bin/sh ke folder data GAGAL (%s)", errname(errno).c_str());
        o.p("KV sbx.exec_direct=salin-gagal");
        o.p("KV sbx.exec_linker=salin-gagal");
    } else {
        char* const a1[] = {(char*)bin.c_str(), (char*)"-c", (char*)"exit 0", nullptr};
        int r1 = exec_and_wait(bin.c_str(), a1);
        o.p("   langsung   : execve(%s) -> %s", bin.c_str(), exec_result_name(r1).c_str());
        o.p("KV sbx.exec_direct=%s", exec_result_name(r1).c_str());
        if (linker) {
            char* const a2[] = {(char*)linker, (char*)bin.c_str(), (char*)"-c", (char*)"exit 0", nullptr};
            int r2 = exec_and_wait(linker, a2);
            o.p("   via linker : execve(%s %s) -> %s", linker, bin.c_str(), exec_result_name(r2).c_str());
            o.p("KV sbx.exec_linker=%s", exec_result_name(r2).c_str());
        } else {
            o.p("KV sbx.exec_linker=tanpa-linker");
        }
        unlink(bin.c_str());
    }

    // 5c. memori: JIT / hook inline butuh RWX atau mprotect
    o.p("-- 5c. memori dan fd anonim");
    std::string r;
    r = in_child([] {
        void* p = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        return p == MAP_FAILED ? errno : 0;
    });
    o.p("   mmap anon RWX        : %s", r.c_str());
    o.p("KV sbx.mmap_rwx=%s", r.c_str());
    r = in_child([] {
        void* p = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return errno;
        memset(p, 0, 16);
        return mprotect(p, 4096, PROT_READ | PROT_EXEC) == 0 ? 0 : errno;
    });
    o.p("   mprotect RW -> RX    : %s", r.c_str());
    o.p("KV sbx.mprotect_rx=%s", r.c_str());
#ifdef __NR_memfd_create
    r = in_child([] {
        long fd = syscall(__NR_memfd_create, "sbx", 0);
        if (fd < 0) return errno;
        close((int)fd);
        return 0;
    });
#else
    r = "arsitektur-tak-dikenal";
#endif
    o.p("   memfd_create         : %s", r.c_str());
    o.p("KV sbx.memfd=%s", r.c_str());

    // 5d. syscall pembatas isolasi (guest memakainya bila ingin chroot/namespace asli)
    o.p("-- 5d. syscall isolasi (opsional; desain Twoyi tidak memakainya)");
    r = in_child([] { return ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == 0 ? 0 : errno; });
    o.p("   ptrace(TRACEME)      : %s", r.c_str());
    o.p("KV sbx.ptrace_traceme=%s", r.c_str());
    r = in_child([] { return chroot("/") == 0 ? 0 : errno; });
    o.p("   chroot(\"/\")          : %s", r.c_str());
    o.p("KV sbx.chroot=%s", r.c_str());
    r = in_child([] { return unshare(CLONE_NEWUSER) == 0 ? 0 : errno; });
    o.p("   unshare(NEWUSER)     : %s", r.c_str());
    o.p("KV sbx.unshare_user=%s", r.c_str());
    r = in_child([] { return unshare(CLONE_NEWNS) == 0 ? 0 : errno; });
    o.p("   unshare(NEWNS)       : %s", r.c_str());
    o.p("KV sbx.unshare_mnt=%s", r.c_str());
    // Aman: mount hanya dicoba di namespace anak yang privat (unshare dulu, propagasi dimatikan),
    // dan tmpfs dipasang di subfolder milik app, bukan di "/". Jangan pernah me-remount "/".
    std::string mdir = files_dir + "/sbx_mnt";
    mkdir(mdir.c_str(), 0700);
    r = in_child([mdir] {
        if (unshare(CLONE_NEWNS) != 0) return errno;  // tanpa namespace privat, jangan mount apa pun
        if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) return errno;
        return mount("tmpfs", mdir.c_str(), "tmpfs", 0, nullptr) == 0 ? 0 : errno;
    });
    rmdir(mdir.c_str());
    o.p("   mount tmpfs (ns privat): %s", r.c_str());
    o.p("KV sbx.mount=%s", r.c_str());

    // 5e. socket unix di folder data (jalur transport vbinder / renderer / input)
    o.p("-- 5e. socket unix di folder data app");
    std::string sp = files_dir + "/sbx.sock";
    r = in_child([sp] {
        unlink(sp.c_str());
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s < 0) return errno;
        struct sockaddr_un a;
        memset(&a, 0, sizeof a);
        a.sun_family = AF_UNIX;
        if (sp.size() >= sizeof a.sun_path) { close(s); return (int)ENAMETOOLONG; }
        memcpy(a.sun_path, sp.c_str(), sp.size());
        int rc = bind(s, (struct sockaddr*)&a, sizeof a);
        int e = errno;
        if (rc == 0) rc = listen(s, 1) == 0 ? 0 : -1, e = errno;
        close(s);
        unlink(sp.c_str());
        return rc == 0 ? 0 : e;
    });
    o.p("   bind+listen AF_UNIX  : %s  (%s)", r.c_str(), sp.c_str());
    o.p("   panjang path: %zu (batas sun_path = %zu)", sp.size(), sizeof(((struct sockaddr_un*)0)->sun_path));
    o.p("KV sbx.unix_bind=%s", r.c_str());
    o.p("KV sbx.sock_path_len=%zu", sp.size());
    return o.s;
}

}  // namespace bp
