// Uji 5: batas sandbox app biasa untuk desain "rootfs di folder data + loader".
// Setiap probe berjalan di proses anak (fork) supaya SIGSYS dari seccomp tidak mematikan app.
// Baris "KV kunci=nilai" dipungut Java untuk ringkasan JSON.
#pragma once
#include <string>

namespace bp {
std::string test5_sandbox(const std::string& files_dir);
}  // namespace bp
