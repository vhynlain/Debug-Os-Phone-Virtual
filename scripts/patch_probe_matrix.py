#!/usr/bin/env python3
"""Tempel Uji 5 (sandbox) + mode autorun + ABI x86_64 ke app uji binder (Test-os).

Pemakaian:  python3 scripts/patch_probe_matrix.py <folder-app-uji>
Folder itu berisi app/, build.gradle.kts, dst. Idempoten: aman dijalankan dua kali.
Setiap penggantian memakai jangkar teks; bila jangkar tidak ditemukan, skrip BERHENTI (kode 2)
supaya perubahan di sumber app tidak diam-diam menghasilkan APK yang salah.
"""
import pathlib
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent


def sub(path, old, new, marker=None):
    """Ganti `old` (harus tepat satu kali) dengan `new`. `marker` = teks yang menandakan sudah dipatch."""
    s = path.read_text(encoding="utf-8")
    if marker and marker in s:
        print(f"  lewati (sudah): {path.name}: {marker[:50]!r}")
        return
    n = s.count(old)
    if n != 1:
        sys.exit(f"GAGAL {path}: jangkar ditemukan {n}x (harus 1x): {old[:70]!r}")
    path.write_text(s.replace(old, new), encoding="utf-8")
    print(f"  ok: {path.name}: {old[:50]!r}")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    root = pathlib.Path(sys.argv[1])
    cpp = root / "app/src/main/cpp"
    jv = root / "app/src/main/java/com/vhynlain/bindertest"
    for need in (cpp / "CMakeLists.txt", cpp / "jni_bridge.cpp", jv / "NativeProbe.java",
                 jv / "MainActivity.java", root / "app/build.gradle.kts"):
        if not need.exists():
            sys.exit(f"tidak ada: {need}")

    # 1. sumber uji 5
    for f in ("sandbox_probe.cpp", "sandbox_probe.h"):
        shutil.copy(HERE / "probe_sandbox" / f, cpp / f)
    print("  ok: sandbox_probe.{cpp,h} disalin")

    # 2. CMake
    sub(cpp / "CMakeLists.txt", "jni_bridge.cpp binder_probe.cpp)",
        "jni_bridge.cpp binder_probe.cpp sandbox_probe.cpp)", marker="sandbox_probe.cpp")

    # 3. JNI
    sub(cpp / "jni_bridge.cpp", '#include "binder_probe.h"\n',
        '#include "binder_probe.h"\n#include "sandbox_probe.h"\n', marker="sandbox_probe.h")
    sub(cpp / "jni_bridge.cpp",
        "    return env->NewStringUTF(r.c_str());\n}\n}\n",
        "    return env->NewStringUTF(r.c_str());\n}\n"
        "JNIEXPORT jstring JNICALL FN(test5)(JNIEnv* env, jclass, jstring dir) {\n"
        "    const char* d = dir ? env->GetStringUTFChars(dir, nullptr) : nullptr;\n"
        "    std::string r = bp::test5_sandbox(d ? d : \"\");\n"
        "    if (d) env->ReleaseStringUTFChars(dir, d);\n"
        "    return env->NewStringUTF(r.c_str());\n}\n}\n",
        marker="FN(test5)")

    # 4. Java: native
    sub(jv / "NativeProbe.java", "    static native String test4(String filesDir);\n",
        "    static native String test4(String filesDir);\n    static native String test5(String filesDir);\n",
        marker="test5(String")

    # 5. MainActivity
    ma = jv / "MainActivity.java"
    sub(ma, "runAsync(new int[] {0, 1, 2, 3, 4}); }", "runAsync(new int[] {0, 1, 2, 3, 4, 5}); }",
        marker="{0, 1, 2, 3, 4, 5}")
    sub(ma, '        root.addView(button("Uji 4: proses anak + exec", new View.OnClickListener() {\n'
            '            @Override public void onClick(View v) { runAsync(new int[] {4}); }\n        }));\n',
        '        root.addView(button("Uji 4: proses anak + exec", new View.OnClickListener() {\n'
        '            @Override public void onClick(View v) { runAsync(new int[] {4}); }\n        }));\n'
        '        root.addView(button("Uji 5: sandbox (seccomp, linker)", new View.OnClickListener() {\n'
        '            @Override public void onClick(View v) { runAsync(new int[] {5}); }\n        }));\n',
        marker='"Uji 5: sandbox')
    sub(ma, '            default:\n                name = "uji4";',
        '            case 5:\n                name = "uji5";\n'
        '                c = new Callable<String>() {\n'
        '                    @Override public String call() {\n'
        '                        return NativeProbe.test5(getFilesDir().getAbsolutePath());\n'
        '                    }\n                };\n                break;\n'
        '            default:\n                name = "uji4";',
        marker='name = "uji5"')
    # autorun: dipicu `am start --ez autorun true`, dipakai CI tanpa menyentuh layar
    sub(ma, "        setContentView(root);\n",
        "        setContentView(root);\n"
        "        if (getIntent() != null && getIntent().getBooleanExtra(\"autorun\", false)) {\n"
        "            runAsync(new int[] {0, 1, 2, 3, 4, 5});\n        }\n",
        marker='getBooleanExtra("autorun"')
    # ringkasan uji 5
    sub(ma, "        append(sb.toString());\n    }\n\n    private void save() {",
        '        if (kv.containsKey("sbx.exec_direct")) {\n'
        '            sb.append("\\nUji 5 (sandbox):\\n");\n'
        '            String[] ks = {"seccomp", "seccomp_filters", "exec_direct", "exec_linker", "mmap_rwx",\n'
        '                    "mprotect_rx", "memfd", "ptrace_traceme", "chroot", "unshare_user", "unshare_mnt",\n'
        '                    "mount", "unix_bind"};\n'
        '            for (String k : ks) sb.append(String.format(Locale.US, "  %-16s: %s\\n", k, get("sbx." + k)));\n'
        '        }\n'
        "        append(sb.toString());\n    }\n\n    private void save() {",
        marker='Uji 5 (sandbox):')
    # salinan JSON di folder internal: dibaca CI lewat `run-as` (debug APK), tanpa soal izin Android/data
    sub(ma, '            append("Tersimpan: "',
        '            try {\n'
        '                FileOutputStream li = new FileOutputStream(new File(getFilesDir(), "binder-test-latest.json"));\n'
        '                li.write(o.toString(2).getBytes("UTF-8"));\n'
        '                li.close();\n'
        '            } catch (Throwable ignored) { }\n'
        '            append("Tersimpan: "',
        marker="binder-test-latest.json")

    # 6. Gradle: tambah x86_64 (emulator runner GitHub memakai x86_64)
    sub(root / "app/build.gradle.kts", 'listOf("armeabi-v7a", "arm64-v8a")',
        'listOf("armeabi-v7a", "arm64-v8a", "x86_64")', marker='"x86_64"')
    print("selesai")


if __name__ == "__main__":
    main()
