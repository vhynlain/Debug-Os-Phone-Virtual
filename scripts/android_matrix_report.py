#!/usr/bin/env python3
"""Perencana matriks + penyusun laporan untuk android-exec-matrix.yml.

  android_matrix_report.py plan "<apis>" "<targetSdks>"   -> cetak baris `matrix=...` (JSON)
  android_matrix_report.py report <folder> [keluaran.md]  -> MATRIX.md dari folder matrix-*/
"""
import json
import pathlib
import sys

# Urutan kolom tabel: (judul, kunci KV). Kunci yang tidak ada ditulis "-".
COLS = [
    ("domain SELinux", "selinux_domain"),
    ("exec sh", "exec.system"),
    ("exec data", "exec.datadir"),
    ("exec via linker", "sbx.exec_linker"),
    ("seccomp", "sbx.seccomp"),
    ("RWX", "sbx.mmap_rwx"),
    ("memfd", "sbx.memfd"),
    ("unix bind", "sbx.unix_bind"),
    ("ping binder", "ping.binder"),
]


def plan(apis, tsdks):
    a = [int(x) for x in apis.replace(" ", "").split(",") if x]
    t = [int(x) for x in tsdks.replace(" ", "").split(",") if x]
    if not a or not t:
        sys.exit("apis dan targetSdks tidak boleh kosong")
    m = {"include": [{"api": x, "tsdk": y} for x in sorted(a) for y in sorted(t)]}
    if len(m["include"]) > 60:
        sys.exit("terlalu banyak kombinasi (maks 60)")
    print("matrix=" + json.dumps(m, separators=(",", ":")))
    print("tsdks=" + json.dumps(sorted(t), separators=(",", ":")))


def short(v, n=34):
    v = "-" if v is None else str(v)
    return v if len(v) <= n else v[: n - 1] + "~"


def load(folder):
    rows = []
    for meta in sorted(pathlib.Path(folder).rglob("meta.json")):
        d = json.loads(meta.read_text())
        res = meta.parent / "result.json"
        kv = json.loads(res.read_text()) if res.exists() else {}
        rows.append((d, kv))
    rows.sort(key=lambda r: (int(r[0].get("api", 0)), int(r[0].get("target_sdk", 0))))
    return rows


def verdict(d, kv):
    """Satu kalimat per baris. Hanya menyatakan apa yang terukur."""
    if d.get("status") != "ok":
        return f"tidak ada data ({d.get('status')})"
    parts = []
    ed = kv.get("exec.datadir")
    el = kv.get("sbx.exec_linker")
    if ed == "OK":
        parts.append("exec langsung dari folder data: BOLEH")
    elif el == "OK":
        parts.append("exec langsung DITOLAK, tetapi lewat linker: BOLEH")
    elif ed is not None:
        parts.append(f"exec dari folder data DITOLAK ({ed}; linker={el})")
    return "; ".join(parts) or "-"


def report(folder, out=None):
    rows = load(folder)
    L = ["# Matriks Android: exec, seccomp, binder (emulator x86_64 GitHub)", "",
         "Sumber: emulator AOSP/Google x86_64, **bukan** HP nyata. Aturan SELinux AOSP berlaku, "
         "tetapi kernel dan vendor HP bisa beda. Anggap ini batas bawah bukti, bukan jaminan.", ""]
    head = ["API", "Android", "targetSdk"] + [c[0] for c in COLS] + ["status"]
    L.append("| " + " | ".join(head) + " |")
    L.append("|" + "---|" * len(head))
    for d, kv in rows:
        cells = [d.get("api", "?"), d.get("release", "?"), d.get("target_sdk", "?")]
        cells += [short(kv.get(k)) for _, k in COLS]
        cells.append(d.get("status", "?"))
        L.append("| " + " | ".join(str(c) for c in cells) + " |")
    L += ["", "## Bacaan per baris", ""]
    for d, kv in rows:
        L.append(f"- API {d.get('api')} / targetSdk {d.get('target_sdk')}: {verdict(d, kv)}")
    L += ["", "## Catatan", "",
          "- `exec data` = execve langsung pada salinan biner di `filesDir` (Uji 4). `exec via linker` = "
          "`/system/bin/linker64 <biner>` (Uji 5), cara loader Twoyi menjalankan `init`.",
          "- `seccomp` 2 = filter BPF aktif pada proses app. Filter zygote ada sejak Android 8; "
          "daftar syscall yang diblok berubah antar versi.",
          "- `-` = kunci tidak ada di hasil (uji dilewati atau app mati)."]
    text = "\n".join(L) + "\n"
    if out:
        pathlib.Path(out).write_text(text)
    print(text)


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "plan":
        plan(sys.argv[2], sys.argv[3])
    elif len(sys.argv) >= 3 and sys.argv[1] == "report":
        report(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
    else:
        sys.exit(__doc__)
