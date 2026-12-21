#!/usr/bin/env bash
# Dijalankan DI DALAM emulator-runner (adb sudah terhubung ke emulator yang booting).
# Pemakaian: android_matrix_run.sh <apk> <package> <api> <targetSdk> <folder-keluaran>
# Hasil: <keluaran>/result.json (KV dari app), meta.json, logcat.txt, status.txt
set -u
APK="$1"; PKG="$2"; API="$3"; TSDK="$4"; OUT="$5"
mkdir -p "$OUT"
status() { echo "$1" > "$OUT/status.txt"; echo "[matrix api=$API tsdk=$TSDK] $1"; }

adb wait-for-device
# tunggu boot selesai (emulator-runner sudah menunggu, ini hanya pengaman)
for _ in $(seq 1 60); do
  [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && break
  sleep 2
done

{
  echo "release=$(adb shell getprop ro.build.version.release | tr -d '\r')"
  echo "sdk=$(adb shell getprop ro.build.version.sdk | tr -d '\r')"
  echo "abi=$(adb shell getprop ro.product.cpu.abi | tr -d '\r')"
  echo "kernel=$(adb shell uname -r | tr -d '\r')"
  echo "enforce=$(adb shell getenforce 2>/dev/null | tr -d '\r')"
} > "$OUT/device.txt"

if ! adb install -r -t "$APK" > "$OUT/install.log" 2>&1; then
  status "install-gagal"; cat "$OUT/install.log"; exit 0   # exit 0: kegagalan ini ADALAH data matriks
fi

adb logcat -c
adb shell am start -W -n "$PKG/com.vhynlain.bindertest.MainActivity" --ez autorun true \
  > "$OUT/am-start.log" 2>&1

# Tunggu app menulis files/binder-test-latest.json (maks ~3 menit). `run-as` hanya untuk APK debug.
GOT=0
for _ in $(seq 1 90); do
  if adb shell run-as "$PKG" cat files/binder-test-latest.json > "$OUT/result.json" 2> "$OUT/runas.err"; then
    if python3 -c "import json,sys; json.load(open('$OUT/result.json'))" 2>/dev/null; then GOT=1; break; fi
  fi
  sleep 2
done

adb logcat -d -v time > "$OUT/logcat.txt" 2>&1
adb shell "dmesg 2>/dev/null | grep -i -E 'avc|seccomp|audit' | tail -80" > "$OUT/avc.txt" 2>&1 || true
adb logcat -d -b all 2>/dev/null | grep -E 'avc: +denied|SIGSYS|seccomp' | tail -80 >> "$OUT/avc.txt" || true

if [ "$GOT" = "1" ]; then
  status "ok"
else
  rm -f "$OUT/result.json"
  # app mati (crash native) atau tidak sempat menulis: tandai, jangan gagalkan job
  if grep -q 'FATAL EXCEPTION\|Fatal signal' "$OUT/logcat.txt"; then status "app-crash"; else status "tanpa-hasil"; fi
fi
python3 - "$OUT" "$API" "$TSDK" "$PKG" <<'PY'
import json, sys, pathlib
out, api, tsdk, pkg = sys.argv[1:5]
d = {}
for line in pathlib.Path(out, "device.txt").read_text().splitlines():
    if "=" in line:
        k, v = line.split("=", 1); d[k] = v
d.update(api=api, target_sdk=tsdk, package=pkg,
         status=pathlib.Path(out, "status.txt").read_text().strip())
pathlib.Path(out, "meta.json").write_text(json.dumps(d, indent=2))
PY
exit 0
