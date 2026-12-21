#!/usr/bin/env bash
# Tes booting image resmi (ARM) di Android Emulator headless.
# CATATAN JUJUR: runner GitHub itu x86. Image ARM jalan lewat emulasi software (lambat, bisa 15-40 menit).
# Tes ini hanya bukti "image ini bisa boot", BUKAN target produk. Target produk = HP ARM kamu.
# Semua log ASLI disimpan utuh: tidak ada teks karangan.
set +e
mkdir -p logs results shots
BOOT_MIN="${BOOT_MIN:-30}"
L=logs/40-boot.log
ts() { date -u +%H:%M:%S; }
say() { echo "[$(ts)] $*" | tee -a "$L"; }

: > "$L"
{
  echo "## STEP 4: tes booting (ARM)"
  echo "Dicari : sys.boot_completed=1 dalam ${BOOT_MIN} menit, dan berapa lama sebenarnya"
  echo "ABI    : $ABI | API: $API | tag: $IMG_TAG"
  echo "Catatan: ABI ARM di runner x86 = emulasi software tanpa KVM (lambat)."
} | tee -a "$L"

export JAVA_HOME="$JAVA_HOME_17_X64"; export PATH="$JAVA_HOME/bin:$PATH"
export ANDROID_HOME=$HOME/android-sdk; export ANDROID_SDK_ROOT=$ANDROID_HOME
export ANDROID_AVD_HOME=$HOME/.android/avd
mkdir -p "$ANDROID_HOME/cmdline-tools" "$ANDROID_AVD_HOME"
curl -fsSL "$SDK_TOOLS_URL" -o /tmp/ct.zip && unzip -q /tmp/ct.zip -d /tmp/ct && mv /tmp/ct/cmdline-tools "$ANDROID_HOME/cmdline-tools/latest"
SM="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
AM="$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager"
ADB="$ANDROID_HOME/platform-tools/adb"
EMU="$ANDROID_HOME/emulator/emulator"
PKG="system-images;android-$API;$IMG_TAG;$ABI"

say "sdkmanager: lisensi"
yes | "$SM" --licenses > logs/41-sdk-licenses.log 2>&1
say "sdkmanager: pasang emulator, platform-tools, $PKG (log penuh: logs/41-sdk-install.log)"
"$SM" --install "emulator" "platform-tools" "$PKG" > logs/41-sdk-install.log 2>&1
SMRC=$?; say "sdkmanager exit=$SMRC"
tr '\r' '\n' < logs/41-sdk-install.log | grep -vE '^\[[= ]*\] +[0-9]+%' | tail -n 20 | tee -a "$L"
SYSDIR="$ANDROID_HOME/system-images/android-$API/$IMG_TAG/$ABI"
if [ ! -d "$SYSDIR" ]; then
  say "GAGAL: folder image tidak ada: $SYSDIR"
  python3 scripts/rec.py "boot=GAGAL: sdkmanager tidak memasang $PKG (exit=$SMRC)"; exit 0
fi
{ echo "--- isi $SYSDIR"; ls -la "$SYSDIR"; } 2>&1 | tee -a "$L"

# ---- AVD: dibuat lalu DIVERIFIKASI. Kalau avdmanager diam-diam gagal, buat manual. ----
say "avdmanager create avd (log penuh: logs/42-avd.log)"
printf 'no\n' | "$AM" --verbose create avd -n t -k "$PKG" --force > logs/42-avd.log 2>&1
AMRC=$?; say "avdmanager exit=$AMRC"; tail -n 15 logs/42-avd.log | tee -a "$L"
if ! "$EMU" -list-avds 2>/dev/null | grep -qx t; then
  say "AVD 't' TIDAK terbentuk oleh avdmanager -> buat manual (config.ini + t.ini)"
  case "$ABI" in arm64-v8a) ARCH=arm64;; armeabi-v7a) ARCH=arm;; *) ARCH=$ABI;; esac
  mkdir -p "$ANDROID_AVD_HOME/t.avd"
  cat > "$ANDROID_AVD_HOME/t.ini" <<INI
avd.ini.encoding=UTF-8
path=$ANDROID_AVD_HOME/t.avd
path.rel=avd/t.avd
target=android-$API
INI
  cat > "$ANDROID_AVD_HOME/t.avd/config.ini" <<INI
AvdId=t
avd.ini.displayname=t
avd.ini.encoding=UTF-8
abi.type=$ABI
hw.cpu.arch=$ARCH
image.sysdir.1=system-images/android-$API/$IMG_TAG/$ABI/
tag.id=$IMG_TAG
tag.display=$IMG_TAG
hw.ramSize=2048
disk.dataPartition.size=2048M
hw.lcd.width=720
hw.lcd.height=1280
hw.lcd.density=320
hw.gpu.enabled=yes
hw.gpu.mode=swiftshader_indirect
hw.keyboard=yes
hw.sdCard=no
PlayStore.enabled=false
showDeviceFrame=no
INI
  python3 scripts/rec.py "avd_dibuat=manual"
else
  python3 scripts/rec.py "avd_dibuat=avdmanager"
fi
{
  echo "--- emulator -version"; "$EMU" -version 2>&1 | head -5
  echo "--- emulator -list-avds"; "$EMU" -list-avds 2>&1
  echo "--- config.ini AVD"; cat "$ANDROID_AVD_HOME/t.avd/config.ini" 2>&1
  echo "--- binari qemu yang ada (menentukan ABI mana yang BISA dijalankan)"; ls "$ANDROID_HOME"/emulator/qemu/*/ 2>&1 | head -20
  echo "--- accel-check"; "$EMU" -accel-check 2>&1 | head -5
} 2>&1 | tee logs/43-emulator-info.log | tee -a "$L" > /dev/null
if ! "$EMU" -list-avds 2>/dev/null | grep -qx t; then
  say "GAGAL: AVD 't' tetap tidak ada setelah dibuat manual"
  python3 scripts/rec.py "boot=GAGAL: AVD tidak bisa dibuat (lihat logs/42-avd.log)"; exit 0
fi

# ---- Jalankan emulator. -show-kernel = log kernel asli ikut ke emulator.log ----
say "jalankan emulator (log penuh: logs/emulator.log, termasuk konsol kernel)"
"$ADB" start-server > logs/44-adb.log 2>&1
"$EMU" -avd t -no-window -no-audio -no-boot-anim -no-snapshot -wipe-data \
  -gpu swiftshader_indirect -accel off -memory 2048 -show-kernel -verbose > logs/emulator.log 2>&1 &
EPID=$!
START=$(date +%s); OK=0; WHY=""; LOGCAT_PID=""; LASTSTAGE="emulator baru dijalankan"
MAXS=$((BOOT_MIN*60)); POLL=15
while :; do
  NOW=$(( $(date +%s) - START ))
  if ! kill -0 $EPID 2>/dev/null; then
    wait $EPID; RC=$?; WHY="emulator mati sendiri (exit=$RC) setelah ${NOW}s"; break
  fi
  DEV=$(timeout 10 "$ADB" devices 2>/dev/null | awk 'NR>1 && $2!=""{print $1":"$2}' | tr '\n' ' ')
  if [ -n "$DEV" ] && [ -z "$LOGCAT_PID" ]; then
    "$ADB" logcat -b all -v threadtime > logs/logcat-live.txt 2>&1 & LOGCAT_PID=$!
    say "device muncul: $DEV -> logcat live direkam"
  fi
  BC=$(timeout 10 "$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')
  BA=$(timeout 10 "$ADB" shell getprop init.svc.bootanim 2>/dev/null | tr -d '\r')
  KL=$(grep -c . logs/emulator.log 2>/dev/null)
  [ -n "$DEV" ] && LASTSTAGE="adb terhubung, boot_completed='${BC}' bootanim='${BA}'" || LASTSTAGE="kernel/init berjalan, adb belum terhubung"
  say "t+${NOW}s | emulator hidup | adb: ${DEV:-belum} | boot_completed=${BC:-?} | bootanim=${BA:-?} | baris emulator.log=$KL"
  if [ "$BC" = "1" ]; then OK=1; break; fi
  if [ "$NOW" -ge "$MAXS" ]; then WHY="timeout ${BOOT_MIN} menit (emulator MASIH hidup; tahap terakhir: $LASTSTAGE)"; break; fi
  sleep $POLL
done
SEC=$(( $(date +%s) - START ))
say "selesai polling: OK=$OK detik=$SEC alasan=${WHY:-boot_completed=1}"

# ---- Kumpulkan bukti (juga saat gagal) ----
timeout 60 "$ADB" logcat -b all -d -v threadtime > logs/logcat.txt 2>&1
timeout 30 "$ADB" shell getprop > logs/getprop.txt 2>&1
timeout 30 "$ADB" exec-out screencap -p > shots/boot.png 2>/dev/null
[ -s shots/boot.png ] || rm -f shots/boot.png
{ echo "--- 60 baris terakhir emulator.log"; tail -n 60 logs/emulator.log; } 2>&1 | tee -a "$L" > /dev/null
if [ $OK = 1 ]; then
  python3 scripts/rec.py "boot=BOOT OK (${SEC}s)" "boot_secs=$SEC"
else
  NOTE=$(grep -iE "panic|fatal|not supported|unsupported|requires|cannot|error|failed" logs/emulator.log | head -3 | tr '\n' ' ' | cut -c1-240)
  python3 scripts/rec.py "boot=GAGAL: $WHY" "boot_secs=$SEC" "boot_note=$NOTE"
fi
timeout 20 "$ADB" emu kill >/dev/null 2>&1; kill $LOGCAT_PID $EPID 2>/dev/null
exit 0
