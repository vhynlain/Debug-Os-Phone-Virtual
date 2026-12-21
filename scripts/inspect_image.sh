#!/usr/bin/env bash
# Unduh image resmi Google, cek SHA1, periksa isi, build.prop, kernel.
set +e
mkdir -p img logs results
{
  echo "## STEP 3: periksa image resmi"
  echo "Dicari : isi zip, build.prop, versi kernel, format system.img"
  echo "Perlu  : p7zip, file, binutils"
  echo "URL    : $IMG_URL"
  echo "SHA1   : $IMG_SHA (katalog)"
} | tee logs/30-image.log
sudo apt-get install -y -q p7zip-full file cpio 2>&1 | tail -n 3 | tee -a logs/30-image.log
curl -fsSL --retry 3 -o img.zip "$IMG_URL"; echo "curl exit=$?" | tee -a logs/30-image.log
GOT=$(sha1sum img.zip | cut -d' ' -f1)
if [ "$GOT" = "$IMG_SHA" ]; then OKS=ya; else OKS="tidak (dapat $GOT)"; fi
echo "SHA1 cocok: $OKS" | tee -a logs/30-image.log
python3 scripts/rec.py "image_sha_ok=$OKS" "image_downloaded=$([ -s img.zip ] && echo ya || echo tidak)"
unzip -q -o img.zip -d img
{
  echo "--- isi:"; find img -type f -printf '%10s  %p\n' | sort -k2
  for f in $(find img -name source.properties); do echo "--- $f"; cat "$f"; done
  for f in $(find img -type f \( -name '*.img' -o -name 'kernel*' -o -name 'ramdisk*' \)); do
    echo "--- $f"; file -b "$f"
  done
} 2>&1 | tee -a logs/30-image.log
# build.prop: SUMBER UTAMA = build.prop yang ada langsung di dalam zip image (ada di semua era).
# Cadangan = ekstrak dari system.img (hanya jalan untuk ext4/GPT; YAFFS Android 4 tidak bisa dibaca 7z).
SYS=$(find img -name system.img | head -1)
P=$(find img -maxdepth 3 -name build.prop | head -1)
SRC="build.prop di dalam zip"
if [ -z "$P" ] && [ -n "$SYS" ]; then
  { echo "--- 7z l $SYS"; 7z l "$SYS" | head -40; } 2>&1 | tee -a logs/30-image.log
  mkdir -p img/_prop
  7z e -y -oimg/_prop "$SYS" build.prop system/build.prop >/dev/null 2>&1
  P=$(find img/_prop -name build.prop | head -1); SRC="build.prop dari system.img"
fi
if [ -n "$P" ]; then
  echo "--- $SRC: $P" | tee -a logs/30-image.log
  cat "$P" | tee -a logs/30-image.log > /dev/null
  grep -hE "^ro\.(system\.)?(build\.(version\.(release|sdk|security_patch)|fingerprint|type|tags)|product\.cpu\.(abi|abilist|abilist32|abilist64)|zygote)=" "$P" | tee -a logs/30-image.log
  # Android 12+ memakai kunci ro.system.* ; Android lama memakai ro.* biasa. Ambil yang ada.
  gp() { for k in "$@"; do v=$(grep -hm1 "^$k=" "$P" | cut -d= -f2-); [ -n "$v" ] && { echo "$v"; return; }; done; }
  A32=$(gp ro.product.cpu.abilist32 ro.system.product.cpu.abilist32)
  A64=$(gp ro.product.cpu.abilist64 ro.system.product.cpu.abilist64)
  [ -z "$A32" ] && SUP32="TIDAK (64-bit murni)" || SUP32="ya ($A32)"
  python3 scripts/rec.py \
    "system_release=$(gp ro.build.version.release ro.system.build.version.release)" \
    "system_sdk=$(gp ro.build.version.sdk ro.system.build.version.sdk)" \
    "system_abi=$(gp ro.product.cpu.abi)" \
    "system_abilist=$(gp ro.product.cpu.abilist ro.system.product.cpu.abilist)" \
    "abilist32=$A32" "abilist64=$A64" "dukung_app_32bit=$SUP32" \
    "zygote=$(gp ro.zygote)" \
    "fingerprint=$(gp ro.build.fingerprint ro.system.build.fingerprint)" \
    "build_prop_source=$SRC"
else
  echo "build.prop TIDAK ditemukan (zip maupun system.img)" | tee -a logs/30-image.log
  python3 scripts/rec.py "build_prop_source=tidak ditemukan"
fi
SFS=$(file -b "$SYS" 2>/dev/null | cut -c1-120)
python3 scripts/rec.py "system_img_format=$SFS"
# Kernel: kernel-ranchu (Android 5+), kernel-qemu (Android 4 / ARM). Versi dibaca dari header (file) lalu isi (dekompres).
for K in $(find img -maxdepth 3 -type f \( -name 'kernel-*' -o -name 'Image' -o -name 'zImage' \) | sort); do
  FV=$(file -b "$K" | grep -oE 'version [^ ,]+' | head -1)
  PV=$(python3 scripts/kernel_version.py "$K")
  echo "kernel $K | file: ${FV:-(tidak ada)} | isi: ${PV:-(tidak terbaca)}" | tee -a logs/30-image.log
  KV="${PV:-$FV}"
  python3 scripts/rec.py "kernel_$(basename "$K" | tr -c 'a-zA-Z0-9\n' _)=${KV:0:100}"
  [ -n "$KV" ] && python3 scripts/rec.py "kernel_version=${KV:0:100}"
done
rm -rf img img.zip
