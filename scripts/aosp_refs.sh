#!/usr/bin/env bash
# Ambil daftar tag/branch AOSP SEKALI (supaya googlesource tidak dibanjiri job paralel).
mkdir -p catalog/aosp
lsr() {
  n="$1"; u="$2"; shift 2
  for i in 1 2 3; do
    if git ls-remote "$@" "$u" > "catalog/aosp/$n.txt" 2> "catalog/aosp/$n.err"; then
      echo "OK     $n ($(wc -l < catalog/aosp/$n.txt) baris)"; return
    fi
    sleep $((i*10))
  done
  echo "GAGAL  $n"; cat "catalog/aosp/$n.err"
}
G=https://android.googlesource.com
echo "## STEP: daftar sumber AOSP"
echo "Dicari : tag rilis tiap Android, kernel goldfish/virtual-device, prebuilt qemu-kernel, cuttlefish"
lsr manifest-tags        $G/platform/manifest                    --tags
lsr manifest-heads       $G/platform/manifest                    --heads
lsr goldfish-heads       $G/kernel/goldfish                      --heads
lsr common-heads         $G/kernel/common                        --heads
lsr virtual-device-heads $G/kernel/common-modules/virtual-device --heads
lsr cuttlefish-tags      $G/device/google/cuttlefish             --tags
lsr qemu-kernel-tags     $G/platform/prebuilts/qemu-kernel       --tags
lsr qemu-heads           $G/platform/external/qemu               --heads
