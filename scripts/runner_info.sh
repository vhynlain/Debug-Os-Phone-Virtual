#!/usr/bin/env bash
mkdir -p logs results shots
{
  echo "## STEP 1: kemampuan runner"
  echo "Dicari : CPU/RAM/disk/KVM"
  echo "Perlu  : KVM -> emulasi x86 cepat; disk >= 250GB -> build AOSP sendiri"
  date -u; uname -a; nproc; free -h; df -h /; df -h /mnt 2>/dev/null; ls -l /dev/kvm 2>&1
} | tee logs/00-runner.log
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
sudo udevadm control --reload-rules; sudo udevadm trigger --name-match=kvm
[ -e /dev/kvm ] && K=yes || K=no
python3 scripts/rec.py "api=$API" "abi=$ABI" "name=$NAME" "bits=$BITS" "kvm=$K" \
  "free_disk_gb=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)"
