#!/usr/bin/env bash
# Build satu ROM AOSP. Dijalankan di self-hosted runner (butuh docker, git, python3, curl).
# Sinkron source di HOST (repo tool butuh Python 3 modern); kompilasi di dalam CONTAINER era yang cocok.
# Env wajib: AOSP_TAG LUNCH DOCKER_BASE JDK_PKG OUT_NAME API ABI ; opsional: WORK JOBS
set -euo pipefail
WORK="${WORK:-$HOME/aosp-work/$OUT_NAME}"; JOBS="${JOBS:-$(nproc)}"
mkdir -p "$WORK/src" "$WORK/ccache" logs
exec > >(tee -a logs/build.log) 2>&1
echo "## BUILD $OUT_NAME | tag=$AOSP_TAG | lunch=$LUNCH | base=$DOCKER_BASE | jobs=$JOBS"
df -h "$WORK"; free -h

if ! command -v repo >/dev/null; then
  curl -fsSL https://storage.googleapis.com/git-repo-downloads/repo -o "$WORK/repo" && chmod +x "$WORK/repo"
  export PATH="$WORK:$PATH"
fi
cd "$WORK/src"
[ -d .repo ] || repo init -u https://android.googlesource.com/platform/manifest -b "$AOSP_TAG" --depth=1 --no-clone-bundle
repo sync -c -j"${SYNC_JOBS:-8}" --no-tags --no-clone-bundle --fail-fast || repo sync -c -j4 --no-tags --no-clone-bundle
repo manifest -r > "$OLDPWD/logs/manifest-resolved.xml" || true
cd - >/dev/null

docker build -t "aosp-builder:$API" -f docker/Dockerfile.aosp \
  --build-arg BASE="$DOCKER_BASE" --build-arg JDK_PKG="$JDK_PKG" docker/
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e USE_CCACHE=1 -e CCACHE_DIR=/ccache \
  -v "$WORK/src:/src" -v "$WORK/ccache:/ccache" -w /src "aosp-builder:$API" \
  bash -c "export LC_ALL=C; source build/envsetup.sh && lunch $LUNCH && m -j$JOBS"

# Kemas hasil
OUT="$PWD/dist/$OUT_NAME"; mkdir -p "$OUT/kernel"
P=$(ls -d "$WORK"/src/out/target/product/*/ | head -1)
for f in system.img ramdisk.img userdata.img vendor.img system_other.img build.prop android-info.txt; do
  [ -e "$P/$f" ] && cp -v "$P/$f" "$OUT/" || true
done
cp -rv "$WORK"/src/prebuilts/qemu-kernel/* "$OUT/kernel/" 2>/dev/null || true
cp logs/manifest-resolved.xml "$OUT/" 2>/dev/null || true
cat > "$OUT/ROM-INFO.txt" <<INFO
name=$OUT_NAME
api=$API
abi=$ABI
aosp_tag=$AOSP_TAG
lunch=$LUNCH
built=$(date -u +%FT%TZ)
INFO
(cd dist && zip -r "$OUT_NAME.zip" "$OUT_NAME" >/dev/null)
sha256sum "dist/$OUT_NAME.zip" | tee "dist/$OUT_NAME.zip.sha256"
