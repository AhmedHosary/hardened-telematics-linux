#!/usr/bin/env bash
# Build U-Boot for QEMU arm64 with the same verified-boot config fragment the
# Yocto layer uses. For CI and quick local tests without a Yocto build.
#   scripts/build-uboot.sh <out-dir>
set -euo pipefail
OUT=${1:?out dir}
HERE=$(cd "$(dirname "$0")/.." && pwd)
VER=v2024.01   # same U-Boot release as Yocto scarthgap
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
src=$(mktemp -d)
git clone -q --depth 1 -b "$VER" https://github.com/u-boot/u-boot.git "$src"
cd "$src"
export CROSS_COMPILE=aarch64-linux-gnu-
make -s qemu_arm64_defconfig
scripts/kconfig/merge_config.sh -m .config "$HERE/meta-tcu/recipes-bsp/u-boot/files/verified-boot.cfg" >/dev/null
make -s olddefconfig
make -s -j"$(nproc)"
cp u-boot.bin "$OUT/"
echo "u-boot.bin written to $OUT"
