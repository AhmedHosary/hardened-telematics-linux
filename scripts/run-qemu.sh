#!/usr/bin/env bash
# Boot the TCU image in QEMU through the verified boot chain.
#
#   scripts/run-qemu.sh <signed-dir> <rootfs.ext4> [boot.img]
#
# <signed-dir> is the output of sign-fit.sh. Pass another boot.img to try a
# tampered or unsigned kernel.
set -euo pipefail
SIGNED=${1:?signed dir}
ROOTFS=${2:?rootfs ext4}
BOOTIMG=${3:-$SIGNED/boot.img}

exec qemu-system-aarch64 -machine virt -cpu cortex-a57 -m 1024 -smp 2 -nographic \
    -bios "$SIGNED/u-boot.bin" \
    -dtb "$SIGNED/tcu-virt.dtb" \
    -drive if=none,id=boot,file="$BOOTIMG",format=raw,readonly=on \
    -device virtio-blk-pci,drive=boot \
    -drive if=none,id=root,file="$ROOTFS",format=raw \
    -device virtio-blk-pci,drive=root \
    -netdev user,id=net0 -device virtio-net-pci,netdev=net0
