#!/usr/bin/env bash
# Build the signed boot chain for QEMU.
#
#   scripts/sign-fit.sh <deploy-dir> <out-dir> [keys-dir]
#
# Inputs from the Yocto deploy dir: Image (kernel) and u-boot.bin.
# Outputs in <out-dir>:
#   tcu-virt.dtb  QEMU "board" device tree with the public key, marked required
#                 (this plays the role of the fused key hash in a real SoC)
#   boot.img      64 MiB raw disk holding the signed FIT (U-Boot reads it raw)
#   u-boot.bin    copied for convenience
#
# A development key is generated if keys-dir has none. Real products keep the
# private key in an HSM and sign in a controlled pipeline.
set -euo pipefail

DEPLOY=${1:?deploy dir}
OUT=${2:?out dir}
KEYS=${3:-$OUT/keys}
HERE=$(cd "$(dirname "$0")/.." && pwd)
QEMU_MACHINE=(-machine virt -cpu cortex-a57 -m 1024 -smp 2)

mkdir -p "$OUT" "$KEYS"
OUT=$(cd "$OUT" && pwd)
KEYS=$(cd "$KEYS" && pwd)
DEPLOY=$(cd "$DEPLOY" && pwd)
if [[ ! -f "$KEYS/tcu-dev.key" ]]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEYS/tcu-dev.key" 2>/dev/null
    openssl req -batch -new -x509 -days 365 -key "$KEYS/tcu-dev.key" \
        -subj "/CN=tcu-dev-signing" -out "$KEYS/tcu-dev.crt"
    echo "generated development key in $KEYS"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cp "$DEPLOY/Image" "$work/Image"
cp "$HERE/boot/tcu-fit.its" "$work/"

# The device tree QEMU hands to U-Boot, with our public key added. Dump it with
# the firmware loaded, as at boot: QEMU then leaves the PL061 GPIO out of the
# tree, and a tree that still lists it makes the kernel abort while probing it.
qemu-system-aarch64 "${QEMU_MACHINE[@]}" -nographic -bios "$DEPLOY/u-boot.bin" \
    -machine dumpdtb="$OUT/tcu-virt.dtb" >/dev/null 2>&1 || true
test -s "$OUT/tcu-virt.dtb"

# Build the FIT, sign the configuration, write the key into the dtb as required.
( cd "$work" && mkimage -f tcu-fit.its -k "$KEYS" -K "$OUT/tcu-virt.dtb" -r tcu.itb >/dev/null )

# Check the signature offline before trusting the result.
if command -v fit_check_sign >/dev/null; then
    fit_check_sign -f "$work/tcu.itb" -k "$OUT/tcu-virt.dtb"
else
    echo "fit_check_sign not installed; the QEMU boot test checks the signature instead"
fi

cp "$work/tcu.itb" "$OUT/tcu.itb"
truncate -s 64M "$OUT/boot.img"
dd if="$work/tcu.itb" of="$OUT/boot.img" conv=notrunc status=none
cp "$DEPLOY/u-boot.bin" "$OUT/u-boot.bin"
echo "signed FIT written to $OUT/boot.img"
