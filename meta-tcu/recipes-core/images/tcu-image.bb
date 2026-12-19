SUMMARY = "Hardened telematics (TCU) image: SELinux enforcing, sandboxed service, verified boot"
LICENSE = "MIT"

# Start from meta-selinux's minimal SELinux image. It labels the root file
# system at build time so the system can boot straight into enforcing mode.
require recipes-security/images/core-image-selinux-minimal.bb

IMAGE_INSTALL:append = " \
    tcu-app \
    tcu-hardening \
    acl \
    procps \
    kernel-image \
"

# ext4 root file system for QEMU; the kernel is booted from a signed FIT that
# CI builds and signs (see boot/ and scripts/sign-fit.sh).
IMAGE_FSTYPES = "ext4"

# Debug build for QEMU tests only: root can log in on the serial console with
# no password. A production build drops these two features.
EXTRA_IMAGE_FEATURES:append = " allow-empty-password empty-root-password allow-root-login"
