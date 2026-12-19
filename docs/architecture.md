# Architecture

## Boot chain: production vs this project

| Stage | Qualcomm based TCU (production) | This project (QEMU) |
|---|---|---|
| Root of trust | Hash of the OEM public key fused into the SoC (QFPROM) | Public key in the board device tree QEMU hands to U-Boot (`tcu-virt.dtb`), marked `required` |
| First code | Primary Boot Loader (PBL) in ROM, cannot be changed | QEMU loads `u-boot.bin` as firmware |
| Next stages | PBL verifies the Secondary Boot Loader (SBL/XBL), which verifies the next images (TrustZone, application bootloader) | not modeled |
| Kernel | Application bootloader verifies the signed kernel image | U-Boot verifies the RSA-2048 signature over the FIT configuration and the SHA-256 hash of the kernel |
| On failure | Boot stops | U-Boot prints `VERIFIED BOOT FAILED` and powers off; there is no prompt to fall back to |

What the QEMU model keeps: a trust anchor the attacker cannot change, an
unbroken chain from that anchor to the kernel, a required signature (an
unsigned image is refused, not just a badly signed one), and no interactive
escape. What it simplifies: there is no ROM or fuse, the stages before the
bootloader are not modeled, and the development key is generated in CI.
A product keeps the private key in an HSM and signs in a controlled pipeline.

Hardening of U-Boot itself: `CONFIG_BOOTDELAY=-2` (no interrupt),
`CONFIG_ENV_IS_NOWHERE` (no environment read from storage, so boot arguments
cannot be changed), legacy unsigned images and EFI boot disabled.

## Next steps that a production image would add

* Root file system integrity with dm-verity, root hash in the signed FIT
* Read-only root mount with an overlay only for `/var`
* `CONFIG_SECURITY_SELINUX_DEVELOP=n` so the kernel cannot be switched to permissive
* Kernel command line inside the signed image instead of U-Boot's built-in command
* Measured boot and remote attestation
* A/B partitions with signed OTA updates

## Runtime layers

```
systemd (PID 1)
 └── tcu-app.service
      user tcu (uid 1500), no capabilities, NoNewPrivileges
      ProtectSystem=strict, ReadWritePaths=/var/lib/tcu, PrivateDevices
      cgroup: CPUQuota=20%, MemoryMax=32M, TasksMax=16
      SELinux domain tcu_app_t (via tcu_app_exec_t entry point)
      └── tcu-app
           seccomp allowlist installed after start-up, before the first
           network byte is read
```

The seccomp filter lives inside the application on purpose: the developers
who know which system calls the code needs own the list, and the test in
`app/tests` fails if a guarded system call is reachable.
