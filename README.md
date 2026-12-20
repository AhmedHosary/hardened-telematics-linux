# Hardened Linux image for a telematics unit

A Yocto image for a telematics control unit (TCU) that boots in QEMU and runs a
C++ telematics service locked down by defense in depth. Every layer assumes the
one before it has already been broken.

```mermaid
flowchart LR
  A[Signed U-Boot<br/>trust anchor] -->|verifies RSA-2048 signature| B[Kernel in signed FIT]
  B --> C[Kernel hardening<br/>config + sysctl]
  C --> D[systemd unit]
  D --> E[Non-root user<br/>DAC + ACLs]
  E --> F[seccomp allowlist]
  F --> G[cgroups v2<br/>CPU, memory, tasks]
  G --> H[SELinux domain<br/>tcu_app_t, enforcing]
  H --> I[C++ telematics service]
```

| Layer | What it does here | Where |
|---|---|---|
| Verified boot | U-Boot only boots a FIT whose configuration is signed with the key in its control device tree; no prompt, no stored environment, failure powers off | `meta-tcu/recipes-bsp/u-boot`, `boot/`, `scripts/sign-fit.sh` |
| Kernel hardening | KASLR, strict RWX, stack protector, hardened usercopy, no `/dev/mem`, no kexec, Yama, restricted dmesg and pointers | `meta-tcu/recipes-kernel`, `tcu-hardening` |
| DAC | Service runs as `tcu` (uid 1500), no capabilities, `NoNewPrivileges`, read-only system view | `tcu-app.service` |
| ACLs | `tcu` can read the vehicle configuration through an ACL, never write it; another app's keys stay private | `tcu-tmpfiles.conf` |
| seccomp | Allowlist in the C++ code: no exec, no fork (threads only), no ptrace, no module loading, only AF_UNIX/AF_INET sockets | `app/src/sandbox.cpp` |
| cgroups v2 | `CPUQuota=20%`, `MemoryMax=32M`, `TasksMax=16` | `tcu-app.service` |
| SELinux | Own domain `tcu_app_t` in enforcing mode: may serve on loopback and write its own state, may not connect out, write `/tmp` or touch other apps' data | `meta-tcu/recipes-security/refpolicy` |

## Demo

![Boot in QEMU: a tampered kernel refused, the signed one booted, each layer checked, the attack demo](https://github.com/AhmedHosary/hardened-telematics-linux/raw/demo-recordings/tcu-demo.gif)

Recorded by CI on every image build: [MP4](https://github.com/AhmedHosary/hardened-telematics-linux/raw/demo-recordings/tcu-demo.mp4).
To boot the same image on your PC, download the `tcu-qemu-image` artifact from the latest
[yocto image run](https://github.com/AhmedHosary/hardened-telematics-linux/actions/workflows/yocto.yml)
and run `./run.sh` (Linux or WSL2 with `qemu-system-arm`).

## Attack demo

The service has a deliberately weak diagnostic command. An overlong argument
simulates an attacker taking over the process, and a payload then tries 13
post-exploitation steps with real system calls, from the process's own
identity and sandbox. See [docs/attack-demo.md](docs/attack-demo.md).

```
[attack] step 01 BLOCKED  | get a shell             | spawn /bin/sh                 | EPERM
[attack] step 02 BLOCKED  | steal password hashes   | read /etc/shadow              | EACCES
[attack] step 07 BLOCKED  | sniff network traffic   | open AF_PACKET raw socket     | EPERM
[attack] step 11 BLOCKED  | exfiltrate data         | TCP connect to 10.0.2.2:4444  | EACCES (SELinux)
...
```

## What is tested, and where

| Test | Runs | Status |
|---|---|---|
| C++ build with `-Werror`, seccomp payload test with and without the allowlist | every push (`ci.yml`) | passing |
| SELinux module compiles against the reference policy headers | every push | passing |
| U-Boot verified boot in QEMU: signed kernel accepted, tampered and unsigned refused | every push | passing |
| Full Yocto build, boot in QEMU, every layer checked, attack demo | `yocto.yml`, on demand and on layer changes | see the latest run |

The full image test writes a report with one line per check (SELinux enforcing,
domain, uid, seccomp mode, capabilities, cgroup limits, ACLs, sysctl, each
attack step) to the run summary.

## Build it yourself

Needs Linux (or WSL2 on Windows), about 100 GB of disk and a few hours the
first time. Full steps: [docs/build-guide.md](docs/build-guide.md).

```bash
pip install kas
kas build kas/tcu.yml
scripts/sign-fit.sh build/tmp/deploy/images/qemuarm64 out/signed
scripts/run-qemu.sh out/signed build/tmp/deploy/images/qemuarm64/tcu-image-qemuarm64.rootfs.ext4
```

Log in as `root` (debug image only), then run `tcu-attack` and
`journalctl -u tcu-app -o cat | grep attack`.

Quick check of the boot chain only, no Yocto build needed:

```bash
scripts/build-uboot.sh out/deploy && python3 tests/fake_kernel.py out/deploy/Image
scripts/sign-fit.sh out/deploy out/signed && truncate -s 64M out/root.img
python3 tests/qemu_boot_test.py --signed out/signed --rootfs out/root.img --uboot-only
```

## From QEMU to a real unit

QEMU has no boot ROM or fuses, so the chain here starts at U-Boot. On a
Qualcomm based TCU the same idea starts earlier: the Primary Boot Loader in
ROM checks the Secondary Boot Loader against a key hash fused into the SoC,
each stage checks the next, and the bootloader checks the kernel. The mapping
and the parts that are simplified here are in
[docs/architecture.md](docs/architecture.md).

## Standards

Threat analysis in the style of ISO/SAE 21434 (TARA) and how each control
answers a threat: [docs/threat-model.md](docs/threat-model.md). Relevant to UN
R155 cybersecurity requirements for connected vehicles.

## License

MIT. See [LICENSE](LICENSE).
