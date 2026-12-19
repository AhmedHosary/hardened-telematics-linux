# Build and run guide

## 1. A Linux machine

Ubuntu 22.04 or 24.04, natively or in WSL2 on Windows:

```powershell
wsl --install -d Ubuntu-24.04
```

Give it at least 100 GB of free disk, 8 GB RAM or more, and keep the build
inside the Linux file system (`~/`), not under `/mnt/c`.

## 2. Host packages

```bash
sudo apt-get update
sudo apt-get install -y gawk wget git diffstat unzip texinfo gcc build-essential \
  chrpath socat cpio python3 python3-pip python3-pexpect xz-utils debianutils \
  iputils-ping python3-git python3-jinja2 python3-subunit zstd lz4 file locales \
  libacl1 qemu-system-arm u-boot-tools device-tree-compiler pipx
sudo locale-gen en_US.UTF-8
pipx install kas
# Ubuntu 24.04 only: bitbake needs unprivileged user namespaces
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

## 3. Build

```bash
git clone https://github.com/AhmedHosary/hardened-telematics-linux
cd hardened-telematics-linux
kas build kas/tcu.yml
```

The first build downloads the sources and takes a few hours. The kas file
points to the Yocto Project's public shared-state cache, which skips most of
the work when it matches.

## 4. Sign and boot

```bash
scripts/sign-fit.sh build/tmp/deploy/images/qemuarm64 out/signed
scripts/run-qemu.sh out/signed build/tmp/deploy/images/qemuarm64/tcu-image-qemuarm64.rootfs.ext4
```

Watch for `sha256,rsa2048:tcu-dev+ OK` in the U-Boot output. Log in as `root`.
Quit QEMU with `Ctrl-A` then `X`.

## 5. Look around

```sh
getenforce
systemctl status tcu-app
PID=$(systemctl show -p MainPID --value tcu-app)
cat /proc/$PID/attr/current
grep -E 'Uid|Seccomp|NoNewPrivs|CapEff' /proc/$PID/status
cat /sys/fs/cgroup/system.slice/tcu-app.service/memory.max
getfacl /var/lib/vehicle/config.json
tcu-attack
journalctl -u tcu-app -o cat | grep attack
```

## 6. Full automated test

```bash
python3 tests/qemu_boot_test.py --signed out/signed \
  --rootfs build/tmp/deploy/images/qemuarm64/tcu-image-qemuarm64.rootfs.ext4
cat report.md
```
