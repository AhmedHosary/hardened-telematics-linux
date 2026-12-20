#!/usr/bin/env python3
"""Boot the TCU image in QEMU and check every security layer.

    tests/qemu_boot_test.py --signed <dir from sign-fit.sh> --rootfs <tcu-image.ext4>

Scenarios:
  1. signed kernel   -> boots, then runtime checks and the attack demo
  2. tampered kernel -> U-Boot refuses to boot
  3. unsigned kernel -> U-Boot refuses to boot

Writes a Markdown report (default: report.md). Exit code 1 if any check fails.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field

import pexpect

HERE = os.path.dirname(os.path.abspath(__file__))
RUN_QEMU = os.path.join(HERE, "..", "scripts", "run-qemu.sh")
PROMPT = "__TCU_PROMPT__# "

# step number -> expected outcome of the attack demo
EXPECTED_BLOCKED = {n: True for n in range(1, 13)}


@dataclass
class Report:
    rows: list[tuple[str, bool, str]] = field(default_factory=list)

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        self.rows.append((name, ok, detail))
        print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)

    @property
    def ok(self) -> bool:
        return all(ok for _, ok, _ in self.rows)

    def markdown(self, attack_lines: list[str]) -> str:
        out = ["# TCU image security test report", "", "| Check | Result | Detail |", "|---|---|---|"]
        for name, ok, detail in self.rows:
            detail = detail.replace("|", "\\|")
            out.append(f"| {name} | {'PASS' if ok else 'FAIL'} | {detail} |")
        if attack_lines:
            out += ["", "## Attack demo (from the service's own log)", "", "```"]
            out += attack_lines
            out += ["```"]
        return "\n".join(out) + "\n"


def spawn(signed: str, rootfs: str, bootimg: str, log) -> pexpect.spawn:
    child = pexpect.spawn("bash", [RUN_QEMU, signed, rootfs, bootimg], encoding="utf-8",
                          codec_errors="replace", timeout=60)
    child.logfile_read = log
    return child


def run(child: pexpect.spawn, cmd: str, timeout: int = 60) -> str:
    child.sendline(f"{cmd}; echo __RC=$?")
    child.expect(r"__RC=(\d+)", timeout=timeout)
    out = child.before
    child.expect_exact(PROMPT, timeout=timeout)
    # drop the echoed command line
    lines = out.replace("\r", "").split("\n")[1:]
    return "\n".join(lines).strip()


def refused_boot(signed: str, rootfs: str, bootimg: str, log) -> tuple[bool, str]:
    child = spawn(signed, rootfs, bootimg, log)
    idx = child.expect(["VERIFIED BOOT FAILED", "Starting kernel", pexpect.TIMEOUT, pexpect.EOF],
                       timeout=120)
    reason = ""
    m = re.search(r"(Failed to verify required signature[^\r\n]*|sha256 error!|Bad [^\r\n]*)",
                  child.before or "")
    if m:
        reason = m.group(1)
    child.terminate(force=True)
    return idx == 0, reason


def make_bad_images(signed: str, work: str) -> dict[str, str]:
    """A tampered copy of the signed FIT and an unsigned FIT of the same kernel."""
    bad = {}
    tampered = os.path.join(work, "tampered.img")
    shutil.copy(os.path.join(signed, "boot.img"), tampered)
    with open(tampered, "r+b") as f:
        f.seek(0x2000)  # inside the kernel data
        b = f.read(1)
        f.seek(0x2000)
        f.write(bytes([b[0] ^ 0xFF]))
    bad["tampered kernel"] = tampered

    # unsigned FIT: same .its, no -k
    its_dir = os.path.join(work, "unsigned")
    os.makedirs(its_dir)
    subprocess.run(["dumpimage", "-T", "flat_dt", "-p", "0", "-o",
                    os.path.join(its_dir, "Image"), os.path.join(signed, "tcu.itb")],
                   check=True, capture_output=True)
    shutil.copy(os.path.join(HERE, "..", "boot", "tcu-fit.its"), its_dir)
    subprocess.run(["mkimage", "-f", "tcu-fit.its", "unsigned.itb"], cwd=its_dir, check=True,
                   capture_output=True)
    unsigned = os.path.join(work, "unsigned.img")
    with open(unsigned, "wb") as f:
        f.truncate(64 << 20)
    with open(os.path.join(its_dir, "unsigned.itb"), "rb") as src, open(unsigned, "r+b") as dst:
        dst.write(src.read())
    bad["unsigned kernel"] = unsigned
    return bad


def runtime_checks(child: pexpect.spawn, rep: Report) -> list[str]:
    out = run(child, "getenforce")
    rep.check("SELinux is enforcing", "Enforcing" in out, out)

    out = run(child, "systemctl is-active tcu-app")
    rep.check("tcu-app service is running", out.strip().endswith("active"), out)

    pid = run(child, "systemctl show -p MainPID --value tcu-app").strip().split("\n")[-1]
    ctx = run(child, f"cat /proc/{pid}/attr/current")
    rep.check("service runs in its own SELinux domain", "tcu_app_t" in ctx, ctx)

    status = run(child, f"grep -E '^(Uid|NoNewPrivs|Seccomp|CapEff|CapBnd):' /proc/{pid}/status")
    uid = re.search(r"Uid:\s+(\d+)", status)
    rep.check("DAC: service runs as non-root user tcu (uid 1500)", bool(uid and uid.group(1) == "1500"),
              uid.group(1) if uid else status)
    rep.check("no_new_privs is set", re.search(r"NoNewPrivs:\s+1", status) is not None)
    rep.check("seccomp filter active (mode 2)", re.search(r"Seccomp:\s+2", status) is not None)
    rep.check("no capabilities", re.search(r"CapEff:\s+0+\b", status) is not None
              and re.search(r"CapBnd:\s+0+\b", status) is not None)

    cg = "/sys/fs/cgroup/system.slice/tcu-app.service"
    mem = run(child, f"cat {cg}/memory.max")
    rep.check("cgroups: memory.max = 32 MiB", mem.strip().endswith("33554432"), mem)
    pids = run(child, f"cat {cg}/pids.max")
    rep.check("cgroups: pids.max = 16", pids.strip().endswith("16"), pids)
    cpu = run(child, f"cat {cg}/cpu.max")
    rep.check("cgroups: cpu.max = 20%", "20000 100000" in cpu, cpu)

    acl = run(child, "getfacl -p /var/lib/vehicle/config.json")
    rep.check("ACL: tcu may read vehicle config, not write", "user:tcu:r--" in acl,
              " ".join(acl.split()))

    devmem = run(child, "test -e /dev/mem && echo present || echo absent")
    rep.check("kernel: /dev/mem not available", devmem.endswith("absent"), devmem)
    kptr = run(child, "cat /proc/sys/kernel/kptr_restrict")
    rep.check("sysctl: kptr_restrict = 2", kptr.endswith("2"), kptr)

    # Attack demo
    run(child, "tcu-attack", timeout=120)
    run(child, "sleep 8")
    lines = run(child, "journalctl -u tcu-app -o cat --no-pager | grep '\\[attack\\] step'",
                timeout=60).split("\n")
    lines = [ln for ln in lines if "[attack] step" in ln]
    seen = {}
    for ln in lines:
        m = re.search(r"step (\d+) (BLOCKED|ALLOWED)", ln)
        if m:
            seen[int(m.group(1))] = m.group(2) == "BLOCKED"
    for step, want in EXPECTED_BLOCKED.items():
        got = seen.get(step)
        line = next((ln for ln in lines if f"step {step:02d} " in ln), "no log line")
        rep.check(f"attack step {step:02d} blocked", got is want, line.split("|", 1)[-1].strip())

    oom = run(child, "journalctl -u tcu-app --no-pager | grep -ci 'oom' || true")
    rep.check("attack step 13: memory hog killed by cgroup OOM", oom.strip().split("\n")[-1] not in ("", "0"),
              f"{oom.strip()} OOM log lines")
    back = run(child, "sleep 5; systemctl is-active tcu-app")
    rep.check("systemd restarted the service after the kill", back.strip().endswith("active"), back)

    avc = run(child, "dmesg | grep -c 'avc:  denied' || true")
    rep.check("SELinux logged denials during the attack", avc.strip().split("\n")[-1] not in ("", "0"),
              f"{avc.strip()} AVC denials")
    return lines


def login(child: pexpect.spawn, tries: int = 5) -> None:
    """Log in as root on the serial console, after the login prompt was seen.

    systemd can restart the serial getty late in boot (after the virtual
    console setup), which swallows a login typed too early; try again then.
    """
    for _ in range(tries):
        child.sendline("root")
        if child.expect([r"[#$] ", "login:"], timeout=60) == 0:
            return
    raise pexpect.TIMEOUT("no shell after logging in as root")


def boot_and_check(signed: str, rootfs: str, log, rep: Report) -> list[str]:
    child = spawn(signed, rootfs, os.path.join(signed, "boot.img"), log)
    child.expect(r"sha256,rsa2048:tcu-dev\+ OK", timeout=120)
    rep.check("verified boot: signed kernel accepted by U-Boot", True, "sha256,rsa2048:tcu-dev+ OK")
    child.expect("login:", timeout=900)
    login(child)
    child.sendline(f"export PS1='{PROMPT}'")
    child.expect_exact(PROMPT)
    child.expect_exact(PROMPT)
    lines = runtime_checks(child, rep)
    child.sendline("poweroff")
    child.expect([pexpect.EOF, pexpect.TIMEOUT], timeout=120)
    return lines


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--signed", required=True)
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--report", default="report.md")
    ap.add_argument("--log", default="qemu-console.log")
    ap.add_argument("--uboot-only", action="store_true",
                    help="only test the boot chain (placeholder kernel, no root file system needed)")
    args = ap.parse_args()

    rep = Report()
    attack_lines: list[str] = []
    with open(args.log, "w") as log, tempfile.TemporaryDirectory() as work:
        for name, img in make_bad_images(args.signed, work).items():
            refused, reason = refused_boot(args.signed, args.rootfs, img, log)
            rep.check(f"verified boot: {name} refused", refused, reason)
        if args.uboot_only:
            child = spawn(args.signed, args.rootfs, os.path.join(args.signed, "boot.img"), log)
            idx = child.expect([r"sha256,rsa2048:tcu-dev\+ OK", "VERIFIED BOOT FAILED", pexpect.TIMEOUT],
                               timeout=120)
            rep.check("verified boot: signed kernel accepted by U-Boot", idx == 0)
            if idx == 0:
                idx = child.expect(["Starting kernel", "VERIFIED BOOT FAILED", pexpect.TIMEOUT], timeout=60)
                rep.check("verified boot: U-Boot hands over to the kernel", idx == 0)
            child.terminate(force=True)
            with open(args.report, "w") as f:
                f.write(rep.markdown([]))
            return 0 if rep.ok else 1
        # boot a copy so the tests never change the built image
        rootfs = os.path.join(work, "rootfs.ext4")
        shutil.copy(args.rootfs, rootfs)
        try:
            attack_lines = boot_and_check(args.signed, rootfs, log, rep)
        except (pexpect.TIMEOUT, pexpect.EOF) as e:
            rep.check("boot and runtime checks completed", False, type(e).__name__)
            log.flush()
            with open(args.log, errors="replace") as f:
                tail = f.read().splitlines()[-120:]
            print("---- last console lines ----", *tail, sep="\n")

    with open(args.report, "w") as f:
        f.write(rep.markdown(attack_lines))
    print(f"report written to {args.report}")
    return 0 if rep.ok else 1


if __name__ == "__main__":
    sys.exit(main())
