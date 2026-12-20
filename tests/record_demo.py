#!/usr/bin/env python3
"""Record a terminal demo of the TCU image booting in QEMU (asciicast v2).

    tests/record_demo.py --signed <dir from sign-fit.sh> --rootfs <tcu-image.ext4> --cast demo.cast

The recording shows, in order: U-Boot refusing a tampered kernel, the signed
kernel booting, a root login on the debug console, a look at every security
layer of the running service, and the attack demo. Commands are typed into
the recording at a human pace; long boot output is sped up so the whole demo
stays around two minutes. Render it with agg (GIF) or play it with
asciinema-player.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import sys
import tempfile
import time

import pexpect

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from qemu_boot_test import login, make_bad_images, spawn

WIDTH, HEIGHT = 120, 34
MARK = "\x1b]0;tcu\x07"  # invisible: sets the terminal title, used to find the prompt
PROMPT_RE = re.escape(MARK) + r"[^\r\n]*# "
CYAN, YELLOW, RESET = "\x1b[1;36m", "\x1b[1;33m", "\x1b[0m"

TOUR = [
    "# Logged in on the debug serial console. What is this system?",
    "uname -sr; grep PRETTY_NAME /etc/os-release",
    "# MAC: SELinux is enforcing, and the service has its own domain",
    "getenforce",
    "ps -eo label,user,pid,comm | grep -E 'LABEL|tcu-app'",
    "# DAC + seccomp: non-root uid, no privileges, seccomp filter mode 2",
    "PID=$(systemctl show -p MainPID --value tcu-app)",
    "grep -E '^(Uid|NoNewPrivs|Seccomp|CapEff|CapBnd):' /proc/$PID/status",
    "# cgroups v2: memory, task and CPU limits of the service",
    "cd /sys/fs/cgroup/system.slice/tcu-app.service; cat memory.max pids.max cpu.max; cd",
    "# ACL: the service may read the vehicle config, never write it",
    "getfacl -p /var/lib/vehicle/config.json",
    "# Kernel hardening",
    "ls /dev/mem; sysctl kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope",
    "# Now simulate a compromise: the payload runs 13 attacks from inside the service",
    "tcu-attack; sleep 8",
    "journalctl -u tcu-app -o cat --no-pager | grep -E '^\\[attack\\] step (0[1-9]|1[0-2])' | cut -d'|' -f1,2,4",
    "# Step 13 grabbed 256 MiB: the cgroup memory limit killed it, systemd restarted it",
    "dmesg | grep 'Memory cgroup out of memory' | sed -E 's/.*(Memory cgroup.*\\(tcu-app\\)).*/\\1/'",
    "systemctl is-active tcu-app",
    "# Steps 6 and 11 are allowed by Linux permissions: SELinux is what stopped them",
    "dmesg | grep 'denied.*tcu-app' | sed -E 's/.*(\\{ [a-z_]+ \\}).*(tcontext=[^ ]*) (tclass=[^ ]*).*/\\1 \\2 \\3/'",
]


class Cast:
    """asciicast v2 writer fed by pexpect's logfile_read.

    Time in the recording is virtual: real gaps are scaled and capped, typed
    keys and pauses are added on top. That keeps a slow emulated boot short
    without changing what the terminal shows.
    """

    def __init__(self, path: str, raw_path: str, title: str):
        self.f = open(path, "w")  # noqa: SIM115 - kept open for the whole recording
        self.raw = open(raw_path, "w")  # noqa: SIM115
        header = {"version": 2, "width": WIDTH, "height": HEIGHT, "timestamp": int(time.time()),
                  "title": title, "env": {"TERM": "xterm-256color", "SHELL": "/bin/sh"}}
        self.f.write(json.dumps(header) + "\n")
        self.t = 0.0
        self.last = time.monotonic()
        self.scale, self.cap = 1.0, 1.0
        self.muted = False
        self.drop_echo = False

    # pexpect calls write() with every chunk it reads from QEMU
    def write(self, data: str) -> None:
        self.raw.write(data)
        now = time.monotonic()
        gap, self.last = now - self.last, now
        if self.muted:
            return
        if self.drop_echo:
            # the console echoes each command back; it was already "typed"
            nl = data.find("\n")
            if nl < 0:
                return
            data, self.drop_echo = data[nl + 1:], False
            if not data:
                return
        self.t += min(gap * self.scale, self.cap)
        self.emit(data)

    def flush(self) -> None:
        self.f.flush()
        self.raw.flush()

    def emit(self, data: str) -> None:
        self.f.write(json.dumps([round(self.t, 3), "o", data]) + "\n")

    def pause(self, seconds: float) -> None:
        self.t += seconds
        self.last = time.monotonic()

    def type(self, text: str) -> None:
        for ch in text:
            self.t += random.uniform(0.025, 0.07)
            self.emit(ch)
        self.t += 0.25
        self.emit("\r\n")
        self.last = time.monotonic()

    def caption(self, text: str, clear: bool = False) -> None:
        self.emit(("\x1b[2J\x1b[H" if clear else "\r\n") + f"{CYAN}>>> {text}{RESET}\r\n\r\n")
        self.pause(2.0)

    def close(self) -> None:
        self.f.close()
        self.raw.close()


def scene_tampered(signed: str, rootfs: str, img: str, cast: Cast) -> None:
    cast.caption("Verified boot: U-Boot is given a kernel with ONE byte changed", clear=True)
    cast.scale, cast.cap = 1.0, 0.6
    child = spawn(signed, rootfs, img, cast)
    child.expect("VERIFIED BOOT FAILED", timeout=120)
    try:
        child.expect(pexpect.TIMEOUT, timeout=2)  # let the rest of the message print
    except pexpect.EOF:
        pass
    child.terminate(force=True)
    cast.emit(f"\r\n{YELLOW}Refused: the signature no longer matches, the unit powers off.{RESET}\r\n")
    cast.pause(3.5)


def scene_signed(signed: str, rootfs: str, cast: Cast) -> None:
    cast.caption("Now the genuine signed kernel: verified, booted, SELinux enforcing", clear=True)
    cast.scale, cast.cap = 1.0, 0.6
    child = spawn(signed, rootfs, os.path.join(signed, "boot.img"), cast)
    child.timeout = 120
    child.expect(r"sha256,rsa2048:tcu-dev\+ OK", timeout=120)
    cast.pause(1.0)  # hold on the signature check
    child.expect("Starting kernel", timeout=60)
    cast.pause(1.0)
    cast.scale, cast.cap = 0.1, 0.08  # the emulated kernel and systemd boot, sped up
    child.expect("login:", timeout=900)
    cast.scale, cast.cap = 1.0, 1.0
    cast.pause(1.0)

    # log in and set up the shell without recording the plumbing
    cast.muted = True
    login(child)
    child.sendline(f"dmesg -n 1; export TERM=xterm-256color SYSTEMD_PAGER= SYSTEMD_COLORS=1; "
                   f"stty cols {WIDTH} rows {HEIGHT}; "
                   f"export PS1=\"$(printf '\\033]0;tcu\\007')root@$(hostname):~# \"")
    child.expect(PROMPT_RE, timeout=60)
    prompt = child.after
    cast.muted = False
    cast.type("root")
    cast.pause(0.6)
    cast.emit(prompt)
    cast.pause(1.0)

    for cmd in TOUR:
        cast.type(cmd)
        cast.drop_echo = True
        child.sendline(cmd)
        child.expect(PROMPT_RE, timeout=180)
        cast.pause(0.8 if cmd.startswith("#") else 2.2)

    cast.emit(f"\r\n{YELLOW}13 of 13 attacks contained. Every layer assumes the one before it "
              f"was broken.{RESET}\r\n")
    cast.pause(4.0)
    cast.muted = True
    child.sendline("poweroff")
    child.expect([pexpect.EOF, pexpect.TIMEOUT], timeout=120)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--signed", required=True)
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--cast", default="demo.cast")
    ap.add_argument("--raw-log", default="demo-console.log")
    args = ap.parse_args()

    random.seed(21434)
    cast = Cast(args.cast, args.raw_log, "Hardened telematics Linux: verified boot and sandbox in QEMU")
    with tempfile.TemporaryDirectory() as work:
        bad = make_bad_images(args.signed, work)
        rootfs = os.path.join(work, "rootfs.ext4")
        shutil.copy(args.rootfs, rootfs)
        try:
            scene_tampered(args.signed, rootfs, bad["tampered kernel"], cast)
            scene_signed(args.signed, rootfs, cast)
        except (pexpect.TIMEOUT, pexpect.EOF) as e:
            cast.close()
            print(f"recording failed: {type(e).__name__}; see {args.raw_log}", file=sys.stderr)
            with open(args.raw_log, errors="replace") as f:
                print(*f.read().splitlines()[-80:], sep="\n", file=sys.stderr)
            return 1
    cast.close()
    print(f"wrote {args.cast} ({cast.t:.0f} s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
