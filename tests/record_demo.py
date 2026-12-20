#!/usr/bin/env python3
"""Record a terminal demo of the TCU image booting in QEMU (asciicast v2).

    tests/record_demo.py --signed <dir from sign-fit.sh> --rootfs <tcu-image.ext4> --cast demo.cast

The recording shows, in order: U-Boot refusing a tampered kernel, the signed
kernel booting, a root login on the debug console, a look at every security
layer of the running service, and the attack demo. Commands are typed into
the recording at a normal human pace; only the emulated boot is sped up. Render it with agg (GIF) or play it with
asciinema-player.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import sys
import tempfile
import time

import pexpect

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from qemu_boot_test import login, make_bad_images, spawn

WIDTH, HEIGHT = 150, 36
# the default Poky prompt, e.g. "root@qemuarm64:~# "
PROMPT_RE = r"root@[\w-]+:[^\r\n#]*# "
HOST_PROMPT = "\x1b[1;32mahmed@ubuntu\x1b[0m:\x1b[1;34m~/tcu-qemu\x1b[0m$ "

# What a person would type to look around. {pid} is filled in from pidof.
TOUR = [
    "uname -a",
    "getenforce",
    "pidof tcu-app",
    "cat /proc/{pid}/attr/current",
    "grep Uid /proc/{pid}/status",
    "grep Seccomp /proc/{pid}/status",
    "grep Cap /proc/{pid}/status",
    "cd /sys/fs/cgroup/system.slice/tcu-app.service",
    "cat memory.max",
    "cat pids.max",
    "cat cpu.max",
    "cd",
    "getfacl /var/lib/vehicle/config.json",
    "ls /dev/mem",
    "tcu-attack",
    "journalctl -t tcu-app -o cat | grep BLOCKED | cut -d'|' -f1,2",
    "systemctl is-active tcu-app",
]


def key_delay(ch: str) -> float:
    """Time before one key press, roughly a person typing 40-60 words a minute."""
    d = min(max(random.gauss(0.14, 0.045), 0.06), 0.32)
    if ch in " /|-._'":
        d += random.uniform(0.03, 0.15)
    if random.random() < 0.03:
        d += random.uniform(0.3, 0.8)  # a short hesitation
    return d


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
        """Type a line like a person: uneven pace, the odd typo fixed with backspace."""
        start = self.t
        self.t += random.uniform(0.6, 1.5)
        for ch in text:
            if ch.isalpha() and random.random() < 0.02:
                self.t += key_delay(ch)
                self.emit(random.choice("asdfghjklqwertyuiop"))
                self.t += random.uniform(0.25, 0.5)
                self.emit("\b \b")
            self.t += key_delay(ch)
            self.emit(ch)
        self.t += random.uniform(0.25, 0.6)
        self.emit("\r\n")
        # let the system live through the same time the typing took on screen,
        # so a service restart or a log line is where a person would see it
        time.sleep(min(self.t - start, 8.0))
        self.last = time.monotonic()

    def close(self) -> None:
        self.f.close()
        self.raw.close()


def wait_for_exit(child: pexpect.spawn) -> None:
    try:
        child.expect(pexpect.EOF, timeout=20)
    except pexpect.TIMEOUT:
        child.terminate(force=True)


def scene_tampered(signed: str, rootfs: str, img: str, cast: Cast) -> None:
    cast.emit(HOST_PROMPT)
    cast.type("./run.sh tampered.img")
    cast.scale, cast.cap = 1.0, 0.6
    child = spawn(signed, rootfs, img, cast)
    child.expect("VERIFIED BOOT FAILED", timeout=120)
    wait_for_exit(child)
    cast.emit("\r\n" + HOST_PROMPT)
    cast.pause(2.5)


def scene_signed(signed: str, rootfs: str, cast: Cast) -> None:
    cast.type("./run.sh")
    cast.scale, cast.cap = 1.0, 0.6
    child = spawn(signed, rootfs, os.path.join(signed, "boot.img"), cast)
    child.timeout = 120
    child.expect(r"sha256,rsa2048:tcu-dev\+ OK", timeout=120)
    child.expect("Starting kernel", timeout=60)
    cast.scale, cast.cap = 0.3, 0.3  # the emulated kernel and systemd boot, sped up
    child.expect("login:", timeout=900)
    cast.scale, cast.cap = 1.0, 1.0

    # log in, then quiet the kernel console and size the terminal, unrecorded
    cast.muted = True
    login(child)
    child.sendline(f"dmesg -n 1; export SYSTEMD_PAGER= SYSTEMD_COLORS=0; stty cols {WIDTH} rows {HEIGHT}")
    child.expect(PROMPT_RE, timeout=60)
    prompt = child.after
    cast.muted = False
    cast.type("root")
    cast.pause(0.8)
    cast.emit(prompt)

    pid = ""
    for cmd in TOUR:
        cmd = cmd.format(pid=pid)
        cast.type(cmd)
        cast.drop_echo = True
        child.sendline(cmd)
        child.expect(PROMPT_RE, timeout=180)
        if cmd.startswith("pidof"):
            words = child.before.replace("\r", "").split()
            pid = next((w for w in reversed(words) if w.isdigit()), "1")
        lines = child.before.count("\n")
        cast.pause(min(1.2 + 0.25 * lines, 5.0))  # time to read the output

    cast.type("poweroff")
    cast.drop_echo = True
    child.sendline("poweroff")
    cast.scale, cast.cap = 0.3, 0.3
    wait_for_exit(child)
    cast.scale, cast.cap = 1.0, 1.0
    cast.emit("\r\n" + HOST_PROMPT)
    cast.pause(3.0)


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
