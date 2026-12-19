# Attack demo

## The scenario

The TCU is the car's always-online computer. Assume an attacker finds a memory
corruption bug in the telematics service and runs code inside it. What can
they do next?

`tcu-app` has a diagnostic command `DIAG <arg>` that copies its argument into a
64-byte buffer. When the argument is longer, the service does not actually
overflow (no real exploit is shipped); it calls `run_post_exploitation()`,
which behaves like attacker code now running inside the process. Every step
uses real system calls from the process's real identity and sandbox, so the
result is decided by the actual defenses.

Run it on the image:

```sh
tcu-attack                                   # sends DIAG + 200 bytes
journalctl -u tcu-app -o cat | grep attack   # what happened
dmesg | grep 'avc:  denied'                  # what SELinux stopped
```

## The steps and the layer meant to stop each one

| # | Attacker goal | Attempt | Stopped by |
|---|---|---|---|
| 1 | Get a shell | `posix_spawn("/bin/sh")` | seccomp: clone without `CLONE_THREAD` denied |
| 2 | Steal password hashes | read `/etc/shadow` | DAC (non-root), SELinux |
| 3 | Persist in the firmware | open `/usr/bin/tcu-app` for writing | read-only system view (`ProtectSystem=strict`), DAC |
| 4 | Steal the OTA signing key | read `/var/lib/ota/signing.key` | DAC: other app's 0700 directory, SELinux |
| 5 | Tamper with vehicle config | open `/var/lib/vehicle/config.json` for writing | ACL grants read only, SELinux |
| 6 | Stage attack tools | create a file in `/tmp` | SELinux: `tcu_app_t` cannot write `tmp_t` (DAC would allow it) |
| 7 | Sniff network traffic | `socket(AF_PACKET, SOCK_RAW)` | seccomp socket family filter (and no `CAP_NET_RAW`) |
| 8 | Hijack another process | `ptrace(PTRACE_ATTACH, 1)` | seccomp, Yama |
| 9 | Load a kernel rootkit | `finit_module()` | seccomp, no capabilities |
| 10 | Read physical memory | open `/dev/mem` | kernel built without `/dev/mem`, `PrivateDevices` |
| 11 | Exfiltrate data | TCP connect to 10.0.2.2:4444 | SELinux: no `name_connect` (DAC has no rule for this) |
| 12 | Exhaust process slots | start 64 threads | cgroups `TasksMax=16` |
| 13 | Exhaust memory | allocate 256 MiB | cgroups `MemoryMax=32M`: OOM kill, systemd restarts the service |

Steps 6 and 11 are the reason for SELinux: Linux permissions allow both, so
without a mandatory policy a compromised service could stage tools and send
data out.

Several steps are stopped by more than one layer on purpose. If one control is
misconfigured in a later release, the others still hold, and the CI test shows
exactly which layer regressed.
