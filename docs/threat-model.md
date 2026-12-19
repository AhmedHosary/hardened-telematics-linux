# Threat analysis (TARA style, ISO/SAE 21434)

Item: telematics control unit software running on Linux, connected to the
cellular network and to the vehicle network.

## Assets

| Asset | Property | Why it matters |
|---|---|---|
| Boot chain and kernel | Integrity | Whoever controls the kernel controls the unit |
| OTA signing key material and other apps' secrets | Confidentiality | Lets an attacker push or fake updates |
| Vehicle configuration | Integrity | Wrong configuration affects vehicle functions |
| Telematics service availability | Availability | Emergency call and remote services depend on it |
| Vehicle and location data | Confidentiality (privacy) | Personal data of the driver |

## Threat scenarios and controls

| ID | Threat scenario | Attack path | Impact | Controls in this image |
|---|---|---|---|---|
| T1 | Persistent compromise through a modified kernel | Write a new kernel to storage | Severe | Verified boot: signed FIT required, no prompt, no stored environment |
| T2 | Remote code execution in the telematics service | Memory corruption from network input | Severe | Non-root user, seccomp allowlist, SELinux domain, cgroups, compiler hardening |
| T3 | Privilege escalation after T2 | Kernel interfaces, module loading, ptrace | Severe | seccomp, no capabilities, `NoNewPrivileges`, Yama, no `/dev/mem`, kernel hardening |
| T4 | Lateral movement to other applications | Read other apps' files | Major | DAC with per-app users, ACLs with least privilege, SELinux types per app |
| T5 | Data exfiltration after T2 | Outbound connection | Major | SELinux denies `name_connect` for `tcu_app_t` |
| T6 | Denial of service after T2 | Fork bomb, memory exhaustion | Moderate | cgroups v2 limits, systemd restart |
| T7 | Tampering with vehicle configuration | Write configuration files | Major | ACL read-only grant, SELinux read-only type |

Each control is checked on every image build by `tests/qemu_boot_test.py`,
and each threat path T2 to T7 is exercised by the attack demo.

## Cybersecurity goals

* CG1: only software signed by the OEM key can boot (T1)
* CG2: a compromised application cannot gain more privileges than it had (T2, T3)
* CG3: a compromised application cannot read or change other applications' data (T4, T7)
* CG4: a compromised application cannot send data to arbitrary destinations (T5)
* CG5: a compromised application cannot starve the rest of the system (T6)
