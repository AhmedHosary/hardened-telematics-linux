// SPDX-License-Identifier: MIT
#pragma once

namespace tcu {

enum class SeccompMode {
    Errno,  // denied syscalls fail with EPERM (used for the attack demo)
    Kill    // denied syscalls kill the whole process (production setting)
};

// Installs the seccomp allowlist for the telematics service.
// Sets no_new_privs first. Returns 0 on success, -errno on failure.
int install_seccomp_allowlist(SeccompMode mode);

}  // namespace tcu
