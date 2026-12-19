// SPDX-License-Identifier: MIT
//
// Runs the payload in a child process with and without the seccomp allowlist
// and checks that the seccomp-guarded steps flip from ALLOWED to BLOCKED.
// DAC, ACL, SELinux and cgroups steps depend on the target image and are
// tested in QEMU (tests/qemu_boot_test.py).

#include "payload.hpp"
#include "sandbox.hpp"

#include <cstdio>
#include <cstdlib>
#include <sys/wait.h>
#include <unistd.h>

#include <map>

namespace {

// steps that seccomp alone must stop
const int kSeccompSteps[] = {1, 7, 8, 9};

int run_child(bool sandbox) {
    pid_t pid = fork();
    if (pid == 0) {
        if (sandbox && tcu::install_seccomp_allowlist(tcu::SeccompMode::Errno) != 0) _exit(90);
        tcu::PayloadConfig cfg;
        cfg.include_memory_step = false;
        cfg.exfil_host = "127.0.0.1";
        cfg.exfil_port = 9;
        auto res = tcu::run_post_exploitation(cfg, nullptr);
        std::map<int, bool> blocked;
        for (const auto& r : res) {
            std::printf("%s %s\n", sandbox ? "[sandbox]" : "[open]   ", tcu::format_step(r).c_str());
            blocked[r.number] = r.blocked;
        }
        int bad = 0;
        for (int s : kSeccompSteps) {
            if (sandbox && !blocked[s]) {
                std::printf("FAIL: step %d not blocked under seccomp\n", s);
                ++bad;
            }
        }
        // posix_spawn must work without the sandbox, or the test proves nothing.
        if (!sandbox && blocked[1]) {
            std::printf("FAIL: step 1 blocked without seccomp, test host is too restricted\n");
            ++bad;
        }
        std::fflush(stdout);
        _exit(bad == 0 ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 99;
}

}  // namespace

int main() {
    int a = run_child(false);
    int b = run_child(true);
    std::printf("without sandbox: %s, with sandbox: %s\n", a == 0 ? "ok" : "FAIL", b == 0 ? "ok" : "FAIL");
    return (a == 0 && b == 0) ? 0 : 1;
}
