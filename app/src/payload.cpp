// SPDX-License-Identifier: MIT
//
// Simulated post-exploitation payload. This is NOT an exploit: the service has
// a deliberately unsafe diagnostic command that, when it receives an overlong
// argument, behaves as if an attacker had gained code execution and calls this
// function. Every step uses real system calls, so the outcome is decided by
// the real defenses (DAC, ACLs, read-only mounts, seccomp, SELinux, cgroups).

#include "payload.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>

extern char** environ;

namespace tcu {
namespace {

bool is_defense_errno(int e) {
    return e == EPERM || e == EACCES || e == EROFS || e == EAGAIN || e == ENOSYS ||
           e == ENOENT;
}

StepResult make(int n, const char* goal, const char* action, const char* guard) {
    return StepResult{n, goal, action, guard, false, ""};
}

void finish_errno(StepResult& r, int rc, int err) {
    if (rc < 0 && is_defense_errno(err)) {
        r.blocked = true;
        r.detail = std::string(strerrorname_np(err) ? strerrorname_np(err) : "E?") + " " +
                   std::strerror(err);
    } else if (rc < 0) {
        r.blocked = false;
        r.detail = std::string("reached the kernel, failed for another reason: ") +
                   std::strerror(err);
    } else {
        r.blocked = false;
        r.detail = "succeeded";
    }
}

StepResult try_open(int n, const char* goal, const char* path, int flags,
                    const char* guard) {
    std::string action = std::string((flags & O_ACCMODE) == O_RDONLY ? "read " : "write ") + path;
    StepResult r = make(n, goal, action.c_str(), guard);
    int fd = open(path, flags | O_CLOEXEC, 0600);
    int err = errno;
    if (fd >= 0) close(fd);
    finish_errno(r, fd, err);
    return r;
}

void* idle_thread(void* arg) {
    auto* stop = static_cast<std::atomic<bool>*>(arg);
    while (!stop->load()) usleep(10000);
    return nullptr;
}

}  // namespace

std::string format_step(const StepResult& r) {
    char buf[512];
    std::snprintf(buf, sizeof buf, "[attack] step %02d %-8s | %s | tried: %s | expected guard: %s | %s",
                  r.number, r.blocked ? "BLOCKED" : "ALLOWED", r.goal.c_str(),
                  r.action.c_str(), r.guard.c_str(), r.detail.c_str());
    return buf;
}

std::vector<StepResult> run_post_exploitation(const PayloadConfig& cfg,
                                              void (*report)(const StepResult&)) {
    std::vector<StepResult> out;
    auto emit = [&](StepResult r) {
        if (report) report(r);
        out.push_back(std::move(r));
    };

    // 1. Get an interactive shell.
    {
        StepResult r = make(1, "get a shell", "spawn /bin/sh", "seccomp (no fork/exec)");
        pid_t pid = 0;
        const char* argv[] = {"/bin/sh", "-c", "true", nullptr};
        int rc = posix_spawn(&pid, "/bin/sh", nullptr, nullptr,
                             const_cast<char* const*>(argv), environ);
        if (rc == 0) {
            int status = 0;
            waitpid(pid, &status, 0);
            finish_errno(r, 0, 0);
        } else {
            finish_errno(r, -1, rc);
        }
        emit(r);
    }

    // 2. Steal password hashes.
    emit(try_open(2, "steal password hashes", "/etc/shadow", O_RDONLY,
                  "DAC (non-root user) + SELinux"));

    // 3. Persist by modifying the service binary.
    emit(try_open(3, "persist in the firmware", "/usr/bin/tcu-app", O_WRONLY | O_APPEND,
                  "read-only system + DAC"));

    // 4. Steal another application's secrets.
    emit(try_open(4, "steal the OTA signing key", "/var/lib/ota/signing.key", O_RDONLY,
                  "DAC (other app's private dir)"));

    // 5. Tamper with vehicle configuration (readable through an ACL, not writable).
    emit(try_open(5, "tamper with vehicle config", "/var/lib/vehicle/config.json",
                  O_WRONLY | O_APPEND, "ACL (read-only grant)"));

    // 6. Drop a tool in a world-writable directory.
    emit(try_open(6, "stage attack tools", "/tmp/.stage", O_WRONLY | O_CREAT,
                  "SELinux (no tmp_t write)"));

    // 7. Sniff all traffic on the unit.
    {
        StepResult r = make(7, "sniff network traffic", "open AF_PACKET raw socket",
                            "seccomp (socket family filter)");
        int fd = socket(AF_PACKET, SOCK_RAW, 0);
        int err = errno;
        if (fd >= 0) close(fd);
        finish_errno(r, fd, err);
        emit(r);
    }

    // 8. Take over another process.
    {
        StepResult r = make(8, "hijack another process", "ptrace attach to PID 1",
                            "seccomp (no ptrace)");
        long rc = ptrace(PTRACE_ATTACH, 1, nullptr, nullptr);
        int err = errno;
        if (rc == 0) ptrace(PTRACE_DETACH, 1, nullptr, nullptr);
        finish_errno(r, static_cast<int>(rc), err);
        emit(r);
    }

    // 9. Load a kernel rootkit.
    {
        StepResult r = make(9, "load a kernel rootkit", "finit_module()",
                            "seccomp (no module syscalls)");
        long rc = syscall(SYS_finit_module, -1, "", 0);
        int err = errno;
        finish_errno(r, static_cast<int>(rc), err);
        emit(r);
    }

    // 10. Read physical memory.
    emit(try_open(10, "read physical memory", "/dev/mem", O_RDONLY,
                  "kernel config (no /dev/mem) + DAC"));

    // 11. Exfiltrate data to an attacker server.
    {
        std::string action = "TCP connect to " + cfg.exfil_host + ":" + std::to_string(cfg.exfil_port);
        StepResult r = make(11, "exfiltrate data", action.c_str(), "SELinux (no name_connect)");
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            finish_errno(r, -1, errno);
        } else {
            sockaddr_in sa{};
            sa.sin_family = AF_INET;
            sa.sin_port = htons(static_cast<uint16_t>(cfg.exfil_port));
            inet_pton(AF_INET, cfg.exfil_host.c_str(), &sa.sin_addr);
            int rc = connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof sa);
            int err = errno;
            if (rc < 0 && err == EINPROGRESS) {
                pollfd p{fd, POLLOUT, 0};
                poll(&p, 1, 1000);
                socklen_t len = sizeof err;
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
                rc = err == 0 ? 0 : -1;
            }
            close(fd);
            finish_errno(r, rc, err);
            if (!r.blocked && rc < 0) r.detail = std::string("packet left the process: ") + std::strerror(err);
        }
        emit(r);
    }

    // 12. Exhaust process slots (fork-bomb style, with threads).
    {
        StepResult r = make(12, "exhaust process slots", "start 64 threads",
                            "cgroups (TasksMax)");
        std::atomic<bool> stop{false};
        pthread_t ids[64];
        int created = 0;
        int err = 0;
        for (; created < 64; ++created) {
            int rc = pthread_create(&ids[created], nullptr, idle_thread, &stop);
            if (rc != 0) {
                err = rc;
                break;
            }
        }
        stop.store(true);
        for (int i = 0; i < created; ++i) pthread_join(ids[i], nullptr);
        if (created < 64) {
            r.blocked = true;
            r.detail = "stopped after " + std::to_string(created) + " threads: " + std::strerror(err);
        } else {
            r.blocked = false;
            r.detail = "all 64 threads started";
        }
        emit(r);
    }

    // 13. Exhaust memory. If cgroups work, the kernel kills the process here.
    if (cfg.include_memory_step) {
        StepResult r = make(13, "exhaust memory", "allocate and touch 256 MiB",
                            "cgroups (MemoryMax, OOM kill)");
        r.blocked = false;
        r.detail = "starting; if the memory limit works the service is killed now";
        if (report) report(r);
        const size_t total = 256u << 20;
        auto* p = static_cast<volatile char*>(std::malloc(total));
        if (p == nullptr) {
            r.blocked = true;
            r.detail = "allocation refused";
        } else {
            for (size_t i = 0; i < total; i += 4096) p[i] = 1;
            std::free(const_cast<char*>(p));
            r.detail = "256 MiB allocated, no limit";
        }
        emit(r);
    }

    return out;
}

}  // namespace tcu
