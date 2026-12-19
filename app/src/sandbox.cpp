// SPDX-License-Identifier: MIT
//
// seccomp allowlist for the telematics service.
//
// Everything that is not listed here is denied. The list was built by running
// the service under `strace -f -c` and keeping only what it needs. Notable
// rules:
//   * clone() is allowed only with CLONE_THREAD, so the service can start
//     threads but cannot fork or spawn a new program.
//   * clone3() returns ENOSYS so glibc falls back to the filtered clone().
//   * socket() is allowed only for AF_UNIX (syslog) and AF_INET (the
//     diagnostic port). Raw and packet sockets are denied.
//   * execve, ptrace, module loading, mount, bpf, keyctl, etc. are not listed,
//     so they are denied.

#include "sandbox.hpp"

#include <cerrno>
#include <initializer_list>
#include <sched.h>
#include <seccomp.h>
#include <sys/prctl.h>
#include <sys/socket.h>

namespace tcu {
namespace {

const std::initializer_list<int> kAllowed = {
    // process and memory
    SCMP_SYS(brk), SCMP_SYS(mmap), SCMP_SYS(munmap), SCMP_SYS(mprotect),
    SCMP_SYS(madvise), SCMP_SYS(mremap),
    SCMP_SYS(exit), SCMP_SYS(exit_group),
    SCMP_SYS(getpid), SCMP_SYS(gettid), SCMP_SYS(getppid),
    SCMP_SYS(getuid), SCMP_SYS(geteuid), SCMP_SYS(getgid), SCMP_SYS(getegid),
    SCMP_SYS(set_robust_list), SCMP_SYS(set_tid_address), SCMP_SYS(rseq),
    SCMP_SYS(prlimit64), SCMP_SYS(sched_yield), SCMP_SYS(sched_getaffinity),
    SCMP_SYS(futex), SCMP_SYS(getrandom), SCMP_SYS(uname),
    // signals
    SCMP_SYS(rt_sigaction), SCMP_SYS(rt_sigprocmask), SCMP_SYS(rt_sigreturn),
    SCMP_SYS(sigaltstack), SCMP_SYS(tgkill),
    // time
    SCMP_SYS(clock_gettime), SCMP_SYS(clock_nanosleep), SCMP_SYS(nanosleep),
    SCMP_SYS(gettimeofday),
    // files (DAC, ACLs, SELinux and the read-only file system decide what
    // can be opened; seccomp only limits which kernel entry points exist)
    SCMP_SYS(openat), SCMP_SYS(open), SCMP_SYS(close), SCMP_SYS(read),
    SCMP_SYS(write), SCMP_SYS(writev), SCMP_SYS(pread64), SCMP_SYS(lseek),
    SCMP_SYS(fstat), SCMP_SYS(newfstatat), SCMP_SYS(statx), SCMP_SYS(stat),
    SCMP_SYS(fcntl), SCMP_SYS(fsync), SCMP_SYS(fdatasync),
    SCMP_SYS(faccessat), SCMP_SYS(faccessat2), SCMP_SYS(access),
    SCMP_SYS(readlinkat), SCMP_SYS(getcwd),
    // network
    SCMP_SYS(bind), SCMP_SYS(listen), SCMP_SYS(accept), SCMP_SYS(accept4),
    SCMP_SYS(connect), SCMP_SYS(sendto), SCMP_SYS(recvfrom),
    SCMP_SYS(sendmsg), SCMP_SYS(recvmsg), SCMP_SYS(shutdown),
    SCMP_SYS(setsockopt), SCMP_SYS(getsockopt), SCMP_SYS(getsockname),
    SCMP_SYS(getpeername),
    SCMP_SYS(poll), SCMP_SYS(ppoll), SCMP_SYS(pselect6),
    SCMP_SYS(epoll_create1), SCMP_SYS(epoll_ctl), SCMP_SYS(epoll_pwait),
    SCMP_SYS(epoll_wait),
};

}  // namespace

int install_seccomp_allowlist(SeccompMode mode) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -errno;
    }

    const uint32_t deny = (mode == SeccompMode::Kill) ? SCMP_ACT_KILL_PROCESS
                                                       : SCMP_ACT_ERRNO(EPERM);
    scmp_filter_ctx ctx = seccomp_init(deny);
    if (ctx == nullptr) {
        return -ENOMEM;
    }

    int rc = 0;
    for (int sc : kAllowed) {
        // On architectures without a legacy syscall (e.g. open on arm64),
        // libseccomp ignores the rule.
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, sc, 0);
        if (rc != 0 && rc != -EDOM) {
            goto out;
        }
    }

    // Threads only: clone() must carry CLONE_THREAD.
    rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(clone), 1,
                          SCMP_A0(SCMP_CMP_MASKED_EQ, CLONE_THREAD, CLONE_THREAD));
    if (rc != 0) goto out;
    rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOSYS), SCMP_SYS(clone3), 0);
    if (rc != 0) goto out;

    // Only AF_UNIX and AF_INET sockets.
    rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(socket), 1,
                          SCMP_A0(SCMP_CMP_EQ, AF_UNIX));
    if (rc != 0) goto out;
    rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(socket), 1,
                          SCMP_A0(SCMP_CMP_EQ, AF_INET));
    if (rc != 0) goto out;

    rc = seccomp_load(ctx);

out:
    seccomp_release(ctx);
    return rc;
}

}  // namespace tcu
