// SPDX-License-Identifier: MIT
//
// tcu-app: a small telematics service.
//
// * Every second it records a simulated vehicle sample (speed, GNSS, battery)
//   to <data-dir>/telemetry.log.
// * It listens on 127.0.0.1:<port> for diagnostic commands: PING, STATUS and
//   DIAG <arg>.
// * DIAG has a deliberate, documented weakness used by the attack demo: an
//   argument longer than the 64-byte buffer is treated as "the attacker now
//   runs code inside this process" and the post-exploitation payload runs.
//
// Hardening inside the process: no_new_privs + seccomp allowlist, installed
// after start-up and before the first network byte is read.

#include "payload.hpp"
#include "sandbox.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>

#include <string>

namespace {

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

struct Options {
    int port = 42042;
    std::string data_dir = "/var/lib/tcu";
    bool sandbox = true;
    bool seccomp_kill = false;
    tcu::PayloadConfig payload;
};

void usage() {
    std::fprintf(stderr,
                 "usage: tcu-app [--port N] [--data-dir DIR] [--no-sandbox] [--seccomp-kill]\n"
                 "               [--exfil HOST:PORT] [--no-memory-step]\n");
}

bool parse(int argc, char** argv, Options& o) {
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> const char* { return i + 1 < argc ? argv[++i] : nullptr; };
        if (a == "--port") {
            const char* v = next();
            if (!v) return false;
            o.port = std::atoi(v);
        } else if (a == "--data-dir") {
            const char* v = next();
            if (!v) return false;
            o.data_dir = v;
        } else if (a == "--no-sandbox") {
            o.sandbox = false;
        } else if (a == "--seccomp-kill") {
            o.seccomp_kill = true;
        } else if (a == "--no-memory-step") {
            o.payload.include_memory_step = false;
        } else if (a == "--exfil") {
            const char* v = next();
            if (!v) return false;
            std::string s = v;
            auto c = s.rfind(':');
            if (c == std::string::npos) return false;
            o.payload.exfil_host = s.substr(0, c);
            o.payload.exfil_port = std::atoi(s.c_str() + c + 1);
        } else {
            return false;
        }
    }
    return o.port > 0 && o.port < 65536;
}

void report_step(const tcu::StepResult& r) {
    syslog(r.blocked ? LOG_NOTICE : LOG_WARNING, "%s", tcu::format_step(r).c_str());
}

void handle_diag(const char* arg, const Options& o, std::string& reply) {
    char buffer[64];
    size_t n = std::strlen(arg);
    if (n >= sizeof buffer) {
        // In a real bug this would be a stack overflow. Here we model the
        // outcome (attacker code running in this process) instead of writing
        // an actual exploit.
        syslog(LOG_CRIT, "[attack] DIAG argument of %zu bytes overflowed a %zu byte buffer; "
                         "simulating attacker code execution", n, sizeof buffer);
        auto results = tcu::run_post_exploitation(o.payload, report_step);
        int blocked = 0;
        for (const auto& r : results) blocked += r.blocked ? 1 : 0;
        syslog(LOG_NOTICE, "[attack] summary: %d of %zu steps blocked", blocked, results.size());
        reply = "DIAG done: " + std::to_string(blocked) + "/" + std::to_string(results.size()) +
                " blocked\n";
        return;
    }
    std::memcpy(buffer, arg, n + 1);
    reply = std::string("DIAG ok: ") + buffer + "\n";
}

struct Sample {
    double speed_kmh, lat, lon, battery_v;
};

Sample simulate(long t) {
    double s = 60.0 + 20.0 * std::sin(t / 30.0);
    return {s, 30.0444 + t * 1e-5, 31.2357 + t * 1e-5, 12.6 - (t % 600) * 0.0005};
}

void write_sample(const std::string& dir, long t) {
    std::string path = dir + "/telemetry.log";
    FILE* f = std::fopen(path.c_str(), "a");
    if (!f) {
        syslog(LOG_ERR, "cannot write %s: %s", path.c_str(), std::strerror(errno));
        return;
    }
    Sample s = simulate(t);
    std::fprintf(f, "{\"t\":%ld,\"speed_kmh\":%.1f,\"lat\":%.5f,\"lon\":%.5f,\"battery_v\":%.2f}\n",
                 static_cast<long>(std::time(nullptr)), s.speed_kmh, s.lat, s.lon, s.battery_v);
    std::fclose(f);
}

int open_listener(int port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(static_cast<uint16_t>(port));
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof sa) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

void serve_client(int c, const Options& o) {
    char buf[1024];
    ssize_t n = recv(c, buf, sizeof buf - 1, 0);
    if (n <= 0) return;
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
    std::string reply;
    if (std::strcmp(buf, "PING") == 0) {
        reply = "PONG\n";
    } else if (std::strcmp(buf, "STATUS") == 0) {
        reply = "uid=" + std::to_string(getuid()) + " sandbox=" + (o.sandbox ? "on" : "off") + "\n";
    } else if (std::strncmp(buf, "DIAG ", 5) == 0) {
        handle_diag(buf + 5, o, reply);
    } else {
        reply = "ERR unknown command\n";
    }
    send(c, reply.data(), reply.size(), MSG_NOSIGNAL);
}

}  // namespace

int main(int argc, char** argv) {
    Options o;
    if (!parse(argc, argv, o)) {
        usage();
        return 2;
    }
    // Copy log lines to stderr only when run by hand: under systemd, stderr
    // also goes to the journal and every line would be logged twice.
    const int to_stderr = isatty(STDERR_FILENO) ? LOG_PERROR : 0;
    openlog("tcu-app", LOG_PID | LOG_NDELAY | to_stderr, LOG_DAEMON);

    struct sigaction sa{};
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);

    int lfd = open_listener(o.port);
    if (lfd < 0) {
        syslog(LOG_ERR, "cannot listen on 127.0.0.1:%d: %s", o.port, std::strerror(errno));
        return 1;
    }

    if (getuid() == 0 || geteuid() == 0) {
        syslog(LOG_WARNING, "running as root: the service is meant to run as its own user");
    }

    if (o.sandbox) {
        int rc = tcu::install_seccomp_allowlist(o.seccomp_kill ? tcu::SeccompMode::Kill
                                                               : tcu::SeccompMode::Errno);
        if (rc != 0) {
            syslog(LOG_ERR, "seccomp setup failed: %s", std::strerror(-rc));
            return 1;
        }
        syslog(LOG_INFO, "seccomp allowlist active (%s mode)", o.seccomp_kill ? "kill" : "errno");
    } else {
        syslog(LOG_WARNING, "sandbox disabled (--no-sandbox)");
    }
    syslog(LOG_INFO, "listening on 127.0.0.1:%d, data in %s", o.port, o.data_dir.c_str());

    long t = 0;
    while (!g_stop) {
        pollfd p{lfd, POLLIN, 0};
        int rc = poll(&p, 1, 1000);
        if (rc > 0 && (p.revents & POLLIN)) {
            int c = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
            if (c >= 0) {
                serve_client(c, o);
                close(c);
            }
        } else if (rc == 0) {
            write_sample(o.data_dir, t++);
        }
    }
    syslog(LOG_INFO, "stopping");
    close(lfd);
    closelog();
    return 0;
}
