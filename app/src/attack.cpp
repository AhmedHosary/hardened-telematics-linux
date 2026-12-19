// SPDX-License-Identifier: MIT
//
// tcu-attack: sends the oversized DIAG command that triggers the simulated
// takeover of tcu-app, then prints the service's answer.

#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <string>

int main(int argc, char** argv) {
    int port = argc > 1 ? std::atoi(argv[1]) : 42042;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        std::perror("socket");
        return 1;
    }
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(static_cast<uint16_t>(port));
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof sa) != 0) {
        std::perror("connect");
        return 1;
    }
    std::string msg = "DIAG " + std::string(200, 'A') + "\n";
    if (send(fd, msg.data(), msg.size(), 0) < 0) {
        std::perror("send");
        return 1;
    }
    char buf[256];
    ssize_t n = recv(fd, buf, sizeof buf - 1, 0);
    if (n > 0) {
        buf[n] = '\0';
        std::printf("service replied: %s", buf);
    } else {
        std::printf("no reply: the service was killed (expected when the memory limit works)\n");
    }
    close(fd);
    return 0;
}
