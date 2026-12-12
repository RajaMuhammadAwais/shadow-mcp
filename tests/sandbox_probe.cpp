#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

#include <netinet/in.h>
#include <sys/un.h>

namespace {
int expect_open_denied(const char* path, int flags) {
    const int fd = ::open(path, flags);
    if (fd >= 0) {
        (void)::close(fd);
        return 1;
    }
    return errno == EACCES || errno == EPERM ? 0 : 2;
}

int expect_create_denied(const char* path) {
    const int fd = ::open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd >= 0) {
        (void)::close(fd);
        (void)::unlink(path);
        return 1;
    }
    return errno == EACCES || errno == EPERM ? 0 : 2;
}

int expect_readable(const char* path) {
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 1;
    }
    char byte = 0;
    const ssize_t count = ::read(fd, &byte, 1);
    (void)::close(fd);
    return count >= 0 ? 0 : 1;
}

int expect_socket_denied(int domain, int type, int protocol) {
    const int fd = ::socket(domain, type, protocol);
    if (fd >= 0) {
        (void)::close(fd);
        return 1;
    }
    return errno == EPERM ? 0 : 2;
}

int expect_socket_allowed(int domain, int type, int protocol) {
    const int fd = ::socket(domain, type, protocol);
    if (fd < 0) {
        return 1;
    }
    (void)::close(fd);
    return 0;
}

int expect_socketpair_denied(int domain, int type, int protocol) {
    int descriptors[2] = {-1, -1};
    if (::socketpair(domain, type, protocol, descriptors) == 0) {
        (void)::close(descriptors[0]);
        (void)::close(descriptors[1]);
        return 1;
    }
    return errno == EPERM ? 0 : 2;
}

int expect_proxy_environment(const char* expected) {
    const char* names[] = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy",
                           "https_proxy", "all_proxy"};
    for (const char* name : names) {
        const char* value = std::getenv(name);
        if (value == nullptr || std::string(value) != expected) return 1;
    }
    const char* upper_no_proxy = std::getenv("NO_PROXY");
    const char* lower_no_proxy = std::getenv("no_proxy");
    return upper_no_proxy != nullptr && lower_no_proxy != nullptr &&
                   std::string(upper_no_proxy) == "127.0.0.1,localhost" &&
                   std::string(lower_no_proxy) == "127.0.0.1,localhost"
               ? 0
               : 1;
}
}

int main(int argc, char** argv) {
    if (argc < 2) {
        return 64;
    }
    const std::string mode(argv[1]);
    if (mode == "read" && argc == 3) {
        return expect_readable(argv[2]);
    }
    if (mode == "read-denied" && argc == 3) {
        return expect_open_denied(argv[2], O_RDONLY | O_CLOEXEC);
    }
    if (mode == "write-denied" && argc == 3) {
        return expect_open_denied(argv[2], O_WRONLY | O_CLOEXEC);
    }
    if (mode == "create-denied" && argc == 3) {
        return expect_create_denied(argv[2]);
    }
    if (mode == "raw-socket-denied" && argc == 2) {
        return expect_socket_denied(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    }
    if (mode == "packet-socket-denied" && argc == 2) {
        return expect_socket_denied(AF_PACKET, SOCK_DGRAM, 0);
    }
    if (mode == "unix-socket-denied" && argc == 2) {
        return expect_socket_denied(AF_UNIX, SOCK_STREAM, 0);
    }
    if (mode == "unix-socketpair-denied" && argc == 2) {
        return expect_socketpair_denied(AF_UNIX, SOCK_STREAM, 0);
    }
    if (mode == "tcp-socket-allowed" && argc == 2) {
        return expect_socket_allowed(AF_INET, SOCK_STREAM, 0);
    }
    if (mode == "clean-environment" && argc == 2) {
        return std::getenv("SHADOW_TEST_SECRET") == nullptr ? 0 : 1;
    }
    if (mode == "proxy-environment" && argc == 3) {
        return expect_proxy_environment(argv[2]);
    }
    if (mode == "fd-closed" && argc == 3) {
        char* end = nullptr;
        errno = 0;
        const long fd_number = std::strtol(argv[2], &end, 10);
        if (errno != 0 || end == argv[2] || *end != '\0' || fd_number < 3) {
            return 64;
        }
        errno = 0;
        return ::fcntl(static_cast<int>(fd_number), F_GETFD) < 0 && errno == EBADF ? 0 : 1;
    }
    return 64;
}
