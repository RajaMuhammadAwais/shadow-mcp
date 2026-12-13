#pragma once

#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace shadow::detail {

inline int set_close_on_exec(int fd) noexcept {
    const int flags = ::fcntl(fd, F_GETFD);
    if (flags < 0) return -1;
    return ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

inline int set_no_sigpipe(int fd) noexcept {
#ifdef SO_NOSIGPIPE
    const int enabled = 1;
    return ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
#else
    (void)fd;
    return 0;
#endif
}

inline int create_socket_cloexec(int domain, int type, int protocol) noexcept {
#if defined(__linux__) && defined(SOCK_CLOEXEC)
    const int fd = ::socket(domain, type | SOCK_CLOEXEC, protocol);
#else
    int fd = ::socket(domain, type, protocol);
    if (fd >= 0 && set_close_on_exec(fd) < 0) {
        const int saved_errno = errno;
        (void)::close(fd);
        errno = saved_errno;
        return -1;
    }
#endif
    if (fd >= 0 && set_no_sigpipe(fd) < 0) {
        const int saved_errno = errno;
        (void)::close(fd);
        errno = saved_errno;
        return -1;
    }
    return fd;
}

inline int accept_socket_cloexec(int listening_socket) noexcept {
#if defined(__linux__) && defined(SOCK_CLOEXEC)
    return ::accept4(listening_socket, nullptr, nullptr, SOCK_CLOEXEC);
#else
    const int client = ::accept(listening_socket, nullptr, nullptr);
    if (client < 0) return client;
    if (set_close_on_exec(client) < 0 || set_no_sigpipe(client) < 0) {
        const int saved_errno = errno;
        (void)::close(client);
        errno = saved_errno;
        return -1;
    }
    return client;
#endif
}

inline constexpr int send_no_sigpipe_flag() noexcept {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

}  // namespace shadow::detail
