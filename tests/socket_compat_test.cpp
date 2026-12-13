#include "socket_compat.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <cerrno>
#include <iostream>
#include <string>
#include <unistd.h>

namespace {

bool expect(bool condition, const std::string& message) {
    if (!condition) std::cerr << "FAIL: " << message << '\n';
    else std::cout << "PASS: " << message << '\n';
    return condition;
}

bool has_close_on_exec(int fd) {
    const int flags = ::fcntl(fd, F_GETFD);
    return flags >= 0 && (flags & FD_CLOEXEC) != 0;
}

bool has_no_sigpipe_option(int fd) {
#ifdef SO_NOSIGPIPE
    int enabled = 0;
    socklen_t length = sizeof(enabled);
    return ::getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, &length) == 0 && enabled != 0;
#else
    (void)fd;
    return true;
#endif
}

bool socket_creation_and_accept_flags() {
    int listener = shadow::detail::create_socket_cloexec(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) return expect(false, "create close-on-exec loopback listener");

    bool ok = true;
    int reuse = 1;
    ok &= expect(::setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == 0,
                 "configure loopback listener");
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    ok &= expect(::bind(listener, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
                 "bind loopback listener");
    ok &= expect(::listen(listener, 1) == 0, "listen on loopback");

    socklen_t address_length = sizeof(address);
    ok &= expect(::getsockname(listener, reinterpret_cast<sockaddr*>(&address), &address_length) == 0,
                 "query loopback listener port");

    const int client = shadow::detail::create_socket_cloexec(AF_INET, SOCK_STREAM, 0);
    if (client < 0) {
        (void)::close(listener);
        return expect(false, "create close-on-exec loopback client");
    }
    ok &= expect(::connect(client, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
                 "connect to loopback listener");

    const int accepted = shadow::detail::accept_socket_cloexec(listener);
    if (accepted < 0) {
        (void)::close(client);
        (void)::close(listener);
        return expect(false, "accept close-on-exec loopback client");
    }

    ok &= expect(has_close_on_exec(listener), "listener is close-on-exec");
    ok &= expect(has_close_on_exec(client), "outgoing socket is close-on-exec");
    ok &= expect(has_close_on_exec(accepted), "accepted socket is close-on-exec");
    ok &= expect(has_no_sigpipe_option(listener), "listener has platform SIGPIPE suppression configured");
    ok &= expect(has_no_sigpipe_option(client), "outgoing socket has platform SIGPIPE suppression configured");
    ok &= expect(has_no_sigpipe_option(accepted), "accepted socket has platform SIGPIPE suppression configured");

    (void)::close(accepted);
    (void)::close(client);
    (void)::close(listener);
    return ok;
}

bool broken_socket_send_does_not_raise_sigpipe() {
    int sockets[2]{};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) < 0) {
        return expect(false, "create local socket pair for SIGPIPE test");
    }
    const bool configured = shadow::detail::set_no_sigpipe(sockets[0]) == 0;
    (void)::close(sockets[1]);
    errno = 0;
    const auto sent = ::send(sockets[0], "x", 1, shadow::detail::send_no_sigpipe_flag());
    const int send_error = errno;
    (void)::close(sockets[0]);
    return expect(configured && sent < 0 && send_error == EPIPE,
                  "broken socket send returns EPIPE without raising SIGPIPE");
}

}  // namespace

int main() {
    const bool sockets_ok = socket_creation_and_accept_flags();
    const bool sigpipe_ok = broken_socket_send_does_not_raise_sigpipe();
    return sockets_ok && sigpipe_ok ? 0 : 1;
}
