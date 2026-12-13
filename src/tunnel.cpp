#include "shadow/tunnel.hpp"
#include "socket_compat.hpp"

#include <poll.h>
#include <sys/socket.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <fcntl.h>

namespace shadow::detail {
namespace {
constexpr std::size_t kBufferSize = 16 * 1024;

bool set_nonblocking(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    if ((flags & O_NONBLOCK) != 0) return true;
    return ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

bool send_all(int fd, const char* data, std::size_t size, int timeout_ms) {
    std::size_t sent = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (sent < size) {
        const auto n = ::send(fd, data + sent, size - sent,
                              shadow::detail::send_no_sigpipe_flag());
        if (n > 0) {
            sent += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return false;

        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) return false;
        pollfd pfd{fd, POLLOUT, 0};
        int ready;
        do {
            ready = ::poll(&pfd, 1, static_cast<int>(remaining));
        } while (ready < 0 && errno == EINTR &&
                 std::chrono::steady_clock::now() < deadline);
        if (ready <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return false;
    }
    return true;
}
}  // namespace

void relay_bidirectional(int client, int upstream, int idle_timeout_ms, int write_timeout_ms) {
    if (!set_nonblocking(client) || !set_nonblocking(upstream)) return;

    bool client_read_open = true;
    bool upstream_read_open = true;
    std::array<char, kBufferSize> buffer{};
    auto idle_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(idle_timeout_ms);

    while (client_read_open || upstream_read_open) {
        std::array<pollfd, 2> fds{{
            {client_read_open ? client : -1, static_cast<short>(client_read_open ? POLLIN : 0), 0},
            {upstream_read_open ? upstream : -1, static_cast<short>(upstream_read_open ? POLLIN : 0), 0},
        }};
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            idle_deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) break;
        const int ready = ::poll(fds.data(), fds.size(), static_cast<int>(remaining));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) break;

        bool stop = false;
        for (std::size_t i = 0; i < fds.size(); ++i) {
            const short events = fds[i].revents;
            if (events == 0) continue;

            const bool from_client = (i == 0);
            const int source = from_client ? client : upstream;
            const int destination = from_client ? upstream : client;
            bool& source_read_open = from_client ? client_read_open : upstream_read_open;

            // POLLHUP may accompany unread data. Drain it before treating recv()==0
            // as EOF, otherwise final tunnel bytes can be discarded.
            if (events & (POLLIN | POLLHUP)) {
                ssize_t n;
                do {
                    n = ::recv(source, buffer.data(), buffer.size(), 0);
                } while (n < 0 && errno == EINTR);

                if (n > 0) {
                    if (!send_all(destination, buffer.data(), static_cast<std::size_t>(n), write_timeout_ms)) {
                        stop = true;
                        break;
                    }
                    idle_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(idle_timeout_ms);
                } else if (n == 0) {
                    source_read_open = false;
                    (void)::shutdown(destination, SHUT_WR);
                } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    stop = true;
                    break;
                }
            }

            if (events & (POLLERR | POLLNVAL)) {
                stop = true;
                break;
            }
        }
        if (stop) break;
    }
}

}  // namespace shadow::detail
