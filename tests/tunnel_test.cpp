#include "shadow/tunnel.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <iostream>
#include <pthread.h>
#include <string>
#include <thread>

namespace {
constexpr int kTestTimeoutMs = 2000;
#ifdef MSG_NOSIGNAL
constexpr int kNoSigpipeSendFlag = MSG_NOSIGNAL;
#else
constexpr int kNoSigpipeSendFlag = 0;
#endif

void ignore_test_signal(int) {}

bool send_all(int fd, const std::string& data) {
    std::size_t sent = 0;
    while (sent < data.size()) {
        const auto n = ::send(fd, data.data() + sent, data.size() - sent, kNoSigpipeSendFlag);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

bool read_to_eof(int fd, std::string& data) {
    std::array<char, 256> buffer{};
    while (true) {
        pollfd pfd{fd, POLLIN, 0};
        const int ready = ::poll(&pfd, 1, kTestTimeoutMs);
        if (ready <= 0 || (pfd.revents & (POLLERR | POLLNVAL))) return false;
        if (!(pfd.revents & (POLLIN | POLLHUP))) continue;

        const auto n = ::recv(fd, buffer.data(), buffer.size(), 0);
        if (n == 0) return true;
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return false;
        data.append(buffer.data(), static_cast<std::size_t>(n));
    }
}

bool half_close_preserves_reverse_response() {
    int client[2]{};
    int upstream[2]{};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, client) < 0) return false;
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, upstream) < 0) {
        ::close(client[0]);
        ::close(client[1]);
        return false;
    }

    std::thread relay([&] {
        shadow::detail::relay_bidirectional(client[0], upstream[0]);
        ::close(client[0]);
        ::close(upstream[0]);
    });

    const bool request_sent = send_all(client[1], "client-request");
    (void)::shutdown(client[1], SHUT_WR);
    std::string request_at_upstream;
    const bool request_eof_forwarded = read_to_eof(upstream[1], request_at_upstream);

    const bool response_sent = send_all(upstream[1], "server-response-after-client-fin");
    (void)::shutdown(upstream[1], SHUT_WR);
    std::string response_at_client;
    const bool response_eof_forwarded = read_to_eof(client[1], response_at_client);

    ::close(client[1]);
    ::close(upstream[1]);
    relay.join();

    const bool passed = request_sent && request_eof_forwarded &&
        request_at_upstream == "client-request" && response_sent &&
        response_eof_forwarded && response_at_client == "server-response-after-client-fin";
    if (!passed) {
        std::cerr << "FAIL: half-close must preserve reverse-direction response; request='"
                  << request_at_upstream << "', response='" << response_at_client << "'\n";
    }
    return passed;
}

bool payload_is_forwarded_before_fin() {
    int client[2]{};
    int upstream[2]{};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, client) < 0) return false;
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, upstream) < 0) {
        ::close(client[0]);
        ::close(client[1]);
        return false;
    }

    const bool payload_sent = send_all(upstream[1], "final-buffered-payload");
    (void)::shutdown(upstream[1], SHUT_WR);
    std::thread relay([&] {
        shadow::detail::relay_bidirectional(client[0], upstream[0]);
        ::close(client[0]);
        ::close(upstream[0]);
    });

    std::string received;
    const bool eof_forwarded = read_to_eof(client[1], received);
    (void)::shutdown(client[1], SHUT_WR);
    ::close(client[1]);
    ::close(upstream[1]);
    relay.join();

    const bool passed = payload_sent && eof_forwarded && received == "final-buffered-payload";
    if (!passed) {
        std::cerr << "FAIL: buffered data before FIN must be forwarded; received='" << received << "'\n";
    }
    return passed;
}

bool slow_destination_write_is_bounded() {
    int client[2]{};
    int upstream[2]{};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, client) < 0) return false;
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, upstream) < 0) {
        ::close(client[0]);
        ::close(client[1]);
        return false;
    }

    int small_buffer = 4096;
    (void)::setsockopt(upstream[0], SOL_SOCKET, SO_SNDBUF, &small_buffer, sizeof(small_buffer));
    const int old_flags = ::fcntl(client[1], F_GETFL, 0);
    if (old_flags < 0 || ::fcntl(client[1], F_SETFL, old_flags | O_NONBLOCK) < 0) {
        ::close(client[0]); ::close(client[1]); ::close(upstream[0]); ::close(upstream[1]);
        return false;
    }

    std::atomic<bool> done{false};
    std::thread relay([&] {
        shadow::detail::relay_bidirectional(client[0], upstream[0], 2000, 100);
        ::close(client[0]);
        ::close(upstream[0]);
        done.store(true);
    });

    std::string payload(1024 * 1024, 'x');
    std::size_t sent = 0;
    while (sent < payload.size()) {
        const auto n = ::send(client[1], payload.data() + sent, payload.size() - sent,
                              kNoSigpipeSendFlag);
        if (n > 0) {
            sent += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        break;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    while (!done.load() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    const bool completed_in_time = done.load() && sent > 0;
    ::close(client[1]);
    ::close(upstream[1]);
    relay.join();

    if (!completed_in_time) std::cerr << "FAIL: blocked destination write did not time out\n";
    return completed_in_time;
}

bool signals_do_not_restart_idle_timeout() {
    int client[2]{};
    int upstream[2]{};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, client) < 0) return false;
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, upstream) < 0) {
        ::close(client[0]); ::close(client[1]);
        return false;
    }

    struct sigaction action {};
    action.sa_handler = ignore_test_signal;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    if (::sigaction(SIGUSR1, &action, nullptr) < 0) {
        ::close(client[0]); ::close(client[1]);
        ::close(upstream[0]); ::close(upstream[1]);
        return false;
    }

    std::atomic<bool> done{false};
    const auto started = std::chrono::steady_clock::now();
    std::thread relay([&] {
        shadow::detail::relay_bidirectional(client[0], upstream[0], 250, 100);
        done.store(true);
        ::close(client[0]);
        ::close(upstream[0]);
    });

    const auto signal_deadline = started + std::chrono::milliseconds(240);
    while (!done.load() && std::chrono::steady_clock::now() < signal_deadline) {
        (void)::pthread_kill(relay.native_handle(), SIGUSR1);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    relay.join();
    const auto elapsed = std::chrono::steady_clock::now() - started;
    ::close(client[1]); ::close(upstream[1]);

    const bool passed = done.load() && elapsed < std::chrono::milliseconds(400);
    if (!passed) std::cerr << "FAIL: repeated signals extended the tunnel idle timeout\n";
    return passed;
}
}  // namespace

int main() {
    std::signal(SIGPIPE, SIG_IGN);
    bool ok = true;
    if (half_close_preserves_reverse_response()) std::cout << "PASS: half-close preserves reverse-direction response\n";
    else ok = false;
    if (payload_is_forwarded_before_fin()) std::cout << "PASS: buffered payload forwarded before FIN\n";
    else ok = false;
    if (slow_destination_write_is_bounded()) std::cout << "PASS: slow destination write is bounded\n";
    else ok = false;
    if (signals_do_not_restart_idle_timeout()) std::cout << "PASS: signals do not restart idle timeout\n";
    else ok = false;
    return ok ? 0 : 1;
}
