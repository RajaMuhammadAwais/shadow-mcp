#include "shadow/address_policy.hpp"
#include "shadow/audit.hpp"
#include "shadow/policy.hpp"
#include "shadow/tunnel.hpp"
#include "socket_compat.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cctype>
#include <cstring>
#include <fstream>
#include <iostream>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

namespace {
constexpr int kMaxHeaderBytes = 16 * 1024;
constexpr int kMaxClients = 64;
constexpr int kConnectTimeoutMs = 5000;
constexpr int kRequestHeaderTimeoutMs = 10000;
std::atomic<int> active_clients{0};
std::mutex clients_mutex;
std::set<int> client_fds;
volatile sig_atomic_t stop_requested = 0;

void handle_stop_signal(int) {
    stop_requested = 1;
}

void stop_clients() {
    std::lock_guard<std::mutex> lock(clients_mutex);
    for (const int fd : client_fds) (void)::shutdown(fd, SHUT_RDWR);
}

bool send_all(int fd, const char* data, std::size_t size) {
    std::size_t sent = 0;
    while (sent < size) {
        const auto n = ::send(fd, data + sent, size - sent, shadow::detail::send_no_sigpipe_flag());
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

void respond(int fd, int code, const char* message) {
    std::ostringstream response;
    response << "HTTP/1.1 " << code << ' ' << message << "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    const auto text = response.str();
    (void)send_all(fd, text.data(), text.size());
}

int connect_public(const std::string& host, unsigned short port, std::string& reason) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* result = nullptr;
    std::string lookup_host = host;
    if (lookup_host.empty() || lookup_host.back() != '.') lookup_host.push_back('.');
    const auto service = std::to_string(port);
    const int gai = getaddrinfo(lookup_host.c_str(), service.c_str(), &hints, &result);
    if (gai != 0) {
        reason = "dns_resolution_failed";
        return -1;
    }

    // Apply one deadline to all resolved address candidates, rather than
    // allowing each failed candidate a fresh full timeout.
    const auto connect_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kConnectTimeoutMs);
    int connected = -1;
    bool saw_public = false;
    for (auto* item = result; item != nullptr; item = item->ai_next) {
        if (!shadow::is_public_destination(item->ai_addr)) continue;
        saw_public = true;
        if (std::chrono::steady_clock::now() >= connect_deadline) break;
        int fd = shadow::detail::create_socket_cloexec(item->ai_family, item->ai_socktype, item->ai_protocol);
        if (fd < 0) continue;
        const int old_flags = fcntl(fd, F_GETFL, 0);
        if (old_flags < 0 || fcntl(fd, F_SETFL, old_flags | O_NONBLOCK) < 0) {
            ::close(fd);
            continue;
        }
        int rc = ::connect(fd, item->ai_addr, item->ai_addrlen);
        if (rc < 0 && errno == EINPROGRESS) {
            for (;;) {
                const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                    connect_deadline - std::chrono::steady_clock::now()).count();
                if (remaining <= 0) { rc = -1; break; }
                pollfd pfd{fd, POLLOUT, 0};
                rc = ::poll(&pfd, 1, static_cast<int>(remaining));
                if (rc < 0 && errno == EINTR) continue;
                if (rc > 0) {
                    int error = 0;
                    socklen_t len = sizeof(error);
                    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0 || error != 0) rc = -1;
                    else rc = 0;
                } else {
                    rc = -1;
                }
                break;
            }
        }
        if (rc == 0) {
            (void)fcntl(fd, F_SETFL, old_flags);
            connected = fd;
            break;
        }
        ::close(fd);
    }
    freeaddrinfo(result);
    if (connected < 0) reason = saw_public ? "upstream_connect_failed" : "non_public_destination_denied";
    return connected;
}

bool read_request(int fd, std::string& request) {
    std::array<char, 2048> buffer{};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kRequestHeaderTimeoutMs);
    while (request.size() < kMaxHeaderBytes) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) return false;
        pollfd pfd{fd, POLLIN, 0};
        const int ready = ::poll(&pfd, 1, static_cast<int>(remaining));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || !(pfd.revents & POLLIN) || (pfd.revents & (POLLERR | POLLNVAL))) return false;
        const auto n = ::recv(fd, buffer.data(), buffer.size(), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        request.append(buffer.data(), static_cast<std::size_t>(n));
        const auto end = request.find("\r\n\r\n");
        if (end != std::string::npos) {
            if (end + 4 > static_cast<std::size_t>(kMaxHeaderBytes)) return false;
            request.resize(end + 4);
            return true;
        }
    }
    return false;
}

bool parse_connect_target(const std::string& request, std::string_view& host, unsigned short& port) {
    const auto line_end = request.find("\r\n");
    if (line_end == std::string::npos) return false;
    const std::string_view line(request.data(), line_end);
    std::size_t position = 0;
    const auto next_token = [&line, &position](std::string_view& token) {
        while (position < line.size() && std::isspace(static_cast<unsigned char>(line[position]))) ++position;
        if (position == line.size()) return false;
        const auto token_start = position;
        while (position < line.size() && !std::isspace(static_cast<unsigned char>(line[position]))) ++position;
        token = line.substr(token_start, position - token_start);
        return true;
    };
    std::string_view method, target, version, extra;
    if (!next_token(method) || !next_token(target) || !next_token(version) || next_token(extra) ||
        method != "CONNECT" ||
        (version != "HTTP/1.0" && version != "HTTP/1.1")) return false;
    const auto colon = target.rfind(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 == target.size()) return false;
    host = target.substr(0, colon);
    const auto port_text = target.substr(colon + 1);
    unsigned int parsed = 0;
    const auto parse_result = std::from_chars(port_text.data(), port_text.data() + port_text.size(), parsed);
    if (parse_result.ec != std::errc{} || parse_result.ptr != port_text.data() + port_text.size() ||
        parsed == 0 || parsed > 65535) return false;
    port = static_cast<unsigned short>(parsed);
    return true;
}

void handle_client(int client, const shadow::HostPolicy& policy,
                   shadow::AuditLogger& audit, std::uint64_t interaction_id) {
    std::string request;
    if (!read_request(client, request)) {
        respond(client, 400, "Bad Request");
        audit.record(interaction_id, "proxy_request", "deny", "", 0, "invalid_or_oversized_request");
        return;
    }
    std::string_view host_view;
    unsigned short port = 0;
    if (!parse_connect_target(request, host_view, port)) {
        respond(client, 400, "Bad Request");
        audit.record(interaction_id, "proxy_request", "deny", "", 0, "connect_only_and_dns_hostname_required");
        return;
    }
    const auto decision = policy.evaluate(host_view, port);
    if (decision.reason == "invalid_or_non_dns_host") {
        respond(client, 400, "Bad Request");
        audit.record(interaction_id, "proxy_request", "deny", "", 0, "connect_only_and_dns_hostname_required");
        return;
    }
    const std::string& host = decision.normalized_host;
    if (!decision.allowed) {
        respond(client, 403, "Forbidden");
        audit.record(interaction_id, "proxy_connect", "deny", host, port, decision.reason);
        return;
    }
    std::string connection_reason;
    const int upstream = connect_public(host, port, connection_reason);
    if (upstream < 0) {
        respond(client, 502, "Bad Gateway");
        audit.record(interaction_id, "proxy_connect", "deny", host, port, connection_reason, decision.matched_rule);
        return;
    }
    static constexpr char established[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
    if (!send_all(client, established, sizeof(established) - 1)) {
        ::close(upstream);
        audit.record(interaction_id, "proxy_connect", "deny", host, port, "client_write_failed", decision.matched_rule);
        return;
    }
    audit.record(interaction_id, "proxy_connect", "allow", host, port, decision.reason, decision.matched_rule);
    shadow::detail::relay_bidirectional(client, upstream);
    ::close(upstream);
}

std::vector<std::string> read_allowlist(const std::string& path) {
    std::ifstream input(path);
    if (!input) throw std::runtime_error("cannot open allowlist: " + path);
    std::vector<std::string> rules;
    std::string line;
    while (std::getline(input, line)) {
        const auto comment = line.find('#');
        if (comment != std::string::npos) line.resize(comment);
        const auto first = line.find_first_not_of(" \t\r\n");
        if (first == std::string::npos) continue;
        const auto last = line.find_last_not_of(" \t\r\n");
        rules.push_back(line.substr(first, last - first + 1));
    }
    return rules;
}

}  // namespace

int run_proxy(const std::string& allowlist_path, unsigned short port, shadow::AuditOptions audit_options) {
    try {
        stop_requested = 0;
        shadow::AuditLogger audit(std::move(audit_options));
        shadow::HostPolicy policy(read_allowlist(allowlist_path));
        int server = shadow::detail::create_socket_cloexec(AF_INET, SOCK_STREAM, 0);
        if (server < 0) throw std::runtime_error("socket() failed");
        int reuse = 1;
        (void)setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(server, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0 || ::listen(server, 128) < 0) {
            const auto error = std::string(std::strerror(errno));
            ::close(server);
            throw std::runtime_error("bind/listen failed: " + error);
        }
        std::cerr << "Shadow-MCP proxy listening on 127.0.0.1:" << port
                  << " (CONNECT :443 only; JSONL audit records)\n";
        struct sigaction stop_action {};
        stop_action.sa_handler = handle_stop_signal;
        sigemptyset(&stop_action.sa_mask);
        stop_action.sa_flags = 0;
        if (::sigaction(SIGINT, &stop_action, nullptr) < 0 || ::sigaction(SIGTERM, &stop_action, nullptr) < 0) {
            const std::string error = std::strerror(errno);
            ::close(server);
            throw std::runtime_error("cannot install termination handlers: " + error);
        }
        struct sigaction ignore_pipe {};
        ignore_pipe.sa_handler = SIG_IGN;
        sigemptyset(&ignore_pipe.sa_mask);
        if (::sigaction(SIGPIPE, &ignore_pipe, nullptr) < 0) {
            const std::string error = std::strerror(errno);
            ::close(server);
            throw std::runtime_error("cannot ignore SIGPIPE: " + error);
        }
        bool accept_failed = false;
        bool descriptor_pressure_logged = false;
        while (!stop_requested) {
            const int client = shadow::detail::accept_socket_cloexec(server);
            if (client < 0) {
                const int accept_error = errno;
                if (accept_error == EINTR) {
                    if (stop_requested) break;
                    continue;
                }
                if (accept_error == ECONNABORTED) continue;
#if defined(__linux__)
                // Linux can surface pending TCP network errors directly from accept(2).
                // Treat them like a transient failed connection, not a server failure.
                if (accept_error == ENETDOWN || accept_error == EPROTO ||
                    accept_error == ENOPROTOOPT || accept_error == EHOSTDOWN ||
                    accept_error == ENONET || accept_error == EHOSTUNREACH ||
                    accept_error == EOPNOTSUPP || accept_error == ENETUNREACH) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    continue;
                }
#endif
                if (accept_error == EMFILE || accept_error == ENFILE) {
                    if (!descriptor_pressure_logged) {
                        std::cerr << "accept temporarily unavailable: " << std::strerror(accept_error) << '\n';
                        descriptor_pressure_logged = true;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    continue;
                }
                std::cerr << "accept failed: " << std::strerror(accept_error) << '\n';
                accept_failed = true;
                break;
            }
            descriptor_pressure_logged = false;
            if (active_clients.fetch_add(1) >= kMaxClients) {
                active_clients.fetch_sub(1);
                respond(client, 503, "Service Unavailable");
                ::close(client);
                audit.record(audit.begin_interaction(), "proxy_client", "deny", "", 0, "connection_limit_reached");
                continue;
            }
            {
                std::lock_guard<std::mutex> lock(clients_mutex);
                client_fds.insert(client);
            }
            const std::uint64_t interaction_id = audit.begin_interaction();
            try {
                std::thread worker([client, &policy, &audit, interaction_id]() {
                    try {
                        handle_client(client, policy, audit, interaction_id);
                    } catch (const std::exception& e) {
                        std::cerr << "client handler failed: " << e.what() << '\n';
                    } catch (...) {
                        std::cerr << "client handler failed with an unknown exception\n";
                    }
                    {
                        std::lock_guard<std::mutex> lock(clients_mutex);
                        client_fds.erase(client);
                    }
                    ::close(client);
                    active_clients.fetch_sub(1);
                });
                worker.detach();
            } catch (const std::exception& e) {
                active_clients.fetch_sub(1);
                {
                    std::lock_guard<std::mutex> lock(clients_mutex);
                    client_fds.erase(client);
                }
                respond(client, 503, "Service Unavailable");
                ::close(client);
                audit.record(interaction_id, "proxy_client", "deny", "", 0, "worker_creation_failed");
                std::cerr << "cannot start client worker: " << e.what() << '\n';
            }
        }
        ::close(server);
        stop_clients();
        while (active_clients.load() != 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        const bool audit_flushed = audit.flush();
        if (accept_failed) {
            return 1;
        }
        if (!audit_flushed) return 1;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "shadow-mcp: " << e.what() << '\n';
        return 1;
    }
}
