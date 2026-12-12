#include "shadow/address_policy.hpp"
#include "shadow/policy.hpp"
#include "shadow/tunnel.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cctype>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
constexpr int kMaxHeaderBytes = 16 * 1024;
constexpr int kMaxClients = 64;
constexpr int kConnectTimeoutMs = 5000;
constexpr int kRequestHeaderTimeoutMs = 10000;
std::atomic<int> active_clients{0};
std::mutex log_mutex;

std::string json_escape(const std::string& in) {
    std::ostringstream out;
    for (const unsigned char c : in) {
        switch (c) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (c < 0x20) out << "?";
                else out << static_cast<char>(c);
        }
    }
    return out.str();
}

void audit(const std::string& action, const std::string& host, unsigned short port, const std::string& reason) {
    const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tm{};
    gmtime_r(&now, &tm);
    std::ostringstream timestamp;
    timestamp << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    std::lock_guard<std::mutex> lock(log_mutex);
    std::cout << "{\"time\":\"" << timestamp.str() << "\",\"action\":\"" << json_escape(action)
              << "\",\"host\":\"" << json_escape(host) << "\",\"port\":" << port
              << ",\"reason\":\"" << json_escape(reason) << "\"}" << std::endl;
}

bool send_all(int fd, const char* data, std::size_t size) {
    std::size_t sent = 0;
    while (sent < size) {
        const auto n = ::send(fd, data + sent, size - sent, MSG_NOSIGNAL);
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
        int fd = ::socket(item->ai_family, item->ai_socktype | SOCK_CLOEXEC, item->ai_protocol);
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

bool parse_connect_target(const std::string& request, std::string& host, unsigned short& port) {
    const auto line_end = request.find("\r\n");
    if (line_end == std::string::npos) return false;
    std::istringstream line(request.substr(0, line_end));
    std::string method, target, version, extra;
    if (!(line >> method >> target >> version) || line >> extra || method != "CONNECT" ||
        (version != "HTTP/1.0" && version != "HTTP/1.1")) return false;
    const auto colon = target.rfind(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 == target.size()) return false;
    host = target.substr(0, colon);
    const auto port_text = target.substr(colon + 1);
    if (!std::all_of(port_text.begin(), port_text.end(), [](unsigned char c) { return std::isdigit(c); })) return false;
    try {
        const auto parsed = std::stoul(port_text);
        if (parsed == 0 || parsed > 65535) return false;
        port = static_cast<unsigned short>(parsed);
    } catch (...) {
        return false;
    }
    return shadow::is_valid_dns_name(shadow::normalize_host(host));
}

void handle_client(int client, const shadow::HostPolicy& policy) {
    std::string request;
    if (!read_request(client, request)) {
        respond(client, 400, "Bad Request");
        audit("deny", "", 0, "invalid_or_oversized_request");
        return;
    }
    std::string host;
    unsigned short port = 0;
    if (!parse_connect_target(request, host, port)) {
        respond(client, 400, "Bad Request");
        audit("deny", "", 0, "connect_only_and_dns_hostname_required");
        return;
    }
    host = shadow::normalize_host(host);
    const auto decision = policy.evaluate(host, port);
    if (!decision.allowed) {
        respond(client, 403, "Forbidden");
        audit("deny", host, port, decision.reason);
        return;
    }
    std::string connection_reason;
    const int upstream = connect_public(host, port, connection_reason);
    if (upstream < 0) {
        respond(client, 502, "Bad Gateway");
        audit("deny", host, port, connection_reason);
        return;
    }
    static constexpr char established[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
    if (!send_all(client, established, sizeof(established) - 1)) {
        ::close(upstream);
        return;
    }
    audit("allow", host, port, decision.reason);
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

int run_proxy(const std::string& allowlist_path, unsigned short port) {
    try {
        shadow::HostPolicy policy(read_allowlist(allowlist_path));
        int server = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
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
                  << " (CONNECT :443 only; policy decisions logged as JSONL)\n";
        bool accept_failed = false;
        bool descriptor_pressure_logged = false;
        while (true) {
            const int client = ::accept4(server, nullptr, nullptr, SOCK_CLOEXEC);
            if (client < 0) {
                const int accept_error = errno;
                if (accept_error == EINTR || accept_error == ECONNABORTED) continue;
                if (accept_error == EMFILE || accept_error == ENFILE) {
                    if (!descriptor_pressure_logged) {
                        std::cerr << "accept4 temporarily unavailable: " << std::strerror(accept_error) << '\n';
                        descriptor_pressure_logged = true;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    continue;
                }
                std::cerr << "accept4 failed: " << std::strerror(accept_error) << '\n';
                accept_failed = true;
                break;
            }
            descriptor_pressure_logged = false;
            if (active_clients.fetch_add(1) >= kMaxClients) {
                active_clients.fetch_sub(1);
                respond(client, 503, "Service Unavailable");
                ::close(client);
                audit("deny", "", 0, "connection_limit_reached");
                continue;
            }
            try {
                std::thread worker([client, &policy]() {
                    try {
                        handle_client(client, policy);
                    } catch (const std::exception& e) {
                        std::cerr << "client handler failed: " << e.what() << '\n';
                    } catch (...) {
                        std::cerr << "client handler failed with an unknown exception\n";
                    }
                    ::close(client);
                    active_clients.fetch_sub(1);
                });
                worker.detach();
            } catch (const std::exception& e) {
                active_clients.fetch_sub(1);
                respond(client, 503, "Service Unavailable");
                ::close(client);
                audit("deny", "", 0, "worker_creation_failed");
                std::cerr << "cannot start client worker: " << e.what() << '\n';
            }
        }
        ::close(server);
        if (accept_failed) {
            // Detached client handlers reference policy; keep it alive until
            // every handler has finished before returning from this function.
            while (active_clients.load() != 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            return 1;
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "shadow-mcp: " << e.what() << '\n';
        return 1;
    }
}
