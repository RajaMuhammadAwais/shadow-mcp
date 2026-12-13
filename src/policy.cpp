#include "shadow/policy.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#endif
#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace shadow {

std::string normalize_host(std::string host) {
    std::transform(host.begin(), host.end(), host.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    if (!host.empty() && host.back() == '.') host.pop_back();
    return host;
}

bool is_valid_dns_name(const std::string& host) {
    if (host.empty() || host.size() > 253) return false;
    if (host.front() == '.' || host.back() == '.') return false;
#ifdef _WIN32
    IN_ADDR ipv4{};
    if (::InetPtonA(AF_INET, host.c_str(), &ipv4) == 1) return false;
#else
    in_addr ipv4{};
    if (::inet_pton(AF_INET, host.c_str(), &ipv4) == 1) return false;
#endif

    // Resolvers may accept legacy IPv4 spellings such as 127.1, octal,
    // hexadecimal, or a single integer. Reject any host they parse as numeric.
#ifdef _WIN32
    ADDRINFOA hints{};
#else
    addrinfo hints{};
#endif
    hints.ai_family = AF_UNSPEC;
    hints.ai_flags = AI_NUMERICHOST;
#ifdef _WIN32
    PADDRINFOA numeric_result = nullptr;
    if (::GetAddrInfoA(host.c_str(), nullptr, &hints, &numeric_result) == 0) {
        ::FreeAddrInfoA(numeric_result);
#else
    addrinfo* numeric_result = nullptr;
    if (::getaddrinfo(host.c_str(), nullptr, &hints, &numeric_result) == 0) {
        ::freeaddrinfo(numeric_result);
#endif
        return false;
    }

    std::size_t label_start = 0;
    while (label_start < host.size()) {
        const auto dot = host.find('.', label_start);
        const auto end = dot == std::string::npos ? host.size() : dot;
        const auto length = end - label_start;
        if (length == 0 || length > 63) return false;
        if (host[label_start] == '-' || host[end - 1] == '-') return false;
        for (std::size_t i = label_start; i < end; ++i) {
            const unsigned char c = static_cast<unsigned char>(host[i]);
            if (!(std::isalnum(c) || c == '-')) return false;
        }
        if (dot == std::string::npos) break;
        label_start = dot + 1;
    }
    return true;
}

HostPolicy::HostPolicy(std::vector<std::string> rules) {
    rules_.reserve(rules.size());
    for (auto& rule : rules) {
        rule = normalize_host(std::move(rule));
        if (rule.rfind("*.", 0) == 0) {
            const auto base = rule.substr(2);
            if (!is_valid_dns_name(base)) throw std::invalid_argument("invalid allowlist pattern: " + rule);
            rules_.push_back(std::move(rule));
        } else {
            if (!is_valid_dns_name(rule)) throw std::invalid_argument("invalid allowlist hostname: " + rule);
            rules_.push_back(std::move(rule));
        }
    }
}

Decision HostPolicy::evaluate(std::string_view input, unsigned short port) const {
    std::string host = normalize_host(std::string(input));
    if (!is_valid_dns_name(host)) return {false, "invalid_or_non_dns_host", {}, std::move(host)};
    if (host == "localhost" || host == "local" ||
        (host.size() > 10 && host.compare(host.size() - 10, 10, ".localhost") == 0)) {
        return {false, "localhost_name_denied", {}, std::move(host)};
    }
    if (host.size() >= 6 && host.compare(host.size() - 6, 6, ".local") == 0) {
        return {false, "local_name_denied", {}, std::move(host)};
    }
    if (port != 443) return {false, "port_not_allowed", {}, std::move(host)};

    for (const auto& rule : rules_) {
        if (rule.rfind("*.", 0) == 0) {
            const std::string_view suffix(rule.data() + 1, rule.size() - 1);  // Includes the dot boundary.
            const std::string_view host_view(host);
            if (host_view.size() > suffix.size() &&
                host_view.substr(host_view.size() - suffix.size()) == suffix) {
                return {true, "host_allowlist_match", rule, std::move(host)};
            }
        } else if (host == rule) {
            return {true, "host_allowlist_match", rule, std::move(host)};
        }
    }
    return {false, "host_not_allowlisted", {}, std::move(host)};
}

}  // namespace shadow
