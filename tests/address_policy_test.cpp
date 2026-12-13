#include "shadow/address_policy.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include <cstdlib>
#include <iostream>
#include <string>

namespace {
int parse_address(int family, const char* text, void* destination) {
#ifdef _WIN32
    return ::InetPtonA(family, text, destination);
#else
    return ::inet_pton(family, text, destination);
#endif
}

void expect_v4(const char* text, bool expected) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    if (parse_address(AF_INET, text, &address.sin_addr) != 1) std::abort();
    const bool actual = shadow::is_public_destination(reinterpret_cast<const sockaddr*>(&address));
    if (actual != expected) {
        std::cerr << "FAIL IPv4 " << text << ": got " << actual << ", expected " << expected << '\n';
        std::exit(1);
    }
    std::cout << "PASS IPv4 " << text << '\n';
}

void expect_v6(const char* text, bool expected) {
    sockaddr_in6 address{};
    address.sin6_family = AF_INET6;
    if (parse_address(AF_INET6, text, &address.sin6_addr) != 1) std::abort();
    const bool actual = shadow::is_public_destination(reinterpret_cast<const sockaddr*>(&address));
    if (actual != expected) {
        std::cerr << "FAIL IPv6 " << text << ": got " << actual << ", expected " << expected << '\n';
        std::exit(1);
    }
    std::cout << "PASS IPv6 " << text << '\n';
}
}

int main() {
    expect_v4("8.8.8.8", true);
    expect_v4("10.1.2.3", false);
    expect_v4("100.64.0.1", false);
    expect_v4("127.0.0.1", false);
    expect_v4("192.0.0.1", false);
    expect_v4("192.0.0.8", false);
    expect_v4("192.0.0.9", true);
    expect_v4("192.0.0.10", true);
    expect_v4("192.0.0.170", false);
    expect_v4("192.0.0.171", false);
    expect_v4("169.254.169.254", false);
    expect_v4("192.0.2.1", false);
    expect_v4("192.88.99.1", false);
    expect_v4("192.31.196.1", true);
    expect_v4("192.52.193.1", true);
    expect_v4("198.51.100.2", false);
    expect_v4("203.0.113.5", false);
    expect_v4("240.0.0.1", false);

    expect_v6("2606:4700:4700::1111", true);
    expect_v6("::1", false);
    expect_v6("::", false);
    expect_v6("::ffff:127.0.0.1", false);
    expect_v6("fc00::1", false);
    expect_v6("fe80::1", false);
    expect_v6("ff02::1", false);
    expect_v6("2001::1", false);
    expect_v6("2001:100::1", false);
    expect_v6("2001:1ff::1", false);
    expect_v6("2001:200::1", true);
    expect_v6("2001:2::1", false);
    expect_v6("2001:db8::1", false);
    expect_v6("2002::1", false);
    expect_v6("3ff0::1", true);
    expect_v6("3ffe::1", false);
    expect_v6("3fff::1", false);
    expect_v6("3fff:0fff::1", false);
    expect_v6("3fff:1000::1", true);
    return 0;
}
