#include "shadow/address_policy.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include <cstdint>
#include <cstring>

namespace shadow {
namespace {
bool public_ipv4(std::uint32_t ip) {
    const unsigned int b0 = (ip >> 24) & 0xff;
    const unsigned int b1 = (ip >> 16) & 0xff;
    const unsigned int b2 = (ip >> 8) & 0xff;

    if (b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224) return false;
    if (b0 == 100 && b1 >= 64 && b1 <= 127) return false;  // Shared address space.
    if (b0 == 169 && b1 == 254) return false;              // Link-local.
    if (b0 == 172 && b1 >= 16 && b1 <= 31) return false;
    if (b0 == 192 && b1 == 0 && b2 == 0) {
        const unsigned int b3 = ip & 0xff;
        return b3 == 9 || b3 == 10;  // IANA marks these two /32 anycast assignments globally reachable.
    }
    if (b0 == 192 && b1 == 0 && b2 == 2) return false;  // 192.0.2.0/24, documentation.
    if (b0 == 192 && (b1 == 168 || (b1 == 88 && b2 == 99))) return false;
    if (b0 == 198 && (b1 == 18 || b1 == 19 || (b1 == 51 && b2 == 100))) return false;
    if (b0 == 203 && b1 == 0 && b2 == 113) return false;
    return true;
}
}  // namespace

bool is_public_destination(const sockaddr* address) {
    if (address == nullptr) return false;
    if (address->sa_family == AF_INET) {
        const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(address);
        return public_ipv4(ntohl(ipv4->sin_addr.s_addr));
    }
    if (address->sa_family != AF_INET6) return false;

    const auto* ipv6 = reinterpret_cast<const sockaddr_in6*>(address);
    const auto* bytes = reinterpret_cast<const unsigned char*>(&ipv6->sin6_addr);
    static constexpr unsigned char mapped_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (std::memcmp(bytes, mapped_prefix, sizeof(mapped_prefix)) == 0) {
        sockaddr_in mapped{};
        mapped.sin_family = AF_INET;
        std::memcpy(&mapped.sin_addr, bytes + 12, sizeof(mapped.sin_addr));
        return public_ipv4(ntohl(mapped.sin_addr.s_addr));
    }

    // IANA allocations currently place IPv6 global unicast in 2000::/3.
    if ((bytes[0] & 0xe0) != 0x20) return false;

    // Conservatively reject special-purpose ranges whose reachability is false,
    // unspecified, or reserved by IANA, including documentation and 6to4 space.
    if (bytes[0] == 0x20 && bytes[1] == 0x01 && (bytes[2] & 0xfe) == 0x00) return false; // 2001::/23
    if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x00 && bytes[3] == 0x02 && bytes[4] == 0 && bytes[5] == 0) return false; // 2001:2::/48
    if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8) return false; // 2001:db8::/32
    if (bytes[0] == 0x20 && bytes[1] == 0x02) return false; // 2002::/16, 6to4
    if (bytes[0] == 0x3f && bytes[1] == 0xff && (bytes[2] & 0xf0) == 0x00) return false; // 3fff::/20 documentation
    if (bytes[0] == 0x3f && bytes[1] == 0xfe) return false; // 3ffe::/16, reserved/returned by IANA
    return true;
}

}  // namespace shadow
