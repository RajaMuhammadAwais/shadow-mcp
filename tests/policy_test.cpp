#ifdef _WIN32
#include <winsock2.h>
#endif

#include "shadow/policy.hpp"

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
#ifdef _WIN32
class WinsockSession {
public:
    WinsockSession() {
        WSADATA data{};
        const int result = ::WSAStartup(MAKEWORD(2, 2), &data);
        if (result != 0) {
            throw std::runtime_error("WSAStartup failed with error " + std::to_string(result));
        }
    }

    ~WinsockSession() { ::WSACleanup(); }

    WinsockSession(const WinsockSession&) = delete;
    WinsockSession& operator=(const WinsockSession&) = delete;
};
#endif

void expect(bool condition, const std::string& name) {
    if (!condition) {
        std::cerr << "FAIL: " << name << '\n';
        std::exit(1);
    }
    std::cout << "PASS: " << name << '\n';
}
}

int main() {
#ifdef _WIN32
    [[maybe_unused]] WinsockSession winsock_session;
#endif
    const shadow::HostPolicy policy({"api.example.com", "*.trusted.test"});
    expect(policy.evaluate("API.EXAMPLE.COM.", 443).allowed, "case and trailing-dot normalization");
    expect(policy.evaluate("API.EXAMPLE.COM.", 443).normalized_host == "api.example.com",
           "policy returns its canonical validated hostname");
    expect(policy.evaluate("api.example.com", 443).matched_rule == "api.example.com", "exact allowlist rule identity");
    expect(!policy.evaluate("api.example.com..", 443).allowed, "repeated trailing dots rejected");
    expect(policy.evaluate("one.trusted.test", 443).allowed, "wildcard allows subdomain");
    expect(policy.evaluate("one.trusted.test", 443).matched_rule == "*.trusted.test", "wildcard allowlist rule identity");
    expect(!policy.evaluate("trusted.test", 443).allowed, "wildcard excludes apex");
    expect(!policy.evaluate("eviltrusted.test", 443).allowed, "suffix match requires label boundary");
    expect(!policy.evaluate("api.example.com", 80).allowed, "non-443 ports denied");
    expect(!policy.evaluate("localhost", 443).allowed, "localhost denied");
    expect(!policy.evaluate("local", 443).allowed, "exact local mDNS name denied");
    expect(!policy.evaluate("host.local", 443).allowed, "local mDNS name denied");
    expect(!policy.evaluate("127.0.0.1", 443).allowed, "IP literals rejected as non-DNS names");
    expect(!policy.evaluate("bad..example.com", 443).allowed, "malformed hostname rejected");
    expect(!policy.evaluate("127.1", 443).allowed, "short numeric IPv4 form rejected");
    expect(!policy.evaluate("0177.0.0.1", 443).allowed, "octal IPv4 form rejected");
    expect(!policy.evaluate("0x7f000001", 443).allowed, "hexadecimal IPv4 form rejected");
    expect(!policy.evaluate("134744072", 443).allowed, "single-integer IPv4 form rejected");
    expect(!shadow::is_valid_dns_name("127.1"), "short numeric IPv4 is not a DNS name");
    expect(!shadow::is_valid_dns_name("0177.0.0.1"), "octal numeric IPv4 is not a DNS name");
    expect(!shadow::is_valid_dns_name("0x7f000001"), "hex numeric IPv4 is not a DNS name");
    expect(!shadow::is_valid_dns_name("134744072"), "integer numeric IPv4 is not a DNS name");
    expect(!policy.evaluate("not-listed.example", 443).allowed, "default deny");

    bool invalid_rule_threw = false;
    try {
        const shadow::HostPolicy invalid({"*.bad..example"});
    } catch (const std::invalid_argument&) {
        invalid_rule_threw = true;
    }
    expect(invalid_rule_threw, "malformed allowlist rule fails closed");

    bool numeric_rule_threw = false;
    try {
        const shadow::HostPolicy invalid({"127.1"});
    } catch (const std::invalid_argument&) {
        numeric_rule_threw = true;
    }
    expect(numeric_rule_threw, "legacy numeric IPv4 allowlist rule fails closed");
    return 0;
}
