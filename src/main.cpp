#include "shadow/audit.hpp"

#include <charconv>
#include <iostream>
#include <string>
#include <utility>

int run_proxy(const std::string& allowlist_path, unsigned short port, shadow::AuditOptions audit_options);

int main(int argc, char** argv) {
    std::string allowlist;
    shadow::AuditOptions audit_options;
    unsigned long port = 8765;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if ((arg == "--allowlist" || arg == "-a") && i + 1 < argc) {
            allowlist = argv[++i];
        } else if ((arg == "--port" || arg == "-p") && i + 1 < argc) {
            const std::string text = argv[++i];
            const auto result = std::from_chars(text.data(), text.data() + text.size(), port);
            if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || port == 0 || port > 65535) {
                std::cerr << "invalid port\n";
                return 2;
            }
        } else if (arg == "--audit-file" && i + 1 < argc) {
            audit_options.file_path = argv[++i];
            if (audit_options.file_path.empty()) {
                std::cerr << "--audit-file requires a non-empty absolute path\n";
                return 2;
            }
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "Usage: shadow-mcp-proxy --allowlist FILE [--port PORT] [--audit-file ABSOLUTE_PATH]\n"
                         "Starts a loopback-only HTTPS CONNECT proxy. Only allowlisted DNS names on port 443 are permitted.\n"
                         "Audit records are JSONL on stdout unless --audit-file selects a private rotating file.\n";
            return 0;
        } else {
            std::cerr << "unknown or incomplete argument: " << arg << '\n';
            return 2;
        }
    }
    if (allowlist.empty()) {
        std::cerr << "--allowlist is required; an empty policy must not silently permit traffic\n";
        return 2;
    }
    return run_proxy(allowlist, static_cast<unsigned short>(port), std::move(audit_options));
}
