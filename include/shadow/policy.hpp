#pragma once

#include <string>
#include <vector>

namespace shadow {

struct Decision {
    bool allowed;
    std::string reason;
    std::string matched_rule;
};

class HostPolicy {
public:
    explicit HostPolicy(std::vector<std::string> rules);
    Decision evaluate(const std::string& host, unsigned short port) const;

private:
    std::vector<std::string> rules_;
};

std::string normalize_host(std::string host);
bool is_valid_dns_name(const std::string& host);

}  // namespace shadow
