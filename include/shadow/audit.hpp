#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace shadow {

struct AuditOptions {
    // Empty path writes JSON Lines to stdout. File sinks use private mode 0600.
    std::string file_path;
    std::uint64_t max_file_bytes = 10U * 1024U * 1024U;
    std::size_t backup_count = 3;
    std::size_t queue_capacity = 1024;
};

class AuditSink {
public:
    virtual ~AuditSink() = default;
    virtual bool write_line(const std::string& line, std::string& error) noexcept = 0;
    virtual bool flush(std::string& error) noexcept = 0;
};

class AuditLogger {
public:
    explicit AuditLogger(AuditOptions options = {});
    AuditLogger(std::unique_ptr<AuditSink> sink, std::size_t queue_capacity);
    ~AuditLogger();

    AuditLogger(const AuditLogger&) = delete;
    AuditLogger& operator=(const AuditLogger&) = delete;

    // Use one interaction ID for all records associated with an accepted client.
    std::uint64_t begin_interaction() noexcept;

    // Records policy outcomes without request headers, payloads, client addresses, or credentials.
    void record(std::uint64_t interaction_id, const std::string& action,
                const std::string& result,
                const std::string& host, unsigned short port,
                const std::string& reason, const std::string& policy_rule = {}) noexcept;

    // Wait until queued records and any queue-overflow notice have been written.
    bool flush() noexcept;
    std::uint64_t dropped_events() const noexcept;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace shadow
