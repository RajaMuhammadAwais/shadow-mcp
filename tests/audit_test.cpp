#include "shadow/audit.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

class BlockingSink final : public shadow::AuditSink {
public:
    bool write_line(const std::string& line, std::string& error) noexcept override {
        (void)error;
        std::unique_lock<std::mutex> lock(mutex_);
        if (!blocked_once_) {
            blocked_once_ = true;
            entered_ = true;
            condition_.notify_all();
            condition_.wait(lock, [this] { return released_; });
        }
        lines_.push_back(line);
        return true;
    }

    bool flush(std::string& error) noexcept override {
        (void)error;
        return true;
    }

    void wait_until_blocked() {
        std::unique_lock<std::mutex> lock(mutex_);
        condition_.wait(lock, [this] { return entered_; });
    }

    void release() {
        std::lock_guard<std::mutex> lock(mutex_);
        released_ = true;
        condition_.notify_all();
    }

    std::vector<std::string> lines() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return lines_;
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    std::vector<std::string> lines_;
    bool entered_ = false;
    bool released_ = false;
    bool blocked_once_ = false;
};

class FailingSink final : public shadow::AuditSink {
public:
    bool write_line(const std::string& line, std::string& error) noexcept override {
        (void)line;
        error = "injected sink failure";
        return false;
    }

    bool flush(std::string& error) noexcept override {
        (void)error;
        return false;
    }
};

std::vector<std::string> read_lines(const fs::path& path) {
    std::ifstream input(path);
    std::vector<std::string> result;
    std::string line;
    while (std::getline(input, line)) result.push_back(line);
    require(input.eof(), "failed while reading audit output");
    return result;
}

void test_bounded_queue_reports_loss_and_correlates_events() {
    auto sink = std::make_unique<BlockingSink>();
    BlockingSink* observer = sink.get();
    shadow::AuditLogger logger(std::move(sink), 2);
    const std::uint64_t interaction = logger.begin_interaction();
    logger.record(interaction, "proxy_connect", "deny", "alpha.example", 443, "not_allowed", "*.example");
    observer->wait_until_blocked();
    for (int index = 0; index < 20; ++index) {
        logger.record(interaction, "proxy_connect", "deny", "alpha.example", 443, "not_allowed", "*.example");
    }
    require(logger.dropped_events() == 18, "bounded queue did not report the exact overflow count");
    observer->release();
    require(logger.flush(), "injected audit sink failed unexpectedly");
    const auto lines = observer->lines();
    require(lines.size() == 4, "unexpected number of written records and loss notice");
    bool saw_loss = false;
    std::string shared_interaction_id;
    for (const std::string& line : lines) {
        require(line.size() >= 2 && line.back() == '\n' && line[line.size() - 2] == '}' &&
                    line.find("\"schema_version\":1") != std::string::npos,
                "audit event is not one complete JSON object per line");
        if (line.find("\"action\":\"audit_event_loss\"") != std::string::npos) {
            saw_loss = line.find("\"result\":\"notice\"") != std::string::npos &&
                       line.find("\"dropped_events\":18") != std::string::npos;
        } else {
            const std::string key = "\"interaction_id\":\"";
            const auto id_start = line.find(key);
            require(id_start != std::string::npos, "interaction identifier is missing");
            const auto value_start = id_start + key.size();
            const auto value_end = line.find('"', value_start);
            require(value_end != std::string::npos, "interaction identifier is malformed");
            const std::string interaction_id = line.substr(value_start, value_end - value_start);
            require(interaction_id.rfind(std::to_string(::getpid()) + ":", 0) == 0,
                    "interaction identifier is not process-correlated");
            if (shared_interaction_id.empty()) shared_interaction_id = interaction_id;
            require(interaction_id == shared_interaction_id, "records from one request do not share an interaction identifier");
            require(line.find("\"process_instance_id\":") != std::string::npos,
                    "process-instance identifier is missing");
            require(line.find("\"action\":\"proxy_connect\"") != std::string::npos &&
                    line.find("\"result\":\"deny\"") != std::string::npos,
                    "structured action/result fields are missing");
            require(line.find("\"policy_rule\":\"*.example\"") != std::string::npos,
                    "matched policy rule was not recorded");
        }
    }
    require(saw_loss, "queue overflow was not emitted as an explicit loss event");
}

void test_private_file_rotation_and_json_escaping(const fs::path& directory) {
    shadow::AuditOptions options;
    options.file_path = (directory / "events.jsonl").string();
    options.max_file_bytes = 2300;
    options.backup_count = 2;
    options.queue_capacity = 64;
    {
        shadow::AuditLogger logger(options);
        const auto interaction = logger.begin_interaction();
        for (int index = 0; index < 18; ++index) {
            const std::string reason = index == 0 ? "line\nbreak\tand\"quote" : "host_not_allowlisted";
            logger.record(interaction, "proxy_connect", "deny", "service.example", 443, reason, "service.example");
        }
        require(logger.flush(), "audit file flush failed");
    }

    std::size_t total_lines = 0;
    bool saw_escaped_controls = false;
    require(fs::exists(options.file_path + ".1") && fs::exists(options.file_path + ".2"),
            "audit file did not rotate into the configured backups");
    for (const std::string& suffix : {std::string(), std::string(".1"), std::string(".2")}) {
        const fs::path file = options.file_path + suffix;
        if (!fs::exists(file)) continue;
        struct stat status {};
        require(::stat(file.c_str(), &status) == 0, "cannot stat rotated audit file");
        require(S_ISREG(status.st_mode), "audit output is not a regular file");
        require((status.st_mode & 0077) == 0, "audit output permissions are broader than 0600");
        for (const std::string& line : read_lines(file)) {
            require(line.size() >= 2 && line.front() == '{' && line.back() == '}',
                    "rotation split or corrupted a JSONL record");
            require(line.find("\"process_id\":" + std::to_string(::getpid())) != std::string::npos,
                    "proxy process identity is missing from an audit event");
            require(line.find("\"policy_rule\":\"service.example\"") != std::string::npos,
                    "policy rule correlation is missing");
            if (line.find("line\\nbreak\\tand\\\"quote") != std::string::npos) saw_escaped_controls = true;
            ++total_lines;
        }
    }
    require(total_lines == 18, "audit rotation lost or duplicated event records");
    require(saw_escaped_controls, "control characters were not escaped in JSON output");

    struct stat lock_status {};
    const fs::path lock_path = options.file_path + ".lock";
    require(::stat(lock_path.c_str(), &lock_status) == 0, "audit lock file was not created");
    require((lock_status.st_mode & 0077) == 0, "audit lock permissions are broader than 0600");
}

void test_symlink_audit_target_is_rejected(const fs::path& directory) {
    const fs::path target = directory / "target.txt";
    const fs::path link = directory / "audit-link.jsonl";
    std::ofstream(target) << "do not replace\n";
    fs::create_symlink(target, link);
    shadow::AuditOptions options;
    options.file_path = link.string();
    bool rejected = false;
    try {
        shadow::AuditLogger logger(options);
    } catch (const std::exception&) {
        rejected = true;
    }
    require(rejected, "symlink audit destination was accepted");
    std::ifstream input(target);
    std::string content;
    std::getline(input, content);
    require(content == "do not replace", "symlink target was modified");
}

void test_oversized_record_does_not_exceed_rotation_bound(const fs::path& directory) {
    shadow::AuditOptions options;
    options.file_path = (directory / "bounded.jsonl").string();
    options.max_file_bytes = 512;
    options.queue_capacity = 4;
    {
        shadow::AuditLogger logger(options);
        logger.record(logger.begin_interaction(), "proxy_connect", "deny", "large.example", 443,
                      std::string(600, 'x'));
        require(!logger.flush(), "oversized audit record was accepted by the file sink");
        require(logger.dropped_events() == 1, "oversized audit record was not counted as lost");
    }
    require(fs::file_size(options.file_path) == 0,
            "oversized audit record exceeded the configured file-size bound");
}

void test_fifo_audit_target_is_rejected(const fs::path& directory) {
    const fs::path fifo = directory / "audit-fifo.jsonl";
    require(::mkfifo(fifo.c_str(), 0600) == 0, "cannot create FIFO audit target");
    shadow::AuditOptions options;
    options.file_path = fifo.string();
    bool rejected = false;
    try {
        shadow::AuditLogger logger(options);
    } catch (const std::exception&) {
        rejected = true;
    }
    require(rejected, "FIFO audit destination was not rejected promptly");
}

void test_preexisting_backup_is_made_private(const fs::path& directory) {
    shadow::AuditOptions options;
    options.file_path = (directory / "private-backup.jsonl").string();
    options.max_file_bytes = 512;
    options.backup_count = 2;
    options.queue_capacity = 8;
    const fs::path old_backup = options.file_path + ".1";
    {
        std::ofstream(old_backup) << "previous backup\n";
        require(::chmod(old_backup.c_str(), 0644) == 0, "cannot prepare readable backup fixture");
    }
    {
        shadow::AuditLogger logger(options);
        const auto interaction = logger.begin_interaction();
        logger.record(interaction, "proxy_connect", "deny", "private.example", 443,
                      std::string(100, 'r'));
        logger.record(interaction, "proxy_connect", "deny", "private.example", 443,
                      std::string(100, 'r'));
        require(logger.flush(), "audit rotation with existing backup failed");
    }
    struct stat status {};
    const fs::path retained_backup = options.file_path + ".2";
    require(::stat(retained_backup.c_str(), &status) == 0, "pre-existing backup was not retained");
    require((status.st_mode & 0077) == 0, "pre-existing backup remained readable after rotation");
}

void test_hard_link_audit_target_is_rejected(const fs::path& directory) {
    const fs::path target = directory / "hardlink-target.txt";
    const fs::path alias = directory / "hardlink-audit.jsonl";
    std::ofstream(target) << "preserve linked file\n";
    fs::create_hard_link(target, alias);
    shadow::AuditOptions options;
    options.file_path = alias.string();
    bool rejected = false;
    try {
        shadow::AuditLogger logger(options);
    } catch (const std::exception&) {
        rejected = true;
    }
    require(rejected, "hard-linked audit destination was accepted");
    std::ifstream input(target);
    std::string content;
    std::getline(input, content);
    require(content == "preserve linked file", "hard-linked destination was modified");
}

void test_sink_failure_is_reported_and_counted() {
    shadow::AuditLogger logger(std::make_unique<FailingSink>(), 2);
    logger.record(logger.begin_interaction(), "proxy_connect", "deny", "private.example", 443,
                  "host_not_allowlisted");
    require(!logger.flush(), "sink write failure was reported as a successful flush");
    require(logger.dropped_events() == 1, "failed sink write was not counted as a lost event");
}

void test_group_or_world_writable_directory_is_rejected(const fs::path& directory) {
    const fs::path unsafe_directory = directory / "unsafe-directory";
    fs::create_directory(unsafe_directory);
    require(::chmod(unsafe_directory.c_str(), 0777) == 0, "cannot prepare unsafe directory test");
    shadow::AuditOptions options;
    options.file_path = (unsafe_directory / "events.jsonl").string();
    bool rejected = false;
    try {
        shadow::AuditLogger logger(options);
    } catch (const std::exception&) {
        rejected = true;
    }
    require(rejected, "group/world-writable audit directory was accepted");
}

void test_cooperating_logger_lock_is_exclusive(const fs::path& directory) {
    shadow::AuditOptions options;
    options.file_path = (directory / "exclusive.jsonl").string();
    shadow::AuditLogger first(options);
    bool rejected = false;
    try {
        shadow::AuditLogger second(options);
    } catch (const std::exception&) {
        rejected = true;
    }
    require(rejected, "a second logger opened the same locked audit destination");
    require(first.flush(), "first logger failed to flush after lock-conflict test");
}

}  // namespace

int main() {
    char template_path[] = "/tmp/shadow-audit-test-XXXXXX";
    char* created = ::mkdtemp(template_path);
    if (created == nullptr) {
        std::cerr << "mkdtemp failed\n";
        return 1;
    }
    const fs::path directory(created);
    try {
        test_bounded_queue_reports_loss_and_correlates_events();
        test_private_file_rotation_and_json_escaping(directory);
        test_oversized_record_does_not_exceed_rotation_bound(directory);
        test_fifo_audit_target_is_rejected(directory);
        test_preexisting_backup_is_made_private(directory);
        test_symlink_audit_target_is_rejected(directory);
        test_hard_link_audit_target_is_rejected(directory);
        test_sink_failure_is_reported_and_counted();
        test_group_or_world_writable_directory_is_rejected(directory);
        test_cooperating_logger_lock_is_exclusive(directory);
        fs::remove_all(directory);
        std::cout << "PASS: audit queue, loss reporting, correlation, permissions, rotation, and escaping\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        fs::remove_all(directory);
        return 1;
    }
}
