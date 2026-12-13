#include "shadow/audit.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <limits>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <utility>

namespace shadow {
namespace {

constexpr std::uint64_t kDefaultMaxFileBytes = 10U * 1024U * 1024U;
constexpr std::size_t kDefaultBackups = 3;
constexpr std::uint64_t kMinRotatedFileBytes = 512;
constexpr std::size_t kMaxBackups = 10;

bool write_all(int fd, const char* data, std::size_t size, std::string& error) noexcept {
    std::size_t offset = 0;
    while (offset < size) {
        const ssize_t written = ::write(fd, data + offset, size - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) {
            error = std::strerror(written == 0 ? EIO : errno);
            return false;
        }
        offset += static_cast<std::size_t>(written);
    }
    return true;
}

std::string json_escape(const std::string& input) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string output;
    output.reserve(input.size());
    for (const unsigned char byte : input) {
        switch (byte) {
            case '"': output += "\\\""; break;
            case '\\': output += "\\\\"; break;
            case '\b': output += "\\b"; break;
            case '\f': output += "\\f"; break;
            case '\n': output += "\\n"; break;
            case '\r': output += "\\r"; break;
            case '\t': output += "\\t"; break;
            default:
                if (byte < 0x20U) {
                    output += "\\u00";
                    output.push_back(hex[(byte >> 4U) & 0x0fU]);
                    output.push_back(hex[byte & 0x0fU]);
                } else {
                    output.push_back(static_cast<char>(byte));
                }
        }
    }
    return output;
}

std::string timestamp_utc() {
    const auto now = std::chrono::system_clock::now();
    const auto epoch = now.time_since_epoch();
    const auto whole_seconds = std::chrono::duration_cast<std::chrono::seconds>(epoch);
    const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(epoch - whole_seconds).count();
    const std::time_t seconds = static_cast<std::time_t>(whole_seconds.count());
    std::tm utc{};
    if (::gmtime_r(&seconds, &utc) == nullptr) {
        throw std::runtime_error("gmtime_r failed while formatting audit timestamp");
    }
    std::ostringstream output;
    output << std::put_time(&utc, "%Y-%m-%dT%H:%M:%S") << '.'
           << std::setw(6) << std::setfill('0') << micros << 'Z';
    return output.str();
}

std::string make_event_line(std::uint64_t process_id, std::uint64_t process_instance,
                            std::uint64_t event_sequence,
                            std::uint64_t interaction_sequence,
                            const std::string& action, const std::string& result,
                            const std::string& host,
                            unsigned short port, const std::string& reason,
                            const std::string& policy_rule,
                            std::uint64_t dropped = 0) {
    const std::string instance_id = std::to_string(process_instance);
    const std::string event_id = std::to_string(process_id) + ":" + instance_id + ":" + std::to_string(event_sequence);
    const std::string interaction_id = std::to_string(process_id) + ":" + instance_id + ":" + std::to_string(interaction_sequence);
    std::ostringstream output;
    output << "{\"schema_version\":1,\"time\":\"" << timestamp_utc()
           << "\",\"event_id\":\"" << event_id << "\",\"interaction_id\":\""
           << interaction_id << "\",\"process_id\":" << process_id
           << ",\"process_instance_id\":" << process_instance
           << ",\"action\":\"" << json_escape(action)
           << "\",\"result\":\"" << json_escape(result)
           << "\",\"host\":\"" << json_escape(host)
           << "\",\"port\":" << port << ",\"reason\":\"" << json_escape(reason)
           << "\",\"policy_rule\":";
    if (policy_rule.empty()) output << "null";
    else output << '"' << json_escape(policy_rule) << '"';
    if (dropped != 0) output << ",\"dropped_events\":" << dropped;
    output << "}\n";
    return output.str();
}

class StdoutSink final : public AuditSink {
public:
    bool write_line(const std::string& line, std::string& error) noexcept override {
        return write_all(STDOUT_FILENO, line.data(), line.size(), error);
    }

    bool flush(std::string& error) noexcept override {
        (void)error;
        return true;
    }
};

class RotatingFileSink final : public AuditSink {
public:
    explicit RotatingFileSink(const AuditOptions& options)
        : max_bytes_(options.max_file_bytes), backup_count_(options.backup_count) {
        if (max_bytes_ < kMinRotatedFileBytes) {
            throw std::invalid_argument("audit max file size must be at least 512 bytes");
        }
        if (backup_count_ == 0 || backup_count_ > kMaxBackups) {
            throw std::invalid_argument("audit backup count must be between 1 and 10");
        }
        const std::filesystem::path requested(options.file_path);
        if (!requested.is_absolute() || requested.filename().empty() ||
            requested.filename() == "." || requested.filename() == "..") {
            throw std::invalid_argument("--audit-file requires an absolute file path");
        }
        std::error_code error_code;
        const auto parent = std::filesystem::canonical(requested.parent_path(), error_code);
        if (error_code) throw std::runtime_error("cannot resolve audit directory: " + error_code.message());
        directory_fd_ = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (directory_fd_ < 0) throw std::runtime_error("cannot open audit directory: " + std::string(std::strerror(errno)));
        struct stat directory_status {};
        if (::fstat(directory_fd_, &directory_status) != 0 ||
            !S_ISDIR(directory_status.st_mode) ||
            (directory_status.st_uid != ::geteuid() && directory_status.st_uid != 0) ||
            (directory_status.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            close_directory();
            throw std::runtime_error("audit directory must be owned by the effective user or root and not group/world writable");
        }
        name_ = requested.filename().string();
        if (name_.find('/') != std::string::npos || name_.empty()) {
            close_directory();
            throw std::invalid_argument("invalid audit file name");
        }
        try {
            open_lock();
            open_log(false);
        } catch (...) {
            if (file_fd_ >= 0) (void)::close(file_fd_);
            if (lock_fd_ >= 0) (void)::close(lock_fd_);
            file_fd_ = -1;
            lock_fd_ = -1;
            close_directory();
            throw;
        }
    }

    ~RotatingFileSink() override {
        if (file_fd_ >= 0) (void)::close(file_fd_);
        if (lock_fd_ >= 0) (void)::close(lock_fd_);
        close_directory();
    }

    bool write_line(const std::string& line, std::string& error) noexcept override {
        if (file_fd_ < 0) {
            error = "audit file is not open";
            return false;
        }
        if (static_cast<std::uint64_t>(line.size()) > max_bytes_) {
            error = "audit record exceeds the configured maximum file size";
            return false;
        }
        if (line.size() > std::numeric_limits<std::uint64_t>::max() - file_size_) {
            error = "audit file size counter overflow";
            return false;
        }
        if (file_size_ != 0 && static_cast<std::uint64_t>(line.size()) > max_bytes_ - std::min(file_size_, max_bytes_)) {
            std::string rotation_error;
            if (!rotate(rotation_error)) {
                error = "audit rotation failed: " + rotation_error;
                return false;
            }
        }
        if (!write_all(file_fd_, line.data(), line.size(), error)) return false;
        file_size_ += static_cast<std::uint64_t>(line.size());
        return true;
    }

    bool flush(std::string& error) noexcept override {
        if (file_fd_ < 0) {
            error = "audit file is not open";
            return false;
        }
        if (::fsync(file_fd_) == 0) return true;
        error = std::strerror(errno);
        return false;
    }

private:
    void close_directory() noexcept {
        if (directory_fd_ >= 0) (void)::close(directory_fd_);
        directory_fd_ = -1;
    }

    bool validate_and_protect(int fd, std::uint64_t& size, std::string& error) noexcept {
        struct stat status {};
        if (::fstat(fd, &status) != 0) {
            error = std::strerror(errno);
            return false;
        }
        if (!S_ISREG(status.st_mode) || status.st_uid != ::geteuid() || status.st_nlink != 1) {
            error = "audit path must be a singly-linked regular file owned by the effective user";
            return false;
        }
        if (::fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
            error = std::strerror(errno);
            return false;
        }
        if (status.st_size < 0) {
            error = "audit file has an invalid negative size";
            return false;
        }
        size = static_cast<std::uint64_t>(status.st_size);
        return true;
    }

    void open_lock() {
        const std::string lock_name = name_ + ".lock";
        lock_fd_ = ::openat(directory_fd_, lock_name.c_str(),
                            O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, S_IRUSR | S_IWUSR);
        if (lock_fd_ < 0) throw std::runtime_error("cannot open audit lock file: " + std::string(std::strerror(errno)));
        std::uint64_t ignored_size = 0;
        std::string error;
        if (!validate_and_protect(lock_fd_, ignored_size, error)) {
            throw std::runtime_error("unsafe audit lock file: " + error);
        }
        if (::flock(lock_fd_, LOCK_EX | LOCK_NB) != 0) {
            throw std::runtime_error("another process holds the audit file lock: " + std::string(std::strerror(errno)));
        }
    }

    void open_log(bool exclusive) {
        int flags = O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
        if (exclusive) flags |= O_EXCL;
        file_fd_ = ::openat(directory_fd_, name_.c_str(), flags, S_IRUSR | S_IWUSR);
        if (file_fd_ < 0) throw std::runtime_error("cannot open audit file: " + std::string(std::strerror(errno)));
        std::string error;
        if (!validate_and_protect(file_fd_, file_size_, error)) {
            (void)::close(file_fd_);
            file_fd_ = -1;
            throw std::runtime_error("unsafe audit file: " + error);
        }
    }

    bool rename_if_present(const std::string& from, const std::string& to, std::string& error) noexcept {
        if (::renameat(directory_fd_, from.c_str(), directory_fd_, to.c_str()) == 0) return true;
        if (errno == ENOENT) return true;
        error = std::strerror(errno);
        return false;
    }

    bool protect_existing_backup(const std::string& backup, std::string& error) noexcept {
        const int fd = ::openat(directory_fd_, backup.c_str(),
                                O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) {
            if (errno == ENOENT) return true;
            error = std::strerror(errno);
            return false;
        }
        std::uint64_t ignored_size = 0;
        const bool safe = validate_and_protect(fd, ignored_size, error);
        (void)::close(fd);
        return safe;
    }

    bool rotate(std::string& error) noexcept {
        for (std::size_t index = 1; index <= backup_count_; ++index) {
            if (!protect_existing_backup(name_ + "." + std::to_string(index), error)) return false;
        }
        const std::string oldest = name_ + "." + std::to_string(backup_count_);
        if (::unlinkat(directory_fd_, oldest.c_str(), 0) != 0 && errno != ENOENT) {
            error = std::strerror(errno);
            return false;
        }
        for (std::size_t index = backup_count_; index > 1; --index) {
            const std::string from = name_ + "." + std::to_string(index - 1);
            const std::string to = name_ + "." + std::to_string(index);
            if (!rename_if_present(from, to, error)) return false;
        }
        const std::string first_backup = name_ + ".1";
        if (!rename_if_present(name_, first_backup, error)) return false;

        int new_fd = ::openat(directory_fd_, name_.c_str(),
                              O_WRONLY | O_APPEND | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                              S_IRUSR | S_IWUSR);
        if (new_fd < 0) {
            const int saved_errno = errno;
            (void)::renameat(directory_fd_, first_backup.c_str(), directory_fd_, name_.c_str());
            error = std::strerror(saved_errno);
            return false;
        }
        std::uint64_t new_size = 0;
        if (!validate_and_protect(new_fd, new_size, error)) {
            (void)::close(new_fd);
            (void)::unlinkat(directory_fd_, name_.c_str(), 0);
            (void)::renameat(directory_fd_, first_backup.c_str(), directory_fd_, name_.c_str());
            return false;
        }
        const int old_fd = file_fd_;
        file_fd_ = new_fd;
        file_size_ = new_size;
        (void)::close(old_fd);
        return true;
    }

    std::uint64_t max_bytes_ = kDefaultMaxFileBytes;
    std::size_t backup_count_ = kDefaultBackups;
    int directory_fd_ = -1;
    int lock_fd_ = -1;
    int file_fd_ = -1;
    std::string name_;
    std::uint64_t file_size_ = 0;
};

std::unique_ptr<AuditSink> make_sink(const AuditOptions& options) {
    if (options.file_path.empty()) return std::make_unique<StdoutSink>();
    return std::make_unique<RotatingFileSink>(options);
}

}  // namespace

class AuditLogger::Impl {
public:
    Impl(std::unique_ptr<AuditSink> sink, std::size_t queue_capacity)
        : sink_(std::move(sink)), queue_capacity_(queue_capacity),
          process_id_(static_cast<std::uint64_t>(::getpid())),
          process_instance_id_(static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count())) {
        if (!sink_) throw std::invalid_argument("audit sink is required");
        if (queue_capacity_ == 0) throw std::invalid_argument("audit queue capacity must be positive");
        worker_ = std::thread([this] { run(); });
    }

    ~Impl() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stopping_ = true;
        }
        ready_.notify_one();
        if (worker_.joinable()) worker_.join();
    }

    std::uint64_t begin_interaction() noexcept {
        return interaction_sequence_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    void record(std::uint64_t interaction_id, const std::string& action,
                const std::string& result,
                const std::string& host, unsigned short port,
                const std::string& reason, const std::string& policy_rule) noexcept {
        try {
            const std::uint64_t event_sequence = event_sequence_.fetch_add(1, std::memory_order_relaxed) + 1;
            const std::string line = make_event_line(process_id_, process_instance_id_, event_sequence, interaction_id,
                                                     action, result, host, port, reason, policy_rule);
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (stopping_ || sink_failed_ || queue_.size() >= queue_capacity_) {
                    ++pending_drops_;
                    total_drops_.fetch_add(1, std::memory_order_relaxed);
                } else {
                    queue_.push_back(line);
                }
            }
            ready_.notify_one();
        } catch (...) {
            total_drops_.fetch_add(1, std::memory_order_relaxed);
            std::lock_guard<std::mutex> lock(mutex_);
            ++pending_drops_;
            ready_.notify_one();
        }
    }

    bool flush() noexcept {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.notify_one();
        drained_.wait(lock, [this] {
            return sink_failed_ || (queue_.empty() && pending_drops_ == 0 && !writing_);
        });
        const bool healthy = !sink_failed_;
        lock.unlock();
        if (!healthy) return false;
        std::string error;
        {
            std::lock_guard<std::mutex> sink_lock(sink_mutex_);
            if (sink_->flush(error)) return true;
        }
        fail_sink(error.empty() ? "flush failed" : error, 0);
        return false;
    }

    std::uint64_t dropped_events() const noexcept {
        return total_drops_.load(std::memory_order_relaxed);
    }

private:
    std::string make_loss_event(std::uint64_t dropped) {
        const std::uint64_t sequence = event_sequence_.fetch_add(1, std::memory_order_relaxed) + 1;
        return make_event_line(process_id_, process_instance_id_, sequence, 0,
                               "audit_event_loss", "notice", "", 0,
                               "bounded_queue_overflow", "", dropped);
    }

    void emit_sink_failure(const std::string& error, std::uint64_t lost) noexcept {
        std::ostringstream message;
        message << "shadow-mcp: audit sink failed; audit records may be incomplete: " << error;
        if (lost != 0) message << "; queued records lost=" << lost;
        message << '\n';
        const std::string text = message.str();
        std::string ignored;
        (void)write_all(STDERR_FILENO, text.data(), text.size(), ignored);
    }

    void fail_sink(const std::string& error, std::uint64_t current_lost) noexcept {
        std::uint64_t lost = current_lost;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (sink_failed_) return;
            sink_failed_ = true;
            const std::uint64_t queued = static_cast<std::uint64_t>(queue_.size());
            lost += queued + pending_drops_;
            total_drops_.fetch_add(queued + current_lost, std::memory_order_relaxed);
            queue_.clear();
            pending_drops_ = 0;
            writing_ = false;
        }
        emit_sink_failure(error, lost);
        drained_.notify_all();
        ready_.notify_all();
    }

    void run() noexcept {
        for (;;) {
            std::string line;
            std::uint64_t loss_count = 0;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                ready_.wait(lock, [this] {
                    return stopping_ || sink_failed_ || pending_drops_ != 0 || !queue_.empty();
                });
                if (sink_failed_) break;
                if (pending_drops_ != 0) {
                    loss_count = pending_drops_;
                    pending_drops_ = 0;
                } else if (!queue_.empty()) {
                    line = std::move(queue_.front());
                    queue_.pop_front();
                } else if (stopping_) {
                    break;
                }
                writing_ = true;
            }

            if (loss_count != 0) {
                try {
                    line = make_loss_event(loss_count);
                } catch (...) {
                    fail_sink("could not serialize audit loss notice", 0);
                    continue;
                }
            }
            std::string error;
            bool success = false;
            {
                std::lock_guard<std::mutex> sink_lock(sink_mutex_);
                success = sink_->write_line(line, error);
            }
            if (!success) {
                fail_sink(error.empty() ? "write failed" : error, loss_count == 0 ? 1 : 0);
                continue;
            }
            {
                std::lock_guard<std::mutex> lock(mutex_);
                writing_ = false;
            }
            drained_.notify_all();
        }

        bool healthy = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            healthy = !sink_failed_;
        }
        if (healthy) {
            std::string error;
            bool success = false;
            {
                std::lock_guard<std::mutex> sink_lock(sink_mutex_);
                success = sink_->flush(error);
            }
            if (!success) fail_sink(error.empty() ? "flush failed" : error, 0);
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            writing_ = false;
        }
        drained_.notify_all();
    }

    std::unique_ptr<AuditSink> sink_;
    const std::size_t queue_capacity_;
    const std::uint64_t process_id_;
    const std::uint64_t process_instance_id_;
    std::atomic<std::uint64_t> interaction_sequence_{0};
    std::atomic<std::uint64_t> event_sequence_{0};
    std::atomic<std::uint64_t> total_drops_{0};
    std::deque<std::string> queue_;
    std::uint64_t pending_drops_ = 0;
    std::mutex mutex_;
    std::mutex sink_mutex_;
    std::condition_variable ready_;
    std::condition_variable drained_;
    std::thread worker_;
    bool stopping_ = false;
    bool writing_ = false;
    bool sink_failed_ = false;
};

AuditLogger::AuditLogger(AuditOptions options)
    : impl_(std::make_unique<Impl>(make_sink(options), options.queue_capacity)) {}

AuditLogger::AuditLogger(std::unique_ptr<AuditSink> sink, std::size_t queue_capacity)
    : impl_(std::make_unique<Impl>(std::move(sink), queue_capacity)) {}

AuditLogger::~AuditLogger() = default;

std::uint64_t AuditLogger::begin_interaction() noexcept {
    return impl_->begin_interaction();
}

void AuditLogger::record(std::uint64_t interaction_id, const std::string& action,
                         const std::string& result,
                         const std::string& host, unsigned short port,
                         const std::string& reason, const std::string& policy_rule) noexcept {
    impl_->record(interaction_id, action, result, host, port, reason, policy_rule);
}

bool AuditLogger::flush() noexcept {
    return impl_->flush();
}

std::uint64_t AuditLogger::dropped_events() const noexcept {
    return impl_->dropped_events();
}

}  // namespace shadow
