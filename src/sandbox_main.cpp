#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <sys/socket.h>

#include "shadow/elf_dependencies.hpp"

#ifndef O_PATH
#error "shadow-mcp-run requires Linux O_PATH support"
#endif

namespace fs = std::filesystem;

namespace {

class Fd {
public:
    explicit Fd(int fd = -1) : fd_(fd) {}
    ~Fd() { reset(); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept : fd_(other.release()) {}
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }
    int get() const { return fd_; }
    explicit operator bool() const { return fd_ >= 0; }
    int release() {
        const int result = fd_;
        fd_ = -1;
        return result;
    }
    void reset(int fd = -1) {
        if (fd_ >= 0) {
            (void)::close(fd_);
        }
        fd_ = fd;
    }
private:
    int fd_;
};

struct FileIdentity {
    dev_t device{};
    ino_t inode{};
};

struct Config {
    std::vector<fs::path> read_roots;
    std::vector<fs::path> denied_reads;
    std::vector<fs::path> executables;
    std::vector<std::string> command;
    bool auto_deps{false};
    std::string proxy_url;
};

[[noreturn]] void fail_errno(const std::string& operation) {
    throw std::runtime_error(operation + ": " + std::strerror(errno));
}

bool path_is_within(const fs::path& candidate, const fs::path& root) {
    auto candidate_it = candidate.begin();
    auto root_it = root.begin();
    for (; root_it != root.end(); ++root_it, ++candidate_it) {
        if (candidate_it == candidate.end() || *candidate_it != *root_it) {
            return false;
        }
    }
    return true;
}

fs::path canonical_existing(const fs::path& input, const char* option) {
    if (!input.is_absolute()) {
        throw std::runtime_error(std::string(option) + " requires an absolute path: " + input.string());
    }
    std::error_code error;
    const fs::path result = fs::canonical(input, error);
    if (error) {
        throw std::runtime_error(std::string(option) + " path is unavailable: " + input.string() + ": " + error.message());
    }
    return result;
}

FileIdentity identity_of(int fd, const fs::path& path) {
    struct stat status {};
    if (::fstat(fd, &status) != 0) {
        fail_errno("fstat " + path.string());
    }
    return FileIdentity{status.st_dev, status.st_ino};
}

bool identity_matches(const FileIdentity& left, const FileIdentity& right) {
    return left.device == right.device && left.inode == right.inode;
}

struct Exclusion {
    fs::path path;
    FileIdentity identity;
};

struct PolicyBuilder {
    int ruleset_fd{-1};
    std::set<std::string> added_paths;
    std::set<std::string> executable_paths;
    std::vector<Exclusion> exclusions;
};

uint64_t handled_filesystem_rights(int abi) {
    uint64_t rights = LANDLOCK_ACCESS_FS_EXECUTE |
                      LANDLOCK_ACCESS_FS_WRITE_FILE |
                      LANDLOCK_ACCESS_FS_READ_FILE |
                      LANDLOCK_ACCESS_FS_READ_DIR |
                      LANDLOCK_ACCESS_FS_REMOVE_DIR |
                      LANDLOCK_ACCESS_FS_REMOVE_FILE |
                      LANDLOCK_ACCESS_FS_MAKE_CHAR |
                      LANDLOCK_ACCESS_FS_MAKE_DIR |
                      LANDLOCK_ACCESS_FS_MAKE_REG |
                      LANDLOCK_ACCESS_FS_MAKE_SOCK |
                      LANDLOCK_ACCESS_FS_MAKE_FIFO |
                      LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                      LANDLOCK_ACCESS_FS_MAKE_SYM;
#ifdef LANDLOCK_ACCESS_FS_REFER
    if (abi >= 2) {
        rights |= LANDLOCK_ACCESS_FS_REFER;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    if (abi >= 3) {
        rights |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
    if (abi >= 5) {
        rights |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_RESOLVE_UNIX
    if (abi >= 9) {
        rights |= LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
    }
#endif
    return rights;
}

int query_landlock_abi() {
#ifdef SYS_landlock_create_ruleset
    const long result = ::syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (result < 0) {
        return -1;
    }
    if (result > static_cast<long>(std::numeric_limits<int>::max())) {
        errno = EOVERFLOW;
        return -1;
    }
    return static_cast<int>(result);
#else
    errno = ENOSYS;
    return -1;
#endif
}

void ensure_landlock_abi(int abi) {
    if (abi < 0) {
        fail_errno("Landlock is unavailable");
    }
    // ABI 2 adds REFER and ABI 3 adds TRUNCATE. Requiring ABI 3 avoids
    // silently leaving cross-directory rename/link or truncate controls out.
    if (abi < 3) {
        throw std::runtime_error("Landlock ABI 3 or newer is required; refusing a weaker filesystem policy");
    }
}

int create_ruleset() {
    const int abi = query_landlock_abi();
    ensure_landlock_abi(abi);
    struct landlock_ruleset_attr attributes {};
    attributes.handled_access_fs = handled_filesystem_rights(abi);
#ifdef SYS_landlock_create_ruleset
    const long result = ::syscall(SYS_landlock_create_ruleset, &attributes, sizeof(attributes), 0);
    if (result < 0) {
        fail_errno("landlock_create_ruleset");
    }
    if (result > static_cast<long>(std::numeric_limits<int>::max())) {
        (void)::close(static_cast<int>(result));
        errno = EOVERFLOW;
        fail_errno("landlock_create_ruleset returned an invalid descriptor");
    }
    Fd original(static_cast<int>(result));
    const int safe_fd = ::fcntl(original.get(), F_DUPFD_CLOEXEC, 3);
    if (safe_fd < 0) {
        fail_errno("duplicate Landlock ruleset descriptor");
    }
    return safe_fd;
#else
    errno = ENOSYS;
    fail_errno("Landlock syscalls are unavailable in the build headers");
#endif
}

void add_path_rule(PolicyBuilder& builder, int path_fd, uint64_t rights, const fs::path& path) {
    if (rights == 0) {
        return;
    }
    struct landlock_path_beneath_attr rule {};
    rule.allowed_access = rights;
    rule.parent_fd = path_fd;
#ifdef SYS_landlock_add_rule
    if (::syscall(SYS_landlock_add_rule, builder.ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) != 0) {
        fail_errno("landlock_add_rule " + path.string());
    }
#else
    errno = ENOSYS;
    fail_errno("Landlock add-rule syscall is unavailable in the build headers");
#endif
}

bool is_excluded(const fs::path& path, const FileIdentity& identity, const PolicyBuilder& builder) {
    for (const Exclusion& exclusion : builder.exclusions) {
        if (path_is_within(path, exclusion.path)) {
            return true;
        }
        if (identity_matches(identity, exclusion.identity)) {
            return true;
        }
    }
    return false;
}

uint64_t read_rights_for(const fs::path& path, bool directory, const PolicyBuilder& builder) {
    if (directory) {
        return LANDLOCK_ACCESS_FS_READ_DIR;
    }
    uint64_t rights = LANDLOCK_ACCESS_FS_READ_FILE;
    if (builder.executable_paths.count(path.string()) != 0U) {
        rights |= LANDLOCK_ACCESS_FS_EXECUTE;
    }
    return rights;
}

void add_read_rule_once(PolicyBuilder& builder, int path_fd, const fs::path& path, uint64_t rights) {
    const std::string key = path.string();
    if (!builder.added_paths.insert(key).second) {
        return;
    }
    add_path_rule(builder, path_fd, rights, path);
}

void walk_read_directory(PolicyBuilder& builder, const fs::path& path, int path_fd, int directory_fd) {
    const FileIdentity directory_identity = identity_of(path_fd, path);
    if (is_excluded(path, directory_identity, builder)) {
        return;
    }
    add_read_rule_once(builder, path_fd, path, LANDLOCK_ACCESS_FS_READ_DIR);

    const int duplicate_fd = ::fcntl(directory_fd, F_DUPFD_CLOEXEC, 3);
    if (duplicate_fd < 0) {
        fail_errno("duplicate directory descriptor " + path.string());
    }
    DIR* raw_directory = ::fdopendir(duplicate_fd);
    if (raw_directory == nullptr) {
        const int saved_errno = errno;
        (void)::close(duplicate_fd);
        errno = saved_errno;
        fail_errno("fdopendir " + path.string());
    }

    for (;;) {
        errno = 0;
        dirent* entry = ::readdir(raw_directory);
        if (entry == nullptr) {
            const int read_error = errno;
            (void)::closedir(raw_directory);
            if (read_error != 0) {
                errno = read_error;
                fail_errno("readdir " + path.string());
            }
            break;
        }
        const std::string name(entry->d_name);
        if (name == "." || name == "..") {
            continue;
        }
        const fs::path child_path = (path / name).lexically_normal();
        Fd child_path_fd(::openat(directory_fd, name.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW));
        if (!child_path_fd) {
            const int saved_errno = errno;
            (void)::closedir(raw_directory);
            errno = saved_errno;
            fail_errno("open path beneath " + child_path.string());
        }
        struct stat status {};
        if (::fstat(child_path_fd.get(), &status) != 0) {
            const int saved_errno = errno;
            (void)::closedir(raw_directory);
            errno = saved_errno;
            fail_errno("fstat " + child_path.string());
        }
        if (S_ISLNK(status.st_mode)) {
            continue;
        }
        const FileIdentity child_identity{status.st_dev, status.st_ino};
        if (is_excluded(child_path, child_identity, builder)) {
            continue;
        }
        if (S_ISDIR(status.st_mode)) {
            Fd child_directory_fd(::openat(directory_fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
            if (!child_directory_fd) {
                const int saved_errno = errno;
                (void)::closedir(raw_directory);
                errno = saved_errno;
                fail_errno("open directory " + child_path.string());
            }
            walk_read_directory(builder, child_path, child_path_fd.get(), child_directory_fd.get());
        } else if (S_ISREG(status.st_mode)) {
            add_read_rule_once(builder, child_path_fd.get(), child_path,
                               read_rights_for(child_path, false, builder));
        }
        // Symlinks and special files (sockets, FIFOs, devices) receive no rule.
    }
}

void add_read_root(PolicyBuilder& builder, const fs::path& root) {
    Fd path_fd(::open(root.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW));
    if (!path_fd) {
        fail_errno("open read root " + root.string());
    }
    struct stat status {};
    if (::fstat(path_fd.get(), &status) != 0) {
        fail_errno("fstat read root " + root.string());
    }
    if (is_excluded(root, FileIdentity{status.st_dev, status.st_ino}, builder)) {
        return;
    }
    if (S_ISDIR(status.st_mode)) {
        Fd directory_fd(::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
        if (!directory_fd) {
            fail_errno("open read directory " + root.string());
        }
        walk_read_directory(builder, root, path_fd.get(), directory_fd.get());
    } else if (S_ISREG(status.st_mode)) {
        add_read_rule_once(builder, path_fd.get(), root, read_rights_for(root, false, builder));
    } else {
        throw std::runtime_error("read roots must be regular files or directories: " + root.string());
    }
}

void add_executable_rule(PolicyBuilder& builder, const fs::path& executable) {
    Fd path_fd(::open(executable.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW));
    if (!path_fd) {
        fail_errno("open executable " + executable.string());
    }
    struct stat status {};
    if (::fstat(path_fd.get(), &status) != 0) {
        fail_errno("fstat executable " + executable.string());
    }
    if (!S_ISREG(status.st_mode)) {
        throw std::runtime_error("--allow-exec requires an exact regular file, not a directory or special file: " + executable.string());
    }
    if (is_excluded(executable, FileIdentity{status.st_dev, status.st_ino}, builder)) {
        throw std::runtime_error("an executable cannot also be excluded by --deny-read: " + executable.string());
    }
    if (builder.added_paths.insert(executable.string()).second) {
        add_path_rule(builder, path_fd.get(), LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE, executable);
    }
}

void validate_and_prepare_paths(Config& config) {
    if (config.command.empty() || !fs::path(config.command.front()).is_absolute()) {
        throw std::runtime_error("the command after -- must be an absolute executable path");
    }
    for (fs::path& path : config.read_roots) {
        path = canonical_existing(path, "--allow-read");
    }
    for (fs::path& path : config.executables) {
        path = canonical_existing(path, "--allow-exec");
    }
    for (fs::path& path : config.denied_reads) {
        path = canonical_existing(path, "--deny-read");
    }
    const fs::path command_path = canonical_existing(config.command.front(), "command");
    config.command.front() = command_path.string();

    if (config.auto_deps) {
        const shadow::ElfDependencyClosure closure = shadow::discover_elf_dependencies(command_path);
        if (!closure.interpreter.empty()) config.executables.push_back(closure.interpreter);
        for (const fs::path& library : closure.libraries) config.read_roots.push_back(library);
        const fs::path loader_cache("/etc/ld.so.cache");
        std::error_code cache_error;
        if (fs::is_regular_file(loader_cache, cache_error)) config.read_roots.push_back(loader_cache);
        for (fs::path& path : config.read_roots) path = canonical_existing(path, "--auto-deps");
        for (fs::path& path : config.executables) path = canonical_existing(path, "--auto-deps");
    }

    if (config.read_roots.empty()) {
        throw std::runtime_error("at least one --allow-read path is required");
    }
    if (config.executables.empty()) {
        throw std::runtime_error("at least one exact --allow-exec file is required");
    }

    PolicyBuilder coverage_check;
    std::set<std::string> unique_execs;
    for (const fs::path& executable : config.executables) {
        if (!unique_execs.insert(executable.string()).second) {
            continue;
        }
        coverage_check.executable_paths.insert(executable.string());
    }
    for (const fs::path& denied : config.denied_reads) {
        struct stat status {};
        if (::stat(denied.c_str(), &status) != 0) {
            fail_errno("stat --deny-read " + denied.string());
        }
        bool covered = false;
        for (const fs::path& root : config.read_roots) {
            if (path_is_within(denied, root)) {
                covered = true;
                break;
            }
        }
        if (!covered) {
            throw std::runtime_error("--deny-read must be inside an --allow-read path: " + denied.string());
        }
        coverage_check.exclusions.push_back(Exclusion{denied, FileIdentity{status.st_dev, status.st_ino}});
    }
    if (coverage_check.executable_paths.count(command_path.string()) == 0U) {
        throw std::runtime_error("the command executable must also be named by --allow-exec: " + command_path.string());
    }

    for (const fs::path& executable : config.executables) {
        for (const Exclusion& exclusion : coverage_check.exclusions) {
            if (path_is_within(executable, exclusion.path)) {
                throw std::runtime_error("--allow-exec conflicts with --deny-read: " + executable.string());
            }
        }
    }
}

PolicyBuilder build_policy(const Config& config) {
    PolicyBuilder builder;
    builder.ruleset_fd = create_ruleset();
    for (const fs::path& executable : config.executables) {
        builder.executable_paths.insert(executable.string());
    }
    for (const fs::path& denied : config.denied_reads) {
        struct stat status {};
        if (::stat(denied.c_str(), &status) != 0) {
            fail_errno("stat --deny-read " + denied.string());
        }
        builder.exclusions.push_back(Exclusion{denied, FileIdentity{status.st_dev, status.st_ino}});
    }
    for (const fs::path& root : config.read_roots) {
        add_read_root(builder, root);
    }
    for (const fs::path& executable : config.executables) {
        add_executable_rule(builder, executable);
    }
    return builder;
}

void close_extra_descriptors(int keep_fd) {
    bool close_range_succeeded = true;
#ifdef SYS_close_range
    if (keep_fd > 3 && ::syscall(SYS_close_range, 3U, static_cast<unsigned int>(keep_fd - 1), 0U) != 0) {
        close_range_succeeded = false;
    }
    if (::syscall(SYS_close_range, static_cast<unsigned int>(keep_fd + 1), UINT_MAX, 0U) != 0) {
        close_range_succeeded = false;
    }
#else
    close_range_succeeded = false;
#endif
    if (close_range_succeeded) {
        return;
    }
    struct rlimit limit {};
    if (::getrlimit(RLIMIT_NOFILE, &limit) != 0) {
        _exit(125);
    }
    rlim_t max_fd = limit.rlim_cur;
    if (max_fd == RLIM_INFINITY) {
        const long open_max = ::sysconf(_SC_OPEN_MAX);
        max_fd = open_max > 0 ? static_cast<rlim_t>(open_max) : static_cast<rlim_t>(65536);
    }
    for (rlim_t fd = 3; fd < max_fd; ++fd) {
        if (fd != static_cast<rlim_t>(keep_fd)) {
            (void)::close(static_cast<int>(fd));
        }
    }
}

#if defined(__x86_64__) && !defined(__ILP32__)
constexpr uint32_t kExpectedAuditArch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
constexpr uint32_t kExpectedAuditArch = AUDIT_ARCH_AARCH64;
#else
constexpr uint32_t kExpectedAuditArch = 0;
#endif

void patch_jump(std::vector<sock_filter>& filter, size_t index, size_t true_target, size_t false_target) {
    const size_t next = index + 1;
    if (true_target < next || false_target < next || true_target - next > UINT8_MAX || false_target - next > UINT8_MAX) {
        throw std::runtime_error("internal seccomp filter jump is out of range");
    }
    filter[index].jt = static_cast<uint8_t>(true_target - next);
    filter[index].jf = static_cast<uint8_t>(false_target - next);
}

void emit_deny_syscall(std::vector<sock_filter>& filter, uint32_t syscall_number) {
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, syscall_number, 0, 1));
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | static_cast<uint32_t>(EPERM)));
}

std::vector<sock_filter> make_seccomp_filter() {
    if (kExpectedAuditArch == 0) {
        throw std::runtime_error("seccomp sandbox is supported only on native x86-64 and AArch64 builds");
    }
#if !defined(SYS_socket) || !defined(SYS_socketpair) || !defined(SYS_seccomp) || !defined(SYS_io_uring_setup) || !defined(SYS_io_uring_enter) || !defined(SYS_io_uring_register)
    throw std::runtime_error("build headers do not expose all required Linux syscalls; refusing an incomplete seccomp filter");
#endif

    std::vector<sock_filter> filter;
    filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(offsetof(struct seccomp_data, arch))));
    const size_t arch_check = filter.size();
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kExpectedAuditArch, 0, 0));
    const size_t arch_kill = filter.size();
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    const size_t load_syscall = filter.size();
    patch_jump(filter, arch_check, load_syscall, arch_kill);

    filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(offsetof(struct seccomp_data, nr))));
#ifdef __X32_SYSCALL_BIT
    const size_t x32_check = filter.size();
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, __X32_SYSCALL_BIT, 0, 0));
    const size_t x32_kill = filter.size();
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    const size_t after_x32 = filter.size();
    patch_jump(filter, x32_check, x32_kill, after_x32);
#endif

    emit_deny_syscall(filter, static_cast<uint32_t>(SYS_io_uring_setup));
    emit_deny_syscall(filter, static_cast<uint32_t>(SYS_io_uring_enter));
    emit_deny_syscall(filter, static_cast<uint32_t>(SYS_io_uring_register));

    const size_t socket_check = filter.size();
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(SYS_socket), 0, 0));
    const size_t socketpair_check = filter.size();
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(SYS_socketpair), 0, 0));
    const size_t load_pair_domain = filter.size();
    filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(offsetof(struct seccomp_data, args[0]))));
    const size_t pair_unix_check = filter.size();
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(AF_UNIX), 0, 0));
    const size_t pair_deny = filter.size();
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | static_cast<uint32_t>(EPERM)));
    const size_t load_domain = filter.size();
    filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(offsetof(struct seccomp_data, args[0]))));
    const size_t packet_check = filter.size();
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(AF_PACKET), 0, 0));
    const size_t unix_check = filter.size();
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(AF_UNIX), 0, 0));
    const size_t load_type = filter.size();
    filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(offsetof(struct seccomp_data, args[1]))));
    // Linux's kernel SOCK_TYPE_MASK is 0xf (include/linux/net.h); the low
    // type bits are separate from SOCK_CLOEXEC and SOCK_NONBLOCK flags.
    constexpr uint32_t kSocketTypeMask = 0x0fU;
    filter.push_back(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, kSocketTypeMask));
    const size_t raw_check = filter.size();
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(SOCK_RAW), 0, 0));
    const size_t deny_socket = filter.size();
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | static_cast<uint32_t>(EPERM)));
    const size_t allow = filter.size();
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    patch_jump(filter, socket_check, load_domain, socketpair_check);
    patch_jump(filter, socketpair_check, load_pair_domain, allow);
    patch_jump(filter, pair_unix_check, pair_deny, load_domain);
    patch_jump(filter, packet_check, deny_socket, unix_check);
    patch_jump(filter, unix_check, deny_socket, load_type);
    patch_jump(filter, raw_check, deny_socket, allow);
    return filter;
}

bool install_seccomp_filter() {
    const std::vector<sock_filter> instructions = make_seccomp_filter();
#ifdef SYS_seccomp
    struct sock_fprog program {};
    program.len = static_cast<unsigned short>(instructions.size());
    program.filter = const_cast<sock_filter*>(instructions.data());
    if (::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) != 0) {
        return false;
    }
    return true;
#else
    errno = ENOSYS;
    return false;
#endif
}

bool probe_seccomp() {
#ifdef SYS_seccomp
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return false;
    }
    struct sock_filter instruction = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    struct sock_fprog program {};
    program.len = 1;
    program.filter = &instruction;
    return ::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) == 0;
#else
    errno = ENOSYS;
    return false;
#endif
}

void write_child_error(const char* message, size_t length) {
    size_t written_total = 0;
    while (written_total < length) {
        const ssize_t written = ::write(STDERR_FILENO, message + written_total, length - written_total);
        if (written <= 0) {
            break;
        }
        written_total += static_cast<size_t>(written);
    }
}

void print_help() {
    std::cout << "Usage: shadow-mcp-run --allow-read PATH [--allow-read PATH ...] \\\n\n"
                 "       [--deny-read PATH ...] --allow-exec FILE [--allow-exec FILE ...] \\\n\n"
                 "       -- ABSOLUTE_COMMAND [ARG ...]\n"
                 "       shadow-mcp-run --check\n\n"
                 "Runs one command with a read-only Landlock filesystem policy and a seccomp\n"
                 "filter that denies raw/packet/Unix sockets, Unix socketpairs, and io_uring.\n"
                 "Ordinary TCP/UDP sockets and connect destinations are not filtered.\n"
                 "--allow-read scans regular\n"
                 "files beneath each path, excluding explicit --deny-read paths; directory\n"
                 "listing is allowed, symlinks and special files are not granted. Executables\n"
                 "and runtime files must be granted explicitly. The child receives an empty\n"
                 "environment; descriptors other than stdin/stdout/stderr are closed.\n"
                 "--auto-deps statically inspects PT_INTERP and recursive DT_NEEDED metadata\n"
                 "with readelf, resolves only trusted system paths, and fails closed when a\n"
                 "dependency is missing; it never executes the inspected binary.\n"
                 "--proxy-url passes only uppercase/lowercase proxy variables and NO_PROXY\n"
                 "for the local broker.\n";
}

Config parse_args(int argc, char** argv) {
    Config config;
    bool command_started = false;
    for (int i = 1; i < argc; ++i) {
        const std::string argument(argv[i]);
        if (argument == "--") {
            command_started = true;
            for (++i; i < argc; ++i) {
                config.command.emplace_back(argv[i]);
            }
            break;
        }
        if (argument == "--allow-read" && i + 1 < argc) {
            config.read_roots.emplace_back(argv[++i]);
        } else if (argument == "--deny-read" && i + 1 < argc) {
            config.denied_reads.emplace_back(argv[++i]);
        } else if (argument == "--allow-exec" && i + 1 < argc) {
            config.executables.emplace_back(argv[++i]);
        } else if (argument == "--auto-deps") {
            config.auto_deps = true;
        } else if (argument == "--proxy-url" && i + 1 < argc) {
            config.proxy_url = argv[++i];
            if (config.proxy_url.find('\n') != std::string::npos || config.proxy_url.find('\r') != std::string::npos) {
                throw std::runtime_error("--proxy-url contains a newline");
            }
        } else if (argument == "--help" || argument == "-h") {
            print_help();
            std::exit(0);
        } else {
            throw std::runtime_error("unknown or incomplete option: " + argument);
        }
    }
    if (!command_started) {
        throw std::runtime_error("missing -- before the command");
    }
    return config;
}

int check_support() {
    const int abi = query_landlock_abi();
    if (abi < 0) {
        std::cerr << "Landlock unavailable: " << std::strerror(errno) << '\n';
        return 77;
    }
    if (abi < 3) {
        std::cerr << "Landlock ABI " << abi << " is below the required ABI 3\n";
        return 77;
    }
    Fd probe_ruleset(create_ruleset());
    if (!probe_ruleset) {
        std::cerr << "Landlock ruleset creation failed: " << std::strerror(errno) << '\n';
        return 77;
    }
    if (!probe_seccomp()) {
        std::cerr << "seccomp filter unavailable: " << std::strerror(errno) << '\n';
        return 77;
    }
    try {
        (void)make_seccomp_filter();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 77;
    }
    std::cout << "available: Landlock ABI " << abi << "; seccomp filter; native architecture supported\n";
    return 0;
}

[[noreturn]] void child_exec(const Config& config, int ruleset_fd) {
    close_extra_descriptors(ruleset_fd);
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        const char message[] = "shadow-mcp-run: PR_SET_NO_NEW_PRIVS failed\n";
        write_child_error(message, sizeof(message) - 1);
        _exit(125);
    }
#ifdef SYS_landlock_restrict_self
    if (::syscall(SYS_landlock_restrict_self, ruleset_fd, 0) != 0) {
        const char message[] = "shadow-mcp-run: Landlock restrict_self failed\n";
        write_child_error(message, sizeof(message) - 1);
        _exit(125);
    }
#else
    const char message[] = "shadow-mcp-run: Landlock restrict_self syscall is unavailable\n";
    write_child_error(message, sizeof(message) - 1);
    _exit(125);
#endif
    (void)::close(ruleset_fd);
    try {
        if (!install_seccomp_filter()) {
            const char message[] = "shadow-mcp-run: seccomp filter installation failed\n";
            write_child_error(message, sizeof(message) - 1);
            _exit(125);
        }
    } catch (...) {
        const char message[] = "shadow-mcp-run: seccomp filter construction failed\n";
        write_child_error(message, sizeof(message) - 1);
        _exit(125);
    }

    std::vector<char*> arguments;
    arguments.reserve(config.command.size() + 1);
    for (const std::string& item : config.command) {
        arguments.push_back(const_cast<char*>(item.c_str()));
    }
    arguments.push_back(nullptr);
    std::vector<std::string> environment_values;
    if (!config.proxy_url.empty()) {
        environment_values.push_back("HTTP_PROXY=" + config.proxy_url);
        environment_values.push_back("HTTPS_PROXY=" + config.proxy_url);
        environment_values.push_back("ALL_PROXY=" + config.proxy_url);
        environment_values.push_back("http_proxy=" + config.proxy_url);
        environment_values.push_back("https_proxy=" + config.proxy_url);
        environment_values.push_back("all_proxy=" + config.proxy_url);
        environment_values.push_back("NO_PROXY=127.0.0.1,localhost");
        environment_values.push_back("no_proxy=127.0.0.1,localhost");
    }
    std::vector<char*> environment;
    environment.reserve(environment_values.size() + 1);
    for (std::string& value : environment_values) environment.push_back(value.data());
    environment.push_back(nullptr);
    ::execve(arguments.front(), arguments.data(), environment.data());
    const char message[] = "shadow-mcp-run: execve failed; check --allow-exec and runtime grants\n";
    write_child_error(message, sizeof(message) - 1);
    _exit(126);
}

int run_command(const Config& config) {
    PolicyBuilder builder = build_policy(config);
    const int ruleset_fd = builder.ruleset_fd;
    const pid_t child = ::fork();
    if (child < 0) {
        (void)::close(ruleset_fd);
        fail_errno("fork");
    }
    if (child == 0) {
        child_exec(config, ruleset_fd);
    }
    (void)::close(ruleset_fd);
    int status = 0;
    while (::waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            fail_errno("waitpid");
        }
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return 125;
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string(argv[1]) == "--check") {
            return check_support();
        }
        Config config = parse_args(argc, argv);
        validate_and_prepare_paths(config);
        return run_command(config);
    } catch (const std::exception& error) {
        std::cerr << "shadow-mcp-run: " << error.what() << '\n';
        return 2;
    }
}
