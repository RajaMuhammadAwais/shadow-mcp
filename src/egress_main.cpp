#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/capability.h>
#include <linux/bpf.h>
#include <linux/close_range.h>
#include <linux/magic.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <climits>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <grp.h>
#include <iostream>
#include <memory>
#include <pwd.h>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifndef SHADOW_DEFAULT_BPF_OBJECT
#define SHADOW_DEFAULT_BPF_OBJECT "shadow-mcp-egress.bpf.o"
#endif

namespace {

namespace fs = std::filesystem;

volatile sig_atomic_t g_interrupted = 0;

struct Options {
    std::string cgroup_root;
    unsigned short proxy_port = 8765;
    bool has_uid = false;
    uid_t uid = 0;
    std::vector<char*> command;
};

class UniqueFd {
public:
    explicit UniqueFd(int fd = -1) : fd_(fd) {}
    ~UniqueFd() { reset(); }
    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;
    UniqueFd(UniqueFd&& other) noexcept : fd_(other.release()) {}
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) reset(other.release());
        return *this;
    }
    int get() const { return fd_; }
    explicit operator bool() const { return fd_ >= 0; }
    int release() {
        const int fd = fd_;
        fd_ = -1;
        return fd;
    }
    void reset(int fd = -1) {
        if (fd_ >= 0) ::close(fd_);
        fd_ = fd;
    }
private:
    int fd_;
};

void handle_signal(int signal_number) { g_interrupted = signal_number; }

std::string unescape_mountinfo_path(const std::string& value) {
    std::string decoded;
    decoded.reserve(value.size());
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '\\' && i + 3 < value.size() &&
            value[i + 1] >= '0' && value[i + 1] <= '7' &&
            value[i + 2] >= '0' && value[i + 2] <= '7' &&
            value[i + 3] >= '0' && value[i + 3] <= '7') {
            const unsigned char decoded_byte = static_cast<unsigned char>(
                (value[i + 1] - '0') * 64 + (value[i + 2] - '0') * 8 + (value[i + 3] - '0'));
            decoded.push_back(static_cast<char>(decoded_byte));
            i += 3;
        } else {
            decoded.push_back(value[i]);
        }
    }
    return decoded;
}

bool path_is_within(const std::string& path, const std::string& root) {
    if (path == root) return true;
    if (root == "/") return !path.empty() && path.front() == '/';
    return path.size() > root.size() && path.compare(0, root.size(), root) == 0 &&
           path[root.size()] == '/';
}

bool cgroup_mount_exposes_hierarchy_root(const std::string& supplied_path) {
    std::error_code path_error;
    const std::string path = fs::canonical(supplied_path, path_error).string();
    if (path_error) {
        errno = path_error.value();
        return false;
    }
    std::ifstream mountinfo("/proc/self/mountinfo");
    if (!mountinfo) {
        errno = EACCES;
        return false;
    }

    size_t best_mount_length = 0;
    std::string best_mount_root;
    std::string line;
    while (std::getline(mountinfo, line)) {
        std::istringstream fields(line);
        std::string mount_id, parent_id, device, mount_root, mount_point, options;
        if (!(fields >> mount_id >> parent_id >> device >> mount_root >> mount_point >> options)) {
            continue;
        }
        std::string token;
        while (fields >> token && token != "-") {}
        std::string filesystem_type;
        if (token != "-" || !(fields >> filesystem_type) || filesystem_type != "cgroup2") {
            continue;
        }
        mount_root = unescape_mountinfo_path(mount_root);
        mount_point = unescape_mountinfo_path(mount_point);
        if (path_is_within(path, mount_point) && mount_point.size() >= best_mount_length) {
            best_mount_length = mount_point.size();
            best_mount_root = mount_root;
        }
    }
    if (best_mount_length == 0) {
        errno = ENOENT;
        return false;
    }
    if (best_mount_root != "/") {
        errno = EXDEV;
        return false;
    }
    return true;
}

bool parse_unsigned(std::string_view text, unsigned long long max_value,
                    unsigned long long& value) {
    if (text.empty()) return false;
    unsigned long long parsed = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), parsed);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size() ||
        parsed > max_value) {
        return false;
    }
    value = parsed;
    return true;
}

bool parse_options(int argc, char** argv, Options& options) {
    int i = 1;
    for (; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--") {
            ++i;
            break;
        }
        if (arg == "--help" || arg == "-h") {
            std::cout << "Usage: shadow-mcp-sandbox --cgroup-root DIR [--proxy-port PORT] "
                         "--uid NON_ROOT_UID -- ABSOLUTE_COMMAND [ARG...]\n"
                         "Runs COMMAND inside a dedicated cgroup v2. Only TCP connect() to "
                         "127.0.0.1:PORT is permitted.\n"
                         "The parent must be delegated to the launcher; no ancestor "
                         "cgroup.procs may be writable by the agent identity.\n"
                         "Only explicit proxy environment variables are passed to the command.\n";
            std::exit(0);
        }
        if (i + 1 >= argc) {
            std::cerr << "missing value for " << arg << '\n';
            return false;
        }
        const std::string value = argv[++i];
        if (arg == "--cgroup-root") {
            options.cgroup_root = value;
        } else if (arg == "--proxy-port") {
            unsigned long long parsed = 0;
            if (!parse_unsigned(value, 65535, parsed) || parsed == 0) {
                std::cerr << "invalid proxy port\n";
                return false;
            }
            options.proxy_port = static_cast<unsigned short>(parsed);
        } else if (arg == "--uid") {
            unsigned long long parsed = 0;
            if (!parse_unsigned(value, static_cast<unsigned long long>(UINT32_MAX), parsed)) {
                std::cerr << "invalid uid\n";
                return false;
            }
            options.uid = static_cast<uid_t>(parsed);
            options.has_uid = true;
        } else {
            std::cerr << "unknown option: " << arg << '\n';
            return false;
        }
    }
    if (options.cgroup_root.empty()) {
        std::cerr << "--cgroup-root is required\n";
        return false;
    }
    if (options.cgroup_root.front() != '/') {
        std::cerr << "--cgroup-root must be an absolute path\n";
        return false;
    }
    if (i >= argc) {
        std::cerr << "a command is required after --\n";
        return false;
    }
    for (; i < argc; ++i) options.command.push_back(argv[i]);
    options.command.push_back(nullptr);
    if (options.command[0][0] != '/') {
        std::cerr << "the command must be an absolute executable path\n";
        return false;
    }
    return true;
}

bool write_all(int fd, const void* data, size_t size) {
    const auto* bytes = static_cast<const char*>(data);
    size_t written = 0;
    while (written < size) {
        const ssize_t count = ::write(fd, bytes + written, size - written);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        written += static_cast<size_t>(count);
    }
    return true;
}

bool write_file_at(int directory_fd, const char* name, const std::string& value) {
    UniqueFd fd(::openat(directory_fd, name, O_WRONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!fd) return false;
    return write_all(fd.get(), value.data(), value.size());
}

bool collect_cgroup_ancestors(int start_fd, std::vector<UniqueFd>& ancestors) {
    UniqueFd current(::fcntl(start_fd, F_DUPFD_CLOEXEC, 3));
    if (!current) return false;
    for (;;) {
        struct stat current_info {};
        if (::fstat(current.get(), &current_info) < 0) return false;
        const int duplicate = ::fcntl(current.get(), F_DUPFD_CLOEXEC, 3);
        if (duplicate < 0) return false;
        ancestors.emplace_back(duplicate);

        UniqueFd parent(::openat(current.get(), "..", O_RDONLY | O_DIRECTORY |
                                O_CLOEXEC | O_NOFOLLOW));
        if (!parent) return false;
        struct stat parent_info {};
        if (::fstat(parent.get(), &parent_info) < 0) return false;
        if (current_info.st_dev == parent_info.st_dev &&
            current_info.st_ino == parent_info.st_ino) {
            return true;
        }
        current = std::move(parent);
    }
}

bool read_file_at(int directory_fd, const char* name, std::string& value) {
    UniqueFd fd(::openat(directory_fd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!fd) return false;
    char buffer[256];
    value.clear();
    for (;;) {
        const ssize_t count = ::read(fd.get(), buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return false;
        if (count == 0) return true;
        value.append(buffer, static_cast<size_t>(count));
        if (value.size() > 4096) {
            errno = EOVERFLOW;
            return false;
        }
    }
}

bool cgroup_populated(int cgroup_fd, bool& populated) {
    std::string events;
    if (!read_file_at(cgroup_fd, "cgroup.events", events)) return false;
    size_t start = 0;
    while (start < events.size()) {
        const size_t end = events.find('\n', start);
        const std::string_view line(events.data() + start,
                                    (end == std::string::npos ? events.size() : end) - start);
        if (line == "populated 0") {
            populated = false;
            return true;
        }
        if (line == "populated 1") {
            populated = true;
            return true;
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }
    errno = EPROTO;
    return false;
}

bool wait_until_empty(int cgroup_fd, unsigned int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    for (;;) {
        bool populated = false;
        if (!cgroup_populated(cgroup_fd, populated)) return false;
        if (!populated) return true;
        if (std::chrono::steady_clock::now() >= deadline) {
            errno = ETIMEDOUT;
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

bool remove_descendant_cgroups(int cgroup_fd) {
    const int duplicate = ::dup(cgroup_fd);
    if (duplicate < 0) return false;
    DIR* directory = ::fdopendir(duplicate);
    if (directory == nullptr) {
        ::close(duplicate);
        return false;
    }
    bool ok = true;
    for (;;) {
        errno = 0;
        dirent* entry = ::readdir(directory);
        if (entry == nullptr) {
            if (errno != 0) ok = false;
            break;
        }
        if (std::strcmp(entry->d_name, ".") == 0 || std::strcmp(entry->d_name, "..") == 0)
            continue;
        struct stat info {};
        if (::fstatat(cgroup_fd, entry->d_name, &info, AT_SYMLINK_NOFOLLOW) < 0) {
            ok = false;
            break;
        }
        if (!S_ISDIR(info.st_mode)) continue;
        UniqueFd child(::openat(cgroup_fd, entry->d_name,
                                O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
        if (!child || !remove_descendant_cgroups(child.get()) ||
            ::unlinkat(cgroup_fd, entry->d_name, AT_REMOVEDIR) < 0) {
            ok = false;
            break;
        }
    }
    ::closedir(directory);
    return ok;
}

bool close_on_exec_all() {
#ifdef SYS_close_range
    if (::syscall(SYS_close_range, 3U, UINT_MAX, CLOSE_RANGE_CLOEXEC) == 0) return true;
    if (errno != ENOSYS && errno != EINVAL) return false;
#endif
    struct rlimit limit {};
    if (::getrlimit(RLIMIT_NOFILE, &limit) < 0) return false;
    const rlim_t max_fd = limit.rlim_cur == RLIM_INFINITY ? 65536 : limit.rlim_cur;
    for (rlim_t fd = 3; fd < max_fd; ++fd) {
        const int flags = ::fcntl(static_cast<int>(fd), F_GETFD);
        if (flags >= 0 && ::fcntl(static_cast<int>(fd), F_SETFD, flags | FD_CLOEXEC) < 0)
            return false;
        if (flags < 0 && errno != EBADF) return false;
    }
    return true;
}

bool drop_to_target_user(const Options& options) {
    if (::geteuid() == 0) {
        if (!options.has_uid || options.uid == 0) {
            errno = EINVAL;
            return false;
        }
        struct passwd* account = ::getpwuid(options.uid);
        if (account == nullptr) {
            errno = EINVAL;
            return false;
        }
        const std::string name(account->pw_name);
        const gid_t primary_gid = account->pw_gid;
        if (::initgroups(name.c_str(), primary_gid) < 0 ||
            ::setgid(primary_gid) < 0 || ::setuid(options.uid) < 0) {
            return false;
        }
    }

    __user_cap_header_struct header{};
    header.version = _LINUX_CAPABILITY_VERSION_3;
    header.pid = 0;
    __user_cap_data_struct capabilities[2]{};
    if (::syscall(SYS_capset, &header, capabilities) < 0) return false;
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return false;
    return true;
}

struct ChildStatus {
    int error_number;
};

void child_process(const Options& options, int ready_fd, int gate_fd,
                   int cgroup_root_fd, const std::vector<UniqueFd>& ancestors) {
    ChildStatus result{0};
    if (!drop_to_target_user(options)) result.error_number = errno == 0 ? EPERM : errno;
    if (result.error_number == 0) {
        for (const UniqueFd& ancestor : ancestors) {
            if (::faccessat(ancestor.get(), "cgroup.procs", W_OK, AT_EACCESS) == 0) {
                result.error_number = EBUSY;
                break;
            }
            if (errno != EACCES && errno != EPERM) {
                result.error_number = errno;
                break;
            }
        }
    }
    if (result.error_number == 0 && !close_on_exec_all())
        result.error_number = errno == 0 ? EIO : errno;
    (void)::close(cgroup_root_fd);
    if (!write_all(ready_fd, &result, sizeof(result))) _exit(126);
    (void)::close(ready_fd);
    if (result.error_number != 0) _exit(126);

    char release = 0;
    ssize_t count;
    do {
        count = ::read(gate_fd, &release, 1);
    } while (count < 0 && errno == EINTR);
    (void)::close(gate_fd);
    if (count != 1 || release != 'G') _exit(126);

    const std::string proxy = "http://127.0.0.1:" + std::to_string(options.proxy_port);
    std::string http_proxy = "HTTP_PROXY=" + proxy;
    std::string https_proxy = "HTTPS_PROXY=" + proxy;
    std::string lower_http_proxy = "http_proxy=" + proxy;
    std::string lower_https_proxy = "https_proxy=" + proxy;
    std::string all_proxy = "ALL_PROXY=" + proxy;
    std::string lower_all_proxy = "all_proxy=" + proxy;
    char* environment[] = {http_proxy.data(), https_proxy.data(), lower_http_proxy.data(),
                           lower_https_proxy.data(), all_proxy.data(), lower_all_proxy.data(),
                           nullptr};
    ::execve(options.command[0], options.command.data(), environment);
    std::perror("execve");
    _exit(errno == ENOENT ? 127 : 126);
}

int wait_for_child(pid_t child, int cgroup_fd, bool& was_interrupted) {
    int status = 0;
    for (;;) {
        if (g_interrupted != 0 && !was_interrupted) {
            was_interrupted = true;
            if (!write_file_at(cgroup_fd, "cgroup.kill", "1")) {
                std::cerr << "failed to kill agent cgroup after signal: "
                          << std::strerror(errno) << '\n';
                (void)::kill(child, SIGKILL);
            }
        }
        const pid_t result = ::waitpid(child, &status, WNOHANG);
        if (result == child) break;
        if (result < 0 && errno != EINTR) {
            std::cerr << "waitpid failed: " << std::strerror(errno) << '\n';
            return 125;
        }
        // Bounded polling prevents a signal delivered just before wait from
        // being lost and leaving the supervisor blocked indefinitely.
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 125;
}

void detach_program(int program_fd, int cgroup_fd, enum bpf_attach_type type,
                    const char* label) {
    if (::bpf_prog_detach2(program_fd, cgroup_fd, type) < 0 && errno != ENOENT) {
        std::cerr << "warning: could not detach " << label << " eBPF hook: "
                  << std::strerror(errno) << '\n';
    }
}

bool verify_effective_program(int cgroup_fd, enum bpf_attach_type type,
                              int expected_program_fd, const char* label) {
    struct bpf_prog_info info {};
    __u32 info_length = static_cast<__u32>(sizeof(info));
    if (::bpf_obj_get_info_by_fd(expected_program_fd, &info, &info_length) < 0) {
        std::cerr << "cannot inspect the " << label << " eBPF program: "
                  << std::strerror(errno) << '\n';
        return false;
    }

    std::array<__u32, 32> program_ids{};
    struct bpf_prog_query_opts query {};
    query.sz = sizeof(query);
    query.query_flags = BPF_F_QUERY_EFFECTIVE;
    query.prog_ids = program_ids.data();
    query.prog_cnt = static_cast<__u32>(program_ids.size());
    if (::bpf_prog_query_opts(cgroup_fd, type, &query) < 0) {
        std::cerr << "cannot query effective " << label << " cgroup BPF programs: "
                  << std::strerror(errno) << '\n';
        return false;
    }
    if (query.prog_cnt != 1 || program_ids[0] != info.id) {
        std::cerr << "refusing launch: the effective " << label
                  << " cgroup BPF chain is not exactly this sandbox's filter\n";
        errno = EPERM;
        return false;
    }
    return true;
}

int run(const Options& options) {
    if (::geteuid() != 0) {
        std::cerr << "shadow-mcp-sandbox must run with effective UID 0 to attach BPF and "
                     "drop privileges\n";
        return 2;
    }
    if (!options.has_uid || options.uid == 0) {
        std::cerr << "refusing to run the agent as root; specify a non-root --uid\n";
        return 2;
    }

    UniqueFd root_fd(::open(options.cgroup_root.c_str(), O_RDONLY | O_DIRECTORY |
                            O_CLOEXEC | O_NOFOLLOW));
    if (!root_fd) {
        std::cerr << "cannot open cgroup root: " << std::strerror(errno) << '\n';
        return 1;
    }
    struct statfs filesystem {};
    if (::fstatfs(root_fd.get(), &filesystem) < 0) {
        std::cerr << "cannot inspect cgroup root filesystem: " << std::strerror(errno) << '\n';
        return 1;
    }
    if (static_cast<unsigned long>(filesystem.f_type) != CGROUP2_SUPER_MAGIC) {
        std::cerr << "--cgroup-root must be a cgroup v2 directory\n";
        return 1;
    }
    if (!cgroup_mount_exposes_hierarchy_root(options.cgroup_root)) {
        std::cerr << "the cgroup v2 mount containing --cgroup-root must expose the "
                     "visible hierarchy root: " << std::strerror(errno) << '\n';
        return 1;
    }
    std::vector<UniqueFd> ancestors;
    if (!collect_cgroup_ancestors(root_fd.get(), ancestors)) {
        std::cerr << "cannot enumerate cgroup ancestors: " << std::strerror(errno) << '\n';
        return 1;
    }

    const std::string cgroup_name = "shadow-mcp-" + std::to_string(::getpid());
    if (::mkdirat(root_fd.get(), cgroup_name.c_str(), 0755) < 0) {
        std::cerr << "cannot create a private cgroup under --cgroup-root: "
                  << std::strerror(errno) << '\n';
        return 1;
    }
    UniqueFd cgroup_fd(::openat(root_fd.get(), cgroup_name.c_str(),
                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (!cgroup_fd) {
        std::cerr << "cannot open created cgroup: " << std::strerror(errno) << '\n';
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }
    struct stat kill_info {};
    if (::fstatat(cgroup_fd.get(), "cgroup.kill", &kill_info, AT_SYMLINK_NOFOLLOW) < 0) {
        std::cerr << "cgroup.kill is required to supervise and clean up descendants; "
                     "this kernel/cgroup does not provide it\n";
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }
    if (::faccessat(cgroup_fd.get(), "cgroup.kill", W_OK, AT_EACCESS) < 0 ||
        ::faccessat(cgroup_fd.get(), "cgroup.procs", W_OK, AT_EACCESS) < 0) {
        std::cerr << "launcher needs write access to the new cgroup's cgroup.kill and "
                     "cgroup.procs files\n";
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }

    (void)::libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    struct bpf_object* raw_object = ::bpf_object__open_file(SHADOW_DEFAULT_BPF_OBJECT, nullptr);
    const long open_error = ::libbpf_get_error(raw_object);
    if (open_error != 0) {
        std::cerr << "cannot open eBPF object " << SHADOW_DEFAULT_BPF_OBJECT << ": "
                  << std::strerror(static_cast<int>(-open_error)) << '\n';
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }
    std::unique_ptr<bpf_object, decltype(&bpf_object__close)> object(raw_object,
                                                                    &bpf_object__close);
    errno = 0;
    const int load_result = ::bpf_object__load(object.get());
    if (load_result < 0) {
        const int error_number = errno == 0 ? -load_result : errno;
        std::cerr << "cannot load eBPF programs (check kernel support and BPF privileges): "
                  << std::strerror(error_number) << '\n';
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }
    bpf_map* endpoint_map = ::bpf_object__find_map_by_name(object.get(), "proxy_endpoint_map");
    bpf_program* connect4 = ::bpf_object__find_program_by_name(object.get(), "shadow_allow_proxy4");
    bpf_program* connect6 = ::bpf_object__find_program_by_name(object.get(), "shadow_deny_ipv6");
    if (endpoint_map == nullptr || connect4 == nullptr || connect6 == nullptr) {
        std::cerr << "eBPF object is missing required map/programs\n";
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }

    struct ProxyEndpoint {
        std::uint32_t ipv4;
        std::uint16_t port;
        std::uint16_t reserved;
    } endpoint{::htonl(0x7f000001U), options.proxy_port, 0};
    const std::uint32_t key = 0;
    errno = 0;
    const int map_result = ::bpf_map_update_elem(::bpf_map__fd(endpoint_map), &key, &endpoint, BPF_ANY);
    if (map_result < 0) {
        const int error_number = errno == 0 ? -map_result : errno;
        std::cerr << "cannot set proxy endpoint in eBPF policy: "
                  << std::strerror(error_number) << '\n';
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }

    bool attached4 = false;
    bool attached6 = false;
    const int prog4_fd = ::bpf_program__fd(connect4);
    const int prog6_fd = ::bpf_program__fd(connect6);
    errno = 0;
    // Attach with NONE: the cgroup subtree is sealed against descendant BPF
    // attachments, rather than allowing an agent-created cgroup to add policy.
    const int attach4_result = ::bpf_prog_attach(prog4_fd, cgroup_fd.get(),
                                                 BPF_CGROUP_INET4_CONNECT, 0);
    if (attach4_result < 0) {
        const int error_number = errno == 0 ? -attach4_result : errno;
        std::cerr << "cannot attach IPv4 cgroup connect filter: "
                  << std::strerror(error_number) << '\n';
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }
    attached4 = true;
    errno = 0;
    const int attach6_result = ::bpf_prog_attach(prog6_fd, cgroup_fd.get(),
                                                 BPF_CGROUP_INET6_CONNECT, 0);
    if (attach6_result < 0) {
        const int error_number = errno == 0 ? -attach6_result : errno;
        std::cerr << "cannot attach IPv6 cgroup connect filter: "
                  << std::strerror(error_number) << '\n';
        detach_program(prog4_fd, cgroup_fd.get(), BPF_CGROUP_INET4_CONNECT, "IPv4");
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }
    attached6 = true;
    if (!verify_effective_program(cgroup_fd.get(), BPF_CGROUP_INET4_CONNECT,
                                  prog4_fd, "IPv4 connect") ||
        !verify_effective_program(cgroup_fd.get(), BPF_CGROUP_INET6_CONNECT,
                                  prog6_fd, "IPv6 connect")) {
        detach_program(prog6_fd, cgroup_fd.get(), BPF_CGROUP_INET6_CONNECT, "IPv6");
        detach_program(prog4_fd, cgroup_fd.get(), BPF_CGROUP_INET4_CONNECT, "IPv4");
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }

    int ready_pipe[2];
    int gate_pipe[2];
    if (::pipe2(ready_pipe, O_CLOEXEC) < 0) {
        std::cerr << "cannot create launch synchronization pipes: " << std::strerror(errno) << '\n';
        if (attached6) detach_program(prog6_fd, cgroup_fd.get(), BPF_CGROUP_INET6_CONNECT, "IPv6");
        if (attached4) detach_program(prog4_fd, cgroup_fd.get(), BPF_CGROUP_INET4_CONNECT, "IPv4");
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }
    if (::pipe2(gate_pipe, O_CLOEXEC) < 0) {
        const int saved_errno = errno;
        (void)::close(ready_pipe[0]);
        (void)::close(ready_pipe[1]);
        std::cerr << "cannot create launch synchronization pipes: "
                  << std::strerror(saved_errno) << '\n';
        if (attached6) detach_program(prog6_fd, cgroup_fd.get(), BPF_CGROUP_INET6_CONNECT, "IPv6");
        if (attached4) detach_program(prog4_fd, cgroup_fd.get(), BPF_CGROUP_INET4_CONNECT, "IPv4");
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }
    UniqueFd ready_read(ready_pipe[0]), ready_write(ready_pipe[1]);
    UniqueFd gate_read(gate_pipe[0]), gate_write(gate_pipe[1]);

    struct sigaction action {};
    action.sa_handler = handle_signal;
    ::sigemptyset(&action.sa_mask);
    struct sigaction old_int {}, old_term {}, old_hup {}, old_quit {};
    if (::sigaction(SIGINT, &action, &old_int) < 0 ||
        ::sigaction(SIGTERM, &action, &old_term) < 0 ||
        ::sigaction(SIGHUP, &action, &old_hup) < 0 ||
        ::sigaction(SIGQUIT, &action, &old_quit) < 0) {
        std::cerr << "cannot install signal supervision: " << std::strerror(errno) << '\n';
        if (attached6) detach_program(prog6_fd, cgroup_fd.get(), BPF_CGROUP_INET6_CONNECT, "IPv6");
        if (attached4) detach_program(prog4_fd, cgroup_fd.get(), BPF_CGROUP_INET4_CONNECT, "IPv4");
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }

    const pid_t child = ::fork();
    if (child < 0) {
        std::cerr << "fork failed: " << std::strerror(errno) << '\n';
        if (attached6) detach_program(prog6_fd, cgroup_fd.get(), BPF_CGROUP_INET6_CONNECT, "IPv6");
        if (attached4) detach_program(prog4_fd, cgroup_fd.get(), BPF_CGROUP_INET4_CONNECT, "IPv4");
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }
    if (child == 0) {
        (void)::close(ready_read.get());
        (void)::close(gate_write.get());
        child_process(options, ready_write.release(), gate_read.release(), root_fd.get(), ancestors);
        _exit(126);
    }

    ready_write.reset();
    gate_read.reset();
    ChildStatus child_status{EIO};
    size_t received = 0;
    auto* status_bytes = reinterpret_cast<char*>(&child_status);
    while (received < sizeof(child_status)) {
        const ssize_t count = ::read(ready_read.get(), status_bytes + received,
                                     sizeof(child_status) - received);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        received += static_cast<size_t>(count);
    }
    ready_read.reset();
    if (received != sizeof(child_status) || child_status.error_number != 0) {
        if (received == sizeof(child_status) && child_status.error_number == EBUSY) {
            std::cerr << "refusing launch: agent identity can write an ancestor cgroup.procs; "
                         "that could permit migration out of the filtered subtree\n";
        } else if (received == sizeof(child_status)) {
            std::cerr << "cannot prepare unprivileged agent identity: "
                      << std::strerror(child_status.error_number) << '\n';
        } else {
            std::cerr << "child failed during launch preparation\n";
        }
        (void)::kill(child, SIGKILL);
        int ignored = 0;
        (void)::waitpid(child, &ignored, 0);
        gate_write.reset();
        if (attached6) detach_program(prog6_fd, cgroup_fd.get(), BPF_CGROUP_INET6_CONNECT, "IPv6");
        if (attached4) detach_program(prog4_fd, cgroup_fd.get(), BPF_CGROUP_INET4_CONNECT, "IPv4");
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }

    if (!write_file_at(cgroup_fd.get(), "cgroup.procs", std::to_string(child))) {
        std::cerr << "cannot place agent in its cgroup: " << std::strerror(errno) << '\n';
        (void)::kill(child, SIGKILL);
        int ignored = 0;
        (void)::waitpid(child, &ignored, 0);
        gate_write.reset();
        if (attached6) detach_program(prog6_fd, cgroup_fd.get(), BPF_CGROUP_INET6_CONNECT, "IPv6");
        if (attached4) detach_program(prog4_fd, cgroup_fd.get(), BPF_CGROUP_INET4_CONNECT, "IPv4");
        (void)::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR);
        return 1;
    }
    if (g_interrupted != 0) {
        if (!write_file_at(cgroup_fd.get(), "cgroup.kill", "1")) {
            std::cerr << "failed to cancel agent cgroup after signal: "
                      << std::strerror(errno) << '\n';
        }
        gate_write.reset();
    } else if (!write_all(gate_write.get(), "G", 1)) {
        std::cerr << "cannot release agent after cgroup placement: " << std::strerror(errno) << '\n';
        (void)write_file_at(cgroup_fd.get(), "cgroup.kill", "1");
    }
    gate_write.reset();

    bool was_interrupted = false;
    const int child_result = wait_for_child(child, cgroup_fd.get(), was_interrupted);
    bool populated = true;
    if (!cgroup_populated(cgroup_fd.get(), populated)) {
        std::cerr << "cannot inspect agent cgroup after exit: " << std::strerror(errno) << '\n';
        populated = true;
    }
    if (populated && !write_file_at(cgroup_fd.get(), "cgroup.kill", "1")) {
        std::cerr << "failed to kill descendant processes in cgroup: " << std::strerror(errno)
                  << "; keeping eBPF hooks attached\n";
        return 125;
    }
    if (!wait_until_empty(cgroup_fd.get(), 5000)) {
        std::cerr << "agent cgroup did not become empty: " << std::strerror(errno)
                  << "; keeping eBPF hooks attached for safety\n";
        return 125;
    }

    if (attached6) detach_program(prog6_fd, cgroup_fd.get(), BPF_CGROUP_INET6_CONNECT, "IPv6");
    if (attached4) detach_program(prog4_fd, cgroup_fd.get(), BPF_CGROUP_INET4_CONNECT, "IPv4");
    cgroup_fd.reset();
    UniqueFd cleanup_fd(::openat(root_fd.get(), cgroup_name.c_str(),
                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (!cleanup_fd || !remove_descendant_cgroups(cleanup_fd.get())) {
        std::cerr << "warning: could not remove empty agent cgroup descendants: "
                  << std::strerror(errno) << '\n';
    }
    cleanup_fd.reset();
    if (::unlinkat(root_fd.get(), cgroup_name.c_str(), AT_REMOVEDIR) < 0) {
        std::cerr << "warning: could not remove empty agent cgroup: " << std::strerror(errno) << '\n';
    }
    (void)::sigaction(SIGINT, &old_int, nullptr);
    (void)::sigaction(SIGTERM, &old_term, nullptr);
    (void)::sigaction(SIGHUP, &old_hup, nullptr);
    (void)::sigaction(SIGQUIT, &old_quit, nullptr);
    if (was_interrupted && g_interrupted != 0) return 128 + g_interrupted;
    return child_result;
}

}  // namespace

int main(int argc, char** argv) {
    Options options;
    if (!parse_options(argc, argv, options)) {
        std::cerr << "Use --help for usage.\n";
        return 2;
    }
    return run(options);
}
