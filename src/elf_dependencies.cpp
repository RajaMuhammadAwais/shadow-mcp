#include "shadow/elf_dependencies.hpp"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace shadow {
namespace {
namespace fs = std::filesystem;

std::string shell_quote(const std::string& value) {
    std::string result("'");
    for (const char character : value) {
        if (character == '\'') result += "'\\''";
        else result += character;
    }
    result += '\'';
    return result;
}

std::string run_readelf(const char* mode, const fs::path& file) {
    const char* readelf_path = nullptr;
    for (const char* candidate : {"/usr/bin/readelf", "/bin/readelf"}) {
        if (::access(candidate, X_OK) == 0) {
            readelf_path = candidate;
            break;
        }
    }
    if (readelf_path == nullptr) {
        throw std::runtime_error("trusted readelf is unavailable in /usr/bin or /bin");
    }
    const std::string command = std::string(readelf_path) + " " + mode + " -- " + shell_quote(file.string()) + " 2>/dev/null";
    FILE* pipe = ::popen(command.c_str(), "r");
    if (pipe == nullptr) throw std::runtime_error("cannot start readelf for " + file.string());
    std::array<char, 4096> buffer{};
    std::string output;
    while (std::fgets(buffer.data(), static_cast<int>(buffer.size()), pipe) != nullptr) output += buffer.data();
    const int status = ::pclose(pipe);
    if (status != 0) throw std::runtime_error("readelf rejected ELF input: " + file.string());
    return output;
}

std::vector<std::string> needed_libraries(const fs::path& file, std::vector<std::string>& search_paths) {
    const std::string dynamic = run_readelf("-dW", file);
    std::vector<std::string> names;
    std::regex needed(R"(\(NEEDED\).*\[(.+)\])");
    std::regex path_tag(R"(\((RPATH|RUNPATH)\).*\[(.+)\])");
    std::smatch match;
    std::istringstream lines(dynamic);
    std::string line;
    while (std::getline(lines, line)) {
        if (std::regex_search(line, match, needed)) names.push_back(match[1].str());
        if (std::regex_search(line, match, path_tag)) {
            std::string encoded_path = match[2].str();
            const std::string origin = file.parent_path().string();
            for (const std::string& token : {std::string("$ORIGIN"), std::string("${ORIGIN}")}) {
                std::size_t position = 0;
                while ((position = encoded_path.find(token, position)) != std::string::npos) {
                    encoded_path.replace(position, token.size(), origin);
                    position += origin.size();
                }
            }
            std::istringstream paths(encoded_path);
            std::string path;
            while (std::getline(paths, path, ':')) if (!path.empty() && path.find('$') == std::string::npos) search_paths.push_back(path);
        }
    }
    return names;
}

std::map<std::string, fs::path> loader_cache_entries() {
    std::map<std::string, fs::path> entries;
    const char* ldconfig_path = nullptr;
    for (const char* candidate : {"/usr/sbin/ldconfig", "/sbin/ldconfig"}) {
        if (::access(candidate, X_OK) == 0) {
            ldconfig_path = candidate;
            break;
        }
    }
    if (ldconfig_path == nullptr) return entries;
    const std::string command = std::string(ldconfig_path) + " -p 2>/dev/null";
    FILE* pipe = ::popen(command.c_str(), "r");
    if (pipe == nullptr) return entries;
    std::array<char, 4096> buffer{};
    const std::regex line(R"(^\s*([^ ]+)\s+\([^)]*\)\s+=>\s+(\S+)\s*$)");
    std::smatch match;
    while (std::fgets(buffer.data(), static_cast<int>(buffer.size()), pipe) != nullptr) {
        const std::string text(buffer.data());
        if (std::regex_match(text, match, line)) entries.emplace(match[1].str(), fs::path(match[2].str()));
    }
    (void)::pclose(pipe);
    return entries;
}

fs::path resolve_library(const std::string& name, const fs::path& origin, const std::vector<std::string>& rpaths) {
    if (name.find('/') != std::string::npos) {
        const fs::path candidate = fs::path(name);
        if (fs::is_regular_file(candidate)) return fs::canonical(candidate);
        throw std::runtime_error("unresolved absolute DT_NEEDED entry: " + name);
    }
    std::vector<fs::path> candidates;
    for (const std::string& path : rpaths) {
        candidates.emplace_back(path).append(name);
    }
    candidates.emplace_back(origin.parent_path()).append(name);
    for (const char* directory : {"/lib", "/usr/lib", "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu"}) {
        candidates.emplace_back(directory).append(name);
    }
    static const std::map<std::string, fs::path> cache = loader_cache_entries();
    const auto cached = cache.find(name);
    if (cached != cache.end()) candidates.push_back(cached->second);
    for (const fs::path& candidate : candidates) {
        std::error_code error;
        if (fs::is_regular_file(candidate, error)) return fs::canonical(candidate, error);
    }
    throw std::runtime_error("cannot resolve DT_NEEDED library '" + name + "' for " + origin.string());
}

fs::path interpreter_for(const fs::path& file) {
    const std::string headers = run_readelf("-lW", file);
    const std::regex pattern(R"(Requesting program interpreter:\s*([^\]\s]+))");
    std::smatch match;
    if (!std::regex_search(headers, match, pattern)) return {};
    const fs::path interpreter = fs::path(match[1].str());
    std::error_code error;
    if (!fs::is_regular_file(interpreter, error)) throw std::runtime_error("ELF interpreter is unavailable: " + interpreter.string());
    return fs::canonical(interpreter, error);
}

}  // namespace

ElfDependencyClosure discover_elf_dependencies(const fs::path& executable) {
    std::error_code error;
    const fs::path root = fs::canonical(executable, error);
    if (error || !fs::is_regular_file(root, error)) throw std::runtime_error("auto-deps requires a regular executable: " + executable.string());
    ElfDependencyClosure closure;
    closure.interpreter = interpreter_for(root);
    std::set<fs::path> pending{root};
    std::set<fs::path> visited;
    while (!pending.empty()) {
        const fs::path current = *pending.begin();
        pending.erase(pending.begin());
        if (!visited.insert(current).second) continue;
        std::vector<std::string> rpaths;
        for (const std::string& name : needed_libraries(current, rpaths)) {
            const fs::path dependency = resolve_library(name, current, rpaths);
            closure.libraries.insert(dependency);
            pending.insert(dependency);
        }
    }
    return closure;
}

}  // namespace shadow
