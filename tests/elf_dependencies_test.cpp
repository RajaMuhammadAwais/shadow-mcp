#include "shadow/elf_dependencies.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>

int main(int argc, char** argv) {
    if (argc != 2) return 64;
    const auto closure = shadow::discover_elf_dependencies(std::filesystem::path(argv[1]));
    if (closure.interpreter.empty() || closure.libraries.empty()) {
        std::cerr << "ELF closure is incomplete\n";
        return 1;
    }
    for (const auto& path : closure.libraries) {
        if (!std::filesystem::is_regular_file(path)) {
            std::cerr << "non-regular dependency: " << path << '\n';
            return 1;
        }
    }
    std::cout << "PASS: static ELF dependency closure\n";
    return 0;
}
