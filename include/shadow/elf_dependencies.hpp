#pragma once

#include <filesystem>
#include <set>
#include <string>
#include <vector>

namespace shadow {

struct ElfDependencyClosure {
    std::filesystem::path interpreter;
    std::set<std::filesystem::path> libraries;
};

// Inspect ELF metadata with readelf only; never executes the inspected file.
// Throws when the file is not a supported dynamically-linked ELF or when a
// DT_NEEDED entry cannot be resolved in trusted loader search locations.
ElfDependencyClosure discover_elf_dependencies(const std::filesystem::path& executable);

}  // namespace shadow
