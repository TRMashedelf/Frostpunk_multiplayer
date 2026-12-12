// Compare a supported reference Frostpunk build with a newer build.
// This is a read-only diagnostic. It never modifies either executable.
//
// Usage:
//   CompareBuildProfiles.exe <new-build.exe> <known-good.exe> [FrostpunkCompatibility.h]
//
// The known-good build is resolved using the current profile. Its main-menu
// vtable is located using the verified update method in virtual slot 32.
// The tool then determines the slot occupied by mainMenuBindButtons and uses
// that same slot to locate the corresponding vtable in the newer executable.
// The newer table's slot 32 target and prologue bytes are printed as a
// candidate only; they are NOT accepted as a production hook automatically.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <regex>
#include <string>
#include <vector>

#include "../src/FrostpunkCompatibility.h"

namespace {
struct MappedPe {
    HANDLE file = INVALID_HANDLE_VALUE;
    HANDLE mapping = nullptr;
    void* view = nullptr;
    frostcompat::Image image{};

    ~MappedPe() {
        if (view) UnmapViewOfFile(view);
        if (mapping) CloseHandle(mapping);
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    }

    bool open(const std::filesystem::path& path) {
        file = CreateFileW(path.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            std::wcerr << L"Cannot open " << path.wstring()
                       << L" (Win32 error " << GetLastError() << L")\n";
            return false;
        }

        mapping = CreateFileMappingW(file, nullptr,
            PAGE_READONLY | SEC_IMAGE, 0, 0, nullptr);
        if (!mapping) {
            std::wcerr << L"Cannot create PE image mapping for "
                       << path.wstring() << L" (Win32 error "
                       << GetLastError() << L")\n";
            return false;
        }

        view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
        if (!view) {
            std::wcerr << L"Cannot map " << path.wstring()
                       << L" (Win32 error " << GetLastError() << L")\n";
            return false;
        }

        if (!frostcompat::inspectImage(
                reinterpret_cast<std::uintptr_t>(view), image)) {
            std::wcerr << L"Not a valid loaded x64 PE image: "
                       << path.wstring() << L"\n";
            return false;
        }
        return true;
    }
};

// Keep SEH in tiny helpers that do not require C++ object unwinding.
std::uintptr_t readPointerSafely(std::uintptr_t address) {
    __try {
        return *reinterpret_cast<const std::uintptr_t*>(address);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

bool copyBytesSafely(std::uintptr_t address, std::uint8_t* output,
                     std::size_t count) {
    __try {
        std::memcpy(output, reinterpret_cast<const void*>(address), count);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool isExecutableCode(const frostcompat::Image& image, std::uintptr_t address) {
    for (const auto& section : image.sections) {
        const auto begin = reinterpret_cast<std::uintptr_t>(section.begin);
        if (address >= begin && address < begin + section.size) {
            return (section.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 &&
                   (section.characteristics & IMAGE_SCN_CNT_CODE) != 0;
        }
    }
    return false;
}

bool getMainMenuBindSignature(const std::filesystem::path& headerPath,
                              std::string& pattern, std::uintptr_t& seed) {
    std::ifstream input(headerPath, std::ios::binary);
    if (!input) {
        std::wcerr << L"Cannot open compatibility header: "
                   << headerPath.wstring() << L"\n";
        return false;
    }

    const std::string source(
        (std::istreambuf_iterator<char>(input)),
        std::istreambuf_iterator<char>());

    const std::regex signatureRegex(
        R"RX(\{"mainMenuBindButtons",\s*&Profile::mainMenuBindButtons,\s*(0x[0-9A-Fa-f]+),\s*"([^"]+)"\})RX");
    std::smatch match;
    if (!std::regex_search(source, match, signatureRegex)) {
        std::cerr << "Could not parse mainMenuBindButtons signature.\n";
        return false;
    }

    seed = static_cast<std::uintptr_t>(
        std::stoull(match[1].str(), nullptr, 16));
    pattern = match[2].str();
    return true;
}

void printBytes(const frostcompat::Image& image, std::uintptr_t rva,
                std::size_t count) {
    if (!image.contains(rva, count)) {
        std::cout << "prologue=outside_image\n";
        return;
    }

    std::uint8_t bytes[32]{};
    count = (std::min)(count, sizeof(bytes));
    if (!copyBytesSafely(image.base + rva, bytes, count)) {
        std::cout << "prologue=unreadable\n";
        return;
    }

    std::cout << "prologue=";
    for (std::size_t i = 0; i < count; ++i) {
        if (i) std::cout << ' ';
        std::cout << std::uppercase << std::hex << std::setw(2)
                  << std::setfill('0') << static_cast<unsigned>(bytes[i]);
    }
    std::cout << std::dec << std::setfill(' ') << '\n';
}
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 3 || argc > 4) {
        std::wcerr << L"Usage: CompareBuildProfiles.exe "
                   << L"<new-build.exe> <known-good.exe> "
                   << L"[FrostpunkCompatibility.h]\n";
        return 2;
    }

    const std::filesystem::path newPath = argv[1];
    const std::filesystem::path referencePath = argv[2];
    const std::filesystem::path headerPath =
        argc == 4 ? std::filesystem::path(argv[3])
                  : std::filesystem::path(L"src\\FrostpunkCompatibility.h");

    std::string bindPattern;
    std::uintptr_t bindSeed = 0;
    if (!getMainMenuBindSignature(headerPath, bindPattern, bindSeed))
        return 2;

    MappedPe newer;
    MappedPe reference;
    if (!newer.open(newPath) || !reference.open(referencePath))
        return 2;

    frostcompat::Profile referenceProfile{};
    std::string error;
    if (!frostcompat::resolve(reference.image.base, referenceProfile, error)) {
        std::cerr << "Known-good reference did not resolve: " << error << '\n';
        return 1;
    }

    const auto referenceMenuTable = frostcompat::findVtableByMethod(
        reference.image, referenceProfile.mainMenuUpdate, 32);
    if (!referenceMenuTable) {
        std::cerr << "Could not uniquely locate the reference main-menu "
                     "vtable using the verified update method at slot 32.\n";
        return 1;
    }

    std::vector<std::size_t> bindSlots;
    const auto expectedBind = reference.image.base +
                              referenceProfile.mainMenuBindButtons;
    for (std::size_t slot = 0; slot <= 128; ++slot) {
        const auto value = readPointerSafely(
            reference.image.base + referenceMenuTable +
            slot * sizeof(std::uintptr_t));
        if (value == expectedBind)
            bindSlots.push_back(slot);
    }

    std::cout << "REFERENCE BUILD\n";
    std::cout << "mainMenuUpdate_rva=0x" << std::hex
              << referenceProfile.mainMenuUpdate << '\n';
    std::cout << "mainMenuBindButtons_rva=0x"
              << referenceProfile.mainMenuBindButtons << '\n';
    std::cout << "mainMenu_vtable_rva=0x" << referenceMenuTable << '\n';
    std::cout << std::dec << "mainMenuBindButtons_slots=";
    if (bindSlots.empty()) std::cout << "not_found";
    else {
        for (std::size_t i = 0; i < bindSlots.size(); ++i) {
            if (i) std::cout << ',';
            std::cout << bindSlots[i];
        }
    }
    std::cout << '\n';
    printBytes(reference.image, referenceProfile.mainMenuUpdate, 32);

    if (bindSlots.empty()) {
        std::cerr << "Could not find mainMenuBindButtons in the verified "
                     "reference menu vtable; refusing structural inference.\n";
        return 1;
    }

    frostcompat::ScanDiagnostics bindStats{};
    const auto newBindRva = frostcompat::findUnique(
        newer.image, bindPattern, bindSeed, &bindStats);

    std::cout << "\nNEWER BUILD\n";
    std::cout << "mainMenuBindButtons_matches=" << bindStats.matchCount << '\n';
    if (!newBindRva) {
        std::cerr << "mainMenuBindButtons is not uniquely resolved in the "
                     "newer executable. Cannot infer the menu table.\n";
        return 1;
    }
    std::cout << "mainMenuBindButtons_rva=0x" << std::hex
              << newBindRva << std::dec << '\n';

    bool anyCandidate = false;
    for (const auto slot : bindSlots) {
        const auto candidateTable = frostcompat::findVtableByMethod(
            newer.image, newBindRva, slot);
        std::cout << "reference_bind_slot=" << slot;

        if (!candidateTable) {
            std::cout << " candidate_vtable=missing_or_ambiguous\n";
            continue;
        }

        const auto method32 = readPointerSafely(
            newer.image.base + candidateTable +
            32 * sizeof(std::uintptr_t));

        std::cout << " candidate_vtable=0x" << std::hex << candidateTable;
        if (!method32 || !isExecutableCode(newer.image, method32)) {
            std::cout << " slot32_target=not_executable_code\n" << std::dec;
            continue;
        }

        const auto candidateRva = method32 - newer.image.base;
        std::cout << " slot32_candidate_rva=0x" << candidateRva << '\n';
        printBytes(newer.image, candidateRva, 32);
        anyCandidate = true;
    }

    if (!anyCandidate) {
        std::cout << "No executable slot-32 candidate could be established.\n";
        return 1;
    }

    std::cout << "\nNOTE: The slot-32 result is a structural candidate only. "
                 "It must be disassembled and checked against the expected "
                 "menu-update behavior and hook prologue before any production "
                 "profile change.\n";
    return 0;
}
