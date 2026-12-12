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
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <regex>
#include <string>
#include <unordered_map>
#include <utility>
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

struct ParsedSignature {
    std::string name;
    std::string pattern;
    std::uintptr_t seed{};
};

bool getAllFunctionSignatures(
    const std::filesystem::path& headerPath,
    std::unordered_map<std::string, ParsedSignature>& output) {
    std::ifstream input(headerPath, std::ios::binary);
    if (!input) return false;
    const std::string source(
        (std::istreambuf_iterator<char>(input)),
        std::istreambuf_iterator<char>());
    const std::regex signatureRegex(
        R"RX(\{"([^"]+)",\s*&Profile::[A-Za-z0-9_]+,\s*(0x[0-9A-Fa-f]+),\s*"([^"]+)"\})RX");
    for (std::sregex_iterator it(source.begin(), source.end(), signatureRegex), end;
         it != end; ++it) {
        ParsedSignature parsed{
            (*it)[1].str(),
            (*it)[3].str(),
            static_cast<std::uintptr_t>(
                std::stoull((*it)[2].str(), nullptr, 16))
        };
        output.emplace(parsed.name, std::move(parsed));
    }
    return !output.empty();
}

struct HookSpec {
    const char* name;
    std::vector<std::uint8_t> expected;
};

std::vector<HookSpec> hookSpecs() {
    return {
        {"mainMenuUpdate", {0x48,0x8B,0xC4,0x55,0x41,0x54,0x41,0x55,0x41,0x56,
                            0x41,0x57,0x48,0x8D,0xA8,0x98,0xF7,0xFF,0xFF}},
        {"mainMenuBindButtons", {0x40,0x55,0x57,0x41,0x56,0x48,0x8B,0xEC,0x48,0x83,
                                 0xEC,0x40,0x48,0xC7,0x45,0xF0,0xFE,0xFF,0xFF,0xFF}},
        {"menuPanelCallback", {0x40,0x57,0x48,0x83,0xEC,0x30,0x48,0xC7,
                               0x44,0x24,0x20,0xFE,0xFF,0xFF,0xFF}},
        {"scenariosPanelUpdate", {0x40,0x57,0x48,0x83,0xEC,0x40,0x48,0xC7,
                                  0x44,0x24,0x30,0xFE,0xFF,0xFF,0xFF}},
        {"scenariosStartCallback", {0x48,0x8B,0xC4,0x56,0x57,0x41,0x56,
                                    0x48,0x81,0xEC,0xB0,0x00,0x00,0x00}},
        {"scenarioRowCallback", {0x48,0x8B,0xC4,0x55,0x57,0x41,0x54,0x41,
                                 0x56,0x41,0x57,0x48,0x8D,0x68,0xA1}},
        {"nativeSave", {0x40,0x57,0x48,0x83,0xEC,0x40,0x48,0xC7,
                        0x44,0x24,0x20,0xFE,0xFF,0xFF,0xFF}},
        {"nativeLoad", {0x40,0x57,0x48,0x83,0xEC,0x30,0x48,0xC7,
                        0x44,0x24,0x20,0xFE,0xFF,0xFF,0xFF}},
        {"endlessBuild", {0x48,0x8B,0xC4,0x55,0x41,0x54,0x41,0x55,
                          0x41,0x56,0x41,0x57,0x48,0x8D,0x68,0xA1}},
        {"endlessShow", {0x48,0x8B,0xC4,0x55,0x41,0x54,0x41,0x55,
                         0x41,0x56,0x41,0x57,0x48,0x8D,0x68,0xA1}},
        {"endlessStart", {0x48,0x8B,0xC4,0x55,0x41,0x54,0x41,0x55,
                          0x41,0x56,0x41,0x57,0x48,0x8D,0x68,0xA1}}
    };
}

void reportHook(const char* build, const char* name,
                const frostcompat::Image& image, std::uintptr_t rva,
                const std::vector<std::uint8_t>& expected) {
    std::cout << build << " " << name;
    if (!rva) {
        std::cout << " target=missing\n";
        return;
    }
    if (!image.contains(rva, expected.size())) {
        std::cout << " target_outside_image\n";
        return;
    }

    std::vector<std::uint8_t> actual(expected.size());
    if (!copyBytesSafely(image.base + rva, actual.data(), actual.size())) {
        std::cout << " target_unreadable\n";
        return;
    }

    const bool matches = actual == expected;
    std::cout << " rva=0x" << std::hex << rva << std::dec
              << " expected_prefix=" << (matches ? "MATCH" : "DIFF")
              << " actual=";
    for (std::size_t i = 0; i < actual.size(); ++i) {
        if (i) std::cout << ' ';
        std::cout << std::uppercase << std::hex << std::setw(2)
                  << std::setfill('0') << static_cast<unsigned>(actual[i]);
    }
    std::cout << std::dec << std::setfill(' ') << '\n';
}

std::uintptr_t referenceHookRva(const frostcompat::Profile& profile,
                                const std::string& name) {
    if (name == "mainMenuUpdate") return profile.mainMenuUpdate;
    if (name == "mainMenuBindButtons") return profile.mainMenuBindButtons;
    if (name == "menuPanelCallback") return profile.menuPanelCallback;
    if (name == "scenariosPanelUpdate") return profile.scenariosPanelUpdate;
    if (name == "scenariosStartCallback") return profile.scenariosStartCallback;
    if (name == "scenarioRowCallback") return profile.scenarioRowCallback;
    if (name == "nativeSave") return profile.nativeSave;
    if (name == "nativeLoad") return profile.nativeLoad;
    if (name == "endlessBuild") return profile.endlessBuild;
    if (name == "endlessShow") return profile.endlessShow;
    if (name == "endlessStart") return profile.endlessStart;
    return 0;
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
    std::uintptr_t newMenuUpdateRva = 0;
    std::uintptr_t newMenuTableRva = 0;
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
        if (newMenuUpdateRva && newMenuUpdateRva != candidateRva) {
            std::cerr << "Conflicting slot-32 vtable candidates; refusing inference.\n";
            return 1;
        }
        newMenuUpdateRva = candidateRva;
        newMenuTableRva = candidateTable;
        anyCandidate = true;
    }

    if (!anyCandidate) {
        std::cout << "No executable slot-32 candidate could be established.\n";
        return 1;
    }

    std::unordered_map<std::string, ParsedSignature> parsedSignatures;
    if (!getAllFunctionSignatures(headerPath, parsedSignatures)) {
        std::cerr << "Could not parse function signatures from header.\n";
        return 1;
    }

    std::cout << "\n---- HOOK PROLOGUE VALIDATION ----\n";
    std::size_t referenceMatches = 0, newerMatches = 0;
    for (const auto& spec : hookSpecs()) {
        const std::string name = spec.name;
        const auto refRva = referenceHookRva(referenceProfile, name);
        reportHook("REFERENCE", spec.name, reference.image, refRva, spec.expected);
        if (refRva && reference.image.contains(refRva, spec.expected.size())) {
            std::vector<std::uint8_t> bytes(spec.expected.size());
            if (copyBytesSafely(reference.image.base + refRva, bytes.data(), bytes.size()) &&
                bytes == spec.expected) ++referenceMatches;
        }

        std::uintptr_t newRva = 0;
        if (name == "mainMenuUpdate") {
            newRva = newMenuUpdateRva;
        } else {
            const auto found = parsedSignatures.find(name);
            if (found != parsedSignatures.end()) {
                frostcompat::ScanDiagnostics stats{};
                newRva = frostcompat::findUnique(
                    newer.image, found->second.pattern, found->second.seed, &stats);
                if (stats.matchCount != 1) newRva = 0;
            }
        }
        reportHook("NEWER", spec.name, newer.image, newRva, spec.expected);
        if (newRva && newer.image.contains(newRva, spec.expected.size())) {
            std::vector<std::uint8_t> bytes(spec.expected.size());
            if (copyBytesSafely(newer.image.base + newRva, bytes.data(), bytes.size()) &&
                bytes == spec.expected) ++newerMatches;
        }
    }
    std::cout << "hook_prologues_reference_match=" << referenceMatches
              << "/" << hookSpecs().size()
              << " newer_match_old_bytes=" << newerMatches
              << "/" << hookSpecs().size() << '\n';
    std::cout << "new_main_menu_vtable_rva=0x" << std::hex
              << newMenuTableRva << " new_main_menu_update_candidate_rva=0x"
              << newMenuUpdateRva << std::dec << '\n';

    std::cout << "\nNOTE: A matching byte prefix is necessary but not sufficient "
                 "to validate a hook. New targets must still be checked for "
                 "instruction boundaries, control-flow safety, and expected "
                 "runtime behavior before production use.\n";
    return 0;
}
