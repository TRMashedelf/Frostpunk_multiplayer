#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <sstream>
#include <string_view>
#include <vector>

namespace frostcompat {

struct Profile {
    std::uintptr_t mainMenuUpdate{};
    std::uintptr_t mainMenuBindButtons{};
    std::uintptr_t menuPanelCallback{};
    std::uintptr_t scenariosPanelUpdate{};
    std::uintptr_t scenariosStartCallback{};
    std::uintptr_t scenarioRowCallback{};
    std::uintptr_t setButtonEnabled{};
    std::uintptr_t bindButtonCallback{};
    std::uintptr_t setUiState{};
    std::uintptr_t stringCtor{};
    std::uintptr_t stringDtor{};
    std::uintptr_t findChild{};
    std::uintptr_t setUiText{};
    std::uintptr_t setVisibility{};
    std::uintptr_t setUiTransform{};
    std::uintptr_t changeResource{};
    std::uintptr_t pauseAddReason{};
    std::uintptr_t pauseRemoveReason{};
    std::uintptr_t setSpeed{};
    std::uintptr_t setScenarioView{};
    std::uintptr_t selectEndlessMode{};
    std::uintptr_t selectMap{};
    std::uintptr_t nativeSave{};
    std::uintptr_t nativeLoad{};
    std::uintptr_t endlessBuild{};
    std::uintptr_t endlessShow{};
    std::uintptr_t endlessStart{};
    std::uintptr_t calendarConvert{};
    std::uintptr_t loadingPredicate{};

    std::uintptr_t timeObject{};
    std::uintptr_t economy{};
    std::uintptr_t discontent{};
    std::uintptr_t hope{};
    std::uintptr_t saveOwner{};
    std::uintptr_t speedModes{};
    std::uintptr_t timer{};
    std::uintptr_t hourScale{};
    std::uintptr_t loadingFlag{};

    // Exact RTTI addresses are retained for the verified 1.6.1 profile. For a
    // signature-resolved build they are deliberately zero and callers perform
    // structural vtable validation instead.
    std::uintptr_t mainMenuVtable{};
    std::uintptr_t scenariosPanelVtable{};
    std::uintptr_t uiButtonVtable{};
    std::uintptr_t timeVtable{};
    std::uintptr_t timerVtable{};
    std::uintptr_t saveOwnerVtable{};
    std::uintptr_t economyVtable{};
    // True only when mainMenuUpdate was recovered from the verified menu vtable
    // because the original byte signature was absent.
    bool mainMenuUpdateFromVtable{};
    bool verified161{};
};

struct Section {
    const std::uint8_t* begin{};
    std::size_t size{};
    DWORD characteristics{};
};

struct Image {
    std::uintptr_t base{};
    std::size_t size{};
    std::vector<Section> sections;

    bool contains(std::uintptr_t rva, std::size_t bytes = 1) const {
        return rva < size && bytes <= size - rva;
    }
    bool isExecutable(std::uintptr_t address) const {
        for (const auto& section : sections) {
            const auto start = reinterpret_cast<std::uintptr_t>(section.begin);
            if (address >= start && address < start + section.size)
                return (section.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        }
        return false;
    }
    bool isReadOnly(std::uintptr_t address) const {
        for (const auto& section : sections) {
            const auto start = reinterpret_cast<std::uintptr_t>(section.begin);
            if (address >= start && address < start + section.size)
                return (section.characteristics & IMAGE_SCN_MEM_READ) != 0 &&
                       (section.characteristics & IMAGE_SCN_MEM_WRITE) == 0;
        }
        return false;
    }
    bool isExecutableRange(std::uintptr_t address, std::size_t bytes) const {
        for (const auto& section : sections) {
            if (!(section.characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
            const auto start = reinterpret_cast<std::uintptr_t>(section.begin);
            if (address < start) continue;
            const auto offset = address - start;
            if (offset <= section.size && bytes <= section.size - offset) return true;
        }
        return false;
    }
};

inline bool inspectImage(std::uintptr_t base, Image& image) {
    if (!base) return false;
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE ||
            dos->e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER)) ||
            static_cast<std::uintptr_t>(dos->e_lfanew) >
                (std::numeric_limits<std::uintptr_t>::max)() - base) {
            return false;
        }

        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
            base + static_cast<std::uintptr_t>(dos->e_lfanew));
        if (nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
            nt->FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64) ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            nt->OptionalHeader.SizeOfImage < sizeof(IMAGE_DOS_HEADER) ||
            nt->FileHeader.NumberOfSections == 0 ||
            nt->FileHeader.NumberOfSections > 96) {
            return false;
        }

        image.base = base;
        image.size = nt->OptionalHeader.SizeOfImage;
        const auto* section = IMAGE_FIRST_SECTION(nt);
        image.sections.clear();
        image.sections.reserve(nt->FileHeader.NumberOfSections);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            // For an image already mapped by Windows, VirtualSize describes
            // the section's in-memory extent. Raw size is only a fallback for
            // unusual PE files that leave VirtualSize at zero; using max()
            // can make a raw-file tail overlap the next mapped section.
            const std::size_t size = section[i].Misc.VirtualSize
                ? section[i].Misc.VirtualSize
                : section[i].SizeOfRawData;
            const std::size_t rva = section[i].VirtualAddress;
            if (!size || rva >= image.size) continue;
            image.sections.push_back({
                reinterpret_cast<const std::uint8_t*>(base + rva),
                std::min(size, image.size - rva),
                section[i].Characteristics});
        }
        return !image.sections.empty();
}

struct Pattern {
    std::vector<std::uint8_t> bytes;
    std::vector<std::uint8_t> fixed;
};

inline int hexNibble(char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

inline Pattern parse(std::string_view text) {
    Pattern result;
    for (std::size_t i = 0; i < text.size();) {
        while (i < text.size() && text[i] == ' ') ++i;
        if (i >= text.size()) break;
        if (text[i] == '?') {
            while (i < text.size() && text[i] != ' ') ++i;
            result.bytes.push_back(0);
            result.fixed.push_back(0);
            continue;
        }
        if (i + 1 >= text.size()) return {};
        const int high = hexNibble(text[i]);
        const int low = hexNibble(text[i + 1]);
        if (high < 0 || low < 0) return {};
        result.bytes.push_back(static_cast<std::uint8_t>((high << 4) | low));
        result.fixed.push_back(1);
        i += 2;
        while (i < text.size() && text[i] != ' ') ++i;
    }
    return result;
}

inline bool matches(const std::uint8_t* candidate, const Pattern& pattern) {
    for (std::size_t i = 0; i < pattern.bytes.size(); ++i) {
        if (pattern.fixed[i] && candidate[i] != pattern.bytes[i]) return false;
    }
    return true;
}

// Seed RVAs are diagnostic hints; uniqueness is established by a complete section scan.
struct ScanDiagnostics {
    std::size_t executableCodeSections = 0;
    std::size_t bytesScanned = 0;
    std::size_t matchCount = 0;
    std::uintptr_t firstMatchRva = 0;
    std::uintptr_t secondMatchRva = 0;
    bool seedMatched = false;
};

inline std::uintptr_t findUnique(const Image& image, std::string_view text,
                                 std::uintptr_t seed = 0,
                                 ScanDiagnostics* diagnostics = nullptr) {
    ScanDiagnostics local{};
    ScanDiagnostics& stats = diagnostics ? *diagnostics : local;
    stats = {};

    const Pattern pattern = parse(text);
    if (pattern.bytes.empty()) return 0;

    // The seed is a useful diagnostic hint, not proof of uniqueness. Always
    // scan every eligible code section so a stale seed cannot hide a second
    // match elsewhere in the executable.
    if (seed && image.contains(seed, pattern.bytes.size())) {
        const auto* candidate = reinterpret_cast<const std::uint8_t*>(image.base + seed);
        stats.seedMatched = matches(candidate, pattern);
    }

    std::size_t anchorStart = 0, anchorLength = 0;
    for (std::size_t i = 0; i < pattern.fixed.size();) {
        if (!pattern.fixed[i]) { ++i; continue; }
        const std::size_t start = i;
        while (i < pattern.fixed.size() && pattern.fixed[i]) ++i;
        if (i - start > anchorLength) { anchorStart = start; anchorLength = i - start; }
    }
    if (anchorLength < 4) return 0;

    for (const auto& section : image.sections) {
        if (!(section.characteristics & IMAGE_SCN_CNT_CODE) ||
            !(section.characteristics & IMAGE_SCN_MEM_EXECUTE) ||
            section.size < pattern.bytes.size()) continue;

        ++stats.executableCodeSections;
        stats.bytesScanned += section.size;
        const auto* cursor = section.begin + anchorStart;
        const auto* end = section.begin + section.size;
        const auto* anchor = pattern.bytes.data() + anchorStart;
        while (cursor + anchorLength <= end) {
            const auto* hit = std::search(cursor, end, anchor, anchor + anchorLength);
            if (hit == end) break;
            if (static_cast<std::size_t>(hit - section.begin) >= anchorStart) {
                const auto* candidate = hit - anchorStart;
                if (candidate >= section.begin &&
                    candidate + pattern.bytes.size() <= end &&
                    matches(candidate, pattern)) {
                    const auto rva = reinterpret_cast<std::uintptr_t>(candidate) - image.base;
                    if (stats.matchCount == 0) stats.firstMatchRva = rva;
                    else if (stats.matchCount == 1) stats.secondMatchRva = rva;
                    ++stats.matchCount;
                }
            }
            cursor = hit + 1;
        }
    }

    return stats.matchCount == 1 ? stats.firstMatchRva : 0;
}

inline std::uintptr_t ripTarget(const Image& image, std::uintptr_t instruction,
                                std::size_t displacementOffset,
                                std::size_t instructionLength) {
    if (!image.contains(instruction + displacementOffset, sizeof(std::int32_t))) return 0;
    std::int32_t displacement = 0;
    std::memcpy(&displacement,
                reinterpret_cast<const void*>(image.base + instruction + displacementOffset),
                sizeof(displacement));
    const auto signedTarget = static_cast<std::int64_t>(instruction + instructionLength) +
                              displacement;
    return signedTarget >= 0 && image.contains(static_cast<std::uintptr_t>(signedTarget))
        ? static_cast<std::uintptr_t>(signedTarget) : 0;
}

inline std::uintptr_t findVtableByMethod(const Image& image,
                                         std::uintptr_t methodRva,
                                         std::size_t methodSlot) {
    const std::uintptr_t method = image.base + methodRva;
    std::uintptr_t found = 0;
    for (const auto& section : image.sections) {
        if ((section.characteristics & IMAGE_SCN_MEM_WRITE) ||
            !(section.characteristics & IMAGE_SCN_MEM_READ) ||
            section.size < (methodSlot + 1) * sizeof(std::uintptr_t)) continue;
        for (std::size_t offset = methodSlot * sizeof(std::uintptr_t);
             offset + sizeof(std::uintptr_t) <= section.size;
             offset += alignof(std::uintptr_t)) {
            std::uintptr_t value = 0;
            std::memcpy(&value, section.begin + offset, sizeof(value));
            if (value != method) continue;
            const auto* candidate = section.begin + offset -
                methodSlot * sizeof(std::uintptr_t);
            std::uintptr_t firstMethod = 0;
            std::memcpy(&firstMethod, candidate, sizeof(firstMethod));
            if (!image.isExecutable(firstMethod)) continue;
            const auto rva = reinterpret_cast<std::uintptr_t>(candidate) - image.base;
            if (found && found != rva) return 0;
            found = rva;
        }
    }
    return found;
}

inline std::uintptr_t vtableMethodRva(const Image& image,
                                         std::uintptr_t vtableRva,
                                         std::size_t methodSlot) {
    const std::size_t bytes = (methodSlot + 1) * sizeof(std::uintptr_t);
    if (!vtableRva || !image.contains(vtableRva, bytes)) return 0;

    std::uintptr_t method = 0;
    const auto entryRva = vtableRva + methodSlot * sizeof(std::uintptr_t);
    std::memcpy(&method,
                reinterpret_cast<const void*>(image.base + entryRva),
                sizeof(method));
    if (method < image.base || !image.isExecutable(method)) return 0;
    return method - image.base;
}

inline bool resolveNewerMainMenuUpdate(const Image& image, Profile& profile,
                                       std::string& error) {
    // Compared in both executables: BindButtons is virtual slot 45 and
    // MainMenuUpdate is virtual slot 32.
    constexpr std::size_t kBindButtonsSlot = 45;
    constexpr std::size_t kUpdateSlot = 32;
    constexpr std::uint8_t kExpectedNewUpdatePrologue[] = {
        0x48, 0x8B, 0xC4, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56,
        0x41, 0x57, 0x48, 0x8D, 0xA8, 0x48, 0xF7, 0xFF, 0xFF,
    };

    const auto vtable = findVtableByMethod(
        image, profile.mainMenuBindButtons, kBindButtonsSlot);
    if (!vtable) {
        error = "main-menu vtable was not uniquely found through BindButtons slot 45";
        return false;
    }

    const auto updateRva = vtableMethodRva(image, vtable, kUpdateSlot);
    if (!updateRva ||
        !image.isExecutableRange(image.base + updateRva,
                                 sizeof(kExpectedNewUpdatePrologue))) {
        error = "main-menu vtable slot 32 does not point to a complete executable function prefix";
        return false;
    }

    const auto* updateBytes =
        reinterpret_cast<const std::uint8_t*>(image.base + updateRva);
    if (std::memcmp(updateBytes, kExpectedNewUpdatePrologue,
                    sizeof(kExpectedNewUpdatePrologue)) != 0) {
        error = "main-menu vtable slot 32 prologue is not the validated newer-build form";
        return false;
    }

    profile.mainMenuUpdate = updateRva;
    profile.mainMenuVtable = vtable;
    profile.mainMenuUpdateFromVtable = true;
    error.clear();
    return true;
}

struct Symbol { const char* name; std::uintptr_t Profile::*field; std::uintptr_t seed; const char* pattern; };

inline bool resolve(std::uintptr_t base, Profile& out, std::string& error) {
    Image image;
    if (!inspectImage(base, image)) { error = "Frostpunk.exe is not a valid loaded x64 PE image"; return false; }
    Profile profile{};
    static const Symbol symbols[] = {
        {"mainMenuBindButtons", &Profile::mainMenuBindButtons, 0x1A76B80, "40 55 57 41 56 48 8B EC 48 83 EC 40 48 C7 45 F0 FE FF FF FF 48 89 5C 24 68 48 89 74 24 70 48 8B D9 45 33 F6 4C 89 75 20 48 8D 15 ?? ?? ?? ?? 48 8D 4D 20 E8 ?? ?? ?? ?? 90 48 8B 83 A8 00 00 00 48 85 C0 74 ?? 48 8B 08 EB ?? 49 8B CE 4C 89 74 24 20"},
        {"menuPanelCallback", &Profile::menuPanelCallback, 0x1A748E0, "40 57 48 83 EC 30 48 C7 44 24 20 FE FF FF FF 48 89 5C 24 40 48 89 74 24 50 48 8B F2 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 8B 58 18 48 89 5C 24 48 48 8D 7B 10 48 85 DB 74 ?? B8 01 00 00 00 F0 0F C1 07 48 8B 5C 24 48 45 33 C0 8B 56 18 48 8B CB"},
        {"scenariosPanelUpdate", &Profile::scenariosPanelUpdate, 0x1A7B180, "40 57 48 83 EC 40 48 C7 44 24 30 FE FF FF FF 48 89 5C 24 58 48 89 74 24 60 48 8B F9 E8 ?? ?? ?? ?? 48 8B 87 50 01 00 00 33 F6 48 85 C0 74 ?? 48 39 30 74 ?? 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 8B C8 E8 ?? ?? ?? ?? 84 C0 74 ?? 40 38 35 ?? ?? ?? ??"},
        {"scenariosStartCallback", &Profile::scenariosStartCallback, 0x1A7BEA0, "48 8B C4 56 57 41 56 48 81 EC B0 00 00 00 48 C7 40 80 FE FF FF FF 48 89 58 10 48 89 68 18 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 84 24 A0 00 00 00 48 8B E9 48 63 81 B0 01 00 00 85 C0 0F 88 ?? ?? ?? ?? 3B 81 A0 01 00 00 0F 8D ?? ?? ?? ?? 48 8B C8"},
        {"scenarioRowCallback", &Profile::scenarioRowCallback, 0x1A7BAF0, "48 8B C4 55 57 41 54 41 56 41 57 48 8D 68 A1 48 81 EC C0 00 00 00 48 C7 45 C7 FE FF FF FF 48 89 58 18 48 89 70 20 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 45 27 48 8B DA 48 8B F9 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 4C 8B F8 48 63 73 18 48 8B 8F 98 01 00 00"},
        {"setButtonEnabled", &Profile::setButtonEnabled, 0xFCD100, "48 89 5C 24 08 57 48 83 EC 30 48 8B D9 41 0F B6 F8 8B 89 70 02 00 00 8B C1 C1 E8 03 24 01 84 D2 74 ?? 84 C0 0F 85 ?? ?? ?? ?? 48 8B 03 83 C9 08 89 8B 70 02 00 00 48 8B CB FF 90 28 02 00 00 84 C0 0F 84 ?? ?? ?? ?? 44 0F B6 C7 BA 13 00 00 00"},
        {"bindButtonCallback", &Profile::bindButtonCallback, 0xFCCF20, "48 8B C4 41 54 41 56 41 57 48 83 EC 50 48 C7 40 B8 FE FF FF FF 48 89 58 08 48 89 68 10 48 89 70 18 48 89 78 20 41 8B F1 49 8B E8 4C 8B F1 48 C7 40 C0 00 00 00 00 48 85 D2 74 ?? 48 8B CA E8 ?? ?? ?? ?? 48 8B F8 48 89 44 24 28 48 8B C8 E8 ?? ?? ?? ??"},
        {"setUiState", &Profile::setUiState, 0xF75DA0, "4C 8B DC 49 89 5B 08 49 89 6B 10 49 89 73 20 45 88 43 18 57 41 54 41 55 41 56 41 57 48 83 EC 60 4C 8B B4 24 D0 00 00 00 40 32 F6 48 83 B9 E8 01 00 00 00 41 0F B6 C0 44 8B BC 24 C8 00 00 00 48 8B EA 44 0F B6 A4 24 C0 00 00 00 48 8B F9 44 0F B6 AC 24 B8 00 00 00"},
        {"stringCtor", &Profile::stringCtor, 0xE48BA0, "48 89 5C 24 08 57 48 83 EC 20 48 8B F9 48 85 D2 74 ?? 80 3A 00 74 ?? 49 C7 C0 FF FF FF FF 66 90 49 FF C0 42 80 3C 02 00 75 ?? 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 8B D8 EB ?? 33 DB 48 8B 17 48 85 D2 74 ?? 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ??"},
        {"stringDtor", &Profile::stringDtor, 0xE47C30, "40 53 48 83 EC 30 48 C7 44 24 20 FE FF FF FF 48 8B D9 48 8B 11 48 85 D2 74 ?? 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 48 C7 03 00 00 00 00 48 83 C4 30 5B C3 CC CC CC CC CC CC CC CC CC CC CC CC 48 89 5C 24 08 57 48 83 EC 20 48 8B FA 48 8B D9"},
        {"findChild", &Profile::findChild, 0xF77CC0, "48 89 5C 24 08 57 48 83 EC 20 48 8B FA 48 8B D9 48 8B 12 48 81 C1 D8 01 00 00 E8 ?? ?? ?? ?? 84 C0 74 ?? 48 8B C3 48 8B 5C 24 30 48 83 C4 20 5F C3 48 8B 9B 20 02 00 00 48 85 DB 74 ?? 0F 1F 00 48 8B D7 48 8B CB E8 ?? ?? ?? ?? 48 85 C0 75 ??"},
        {"setUiText", &Profile::setUiText, 0x106B5F0, "40 56 57 41 56 48 83 EC 30 48 C7 44 24 20 FE FF FF FF 48 89 5C 24 50 48 89 6C 24 60 49 8B F8 48 8B D9 48 8B 12 48 85 D2 0F 84 ?? ?? ?? ?? 0F B6 02 3C 40 0F 85 ?? ?? ?? ?? 48 FF C2 48 8D 4C 24 58 E8 ?? ?? ?? ?? 48 8B F0 83 3D ?? ?? ?? ?? 00"},
        {"setVisibility", &Profile::setVisibility, 0xFCD9F0, "48 89 5C 24 08 57 48 83 EC 30 80 B9 74 02 00 00 00 41 0F B6 F8 48 8B D9 0F 85 ?? ?? ?? ?? C6 81 74 02 00 00 01 84 D2 74 ?? 45 84 C9 75 ?? F6 81 70 02 00 00 01 0F 85 ?? ?? ?? ?? 48 8B 01 40 0F B6 D7 83 89 70 02 00 00 01 FF 90 C0 03 00 00 48 8B 03"},
        {"setUiTransform", &Profile::setUiTransform, 0x10504B0, "40 53 48 83 EC 20 83 B9 38 01 00 00 00 48 8B D9 74 ?? 48 83 B9 68 01 00 00 00 75 ?? 0F 28 02 66 0F 7F 81 C0 00 00 00 E8 ?? ?? ?? ?? 48 8B 83 68 01 00 00 48 85 C0 74 ?? F3 0F 10 80 00 01 00 00 F3 0F 5C 83 C0 00 00 00 F3 0F 5C 83 D0 00 00 00"},
        {"changeResource", &Profile::changeResource, 0x168E680, "48 83 EC 38 C6 44 24 28 00 44 89 4C 24 20 45 33 C9 E8 ?? ?? ?? ?? 48 83 C4 38 C3 CC CC CC CC CC 41 54 41 56 41 57 48 83 EC 40 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 44 24 28 83 3D ?? ?? ?? ?? 00 45 8B E0 4C 8B F2 4C 8B F9 74 ?? 48 85 D2 75 ??"},
        {"pauseAddReason", &Profile::pauseAddReason, 0xF6C530, "48 89 5C 24 18 48 89 6C 24 20 56 57 41 57 48 83 EC 20 44 8B 89 C0 00 00 00 33 FF 4C 89 74 24 48 4C 8B D2 48 89 54 24 40 48 8B E9 44 8B C7 45 8B D9 45 8D 71 FF 44 8D 7F FF 45 85 C9 7E ?? 48 8B 99 B8 00 00 00 66 66 66 0F 1F 84 00 00 00 00 00"},
        {"pauseRemoveReason", &Profile::pauseRemoveReason, 0xF6CA80, "48 89 5C 24 18 48 89 74 24 20 57 48 83 EC 20 44 8B 99 C0 00 00 00 33 FF 48 89 6C 24 30 4C 8B D2 48 8B F1 44 8B C7 45 8B CB 41 8D 6B FF 45 85 DB 7E ?? 48 8B 99 B8 00 00 00 4C 89 74 24 38 44 8D 77 FF 43 8D 04 01 99 2B C2 D1 F8 48 63 C8 4C 3B 14 CB"},
        {"setSpeed", &Profile::setSpeed, 0x11BD080, "48 89 5C 24 08 57 48 83 EC 20 48 8B F9 48 63 DA 48 8D 0D ?? ?? ?? ?? F3 0F 10 0C 99 48 8B 0D ?? ?? ?? ?? F3 0F 10 81 D0 00 00 00 0F 2E C1 7A ?? 74 ?? E8 ?? ?? ?? ?? 0F B6 97 E0 00 00 00 48 8D 4F 68 44 8B C3 E8 ?? ?? ?? ?? 48 8B 5C 24 30 48 83 C4 20"},
        {"setScenarioView", &Profile::setScenarioView, 0x1A79390, "48 8B C4 55 41 54 41 55 41 56 41 57 48 8D 68 A1 48 81 EC 90 00 00 00 48 C7 45 1F FE FF FF FF 48 89 58 10 48 89 70 18 48 89 78 20 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 45 2F 8B F2 89 55 FF 4C 8B F1 8B CA 45 33 E4 85 D2 0F 84 ?? ?? ?? ?? 83 E9 01"},
        {"selectEndlessMode", &Profile::selectEndlessMode, 0x1A879C0, "48 8B C4 56 57 41 56 48 81 EC 60 04 00 00 48 C7 44 24 30 FE FF FF FF 48 89 58 08 48 89 68 18 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 84 24 50 04 00 00 48 8B 7A 08 33 F6 48 85 FF 74 ?? 48 8B 3F EB ?? 48 8B FE 48 8B BF 00 02 00 00 48 8D 0D ?? ?? ?? ??"},
        {"selectMap", &Profile::selectMap, 0x1A8B880, "4C 8B DC 56 57 41 56 48 83 EC 60 49 C7 43 D8 FE FF FF FF 49 89 5B 10 49 89 6B 18 8B F2 48 8B F9 48 63 81 10 01 00 00 33 ED 83 F8 FF 7E ?? 3B 81 E8 01 00 00 7D ?? 48 8B D0 48 8B 81 E0 01 00 00 48 8B 1C D0 49 89 6B 08 48 8D 15 ?? ?? ?? ?? 49 8D 4B 08"},
        {"nativeSave", &Profile::nativeSave, 0x11B5F80, "40 57 48 83 EC 40 48 C7 44 24 20 FE FF FF FF 48 89 5C 24 50 48 89 74 24 58 41 0F B6 F9 41 0F B6 D8 48 8D B1 40 04 00 00 48 8D 4C 24 28 E8 ?? ?? ?? ?? 88 5C 24 30 40 88 7C 24 31 48 63 46 08 3B 46 0C 75 ?? 48 8B 0E 48 8D 54 24 28 48 3B CA 77 ??"},
        {"nativeLoad", &Profile::nativeLoad, 0x11B5E30, "40 57 48 83 EC 30 48 C7 44 24 20 FE FF FF FF 48 89 5C 24 48 48 8D B9 20 1E 00 00 80 3F 00 75 ?? 33 DB 48 89 5F 08 C6 07 01 48 8D 4C 24 40 E8 ?? ?? ?? ?? 90 48 8B CF E8 ?? ?? ?? ?? 48 8B F8 48 8D 44 24 40 48 3B F8 74 ?? 48 8B CF E8 ?? ?? ?? ??"},
        {"endlessBuild", &Profile::endlessBuild, 0x1A871E0, "48 8B C4 55 41 54 41 55 41 56 41 57 48 8D 68 A1 48 81 EC F0 00 00 00 48 C7 45 07 FE FF FF FF 48 89 58 10 48 89 70 18 48 89 78 20 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 45 27 4C 8B E9 48 89 4D FF 45 33 E4 4C 89 65 A7 48 8D 15 ?? ?? ?? ?? 48 8D 4D A7"},
        {"endlessShow", &Profile::endlessShow, 0x1A89900, "48 8B C4 55 41 54 41 55 41 56 41 57 48 8D 68 A1 48 81 EC D0 00 00 00 48 C7 45 EF FE FF FF FF 48 89 58 10 48 89 70 18 48 89 78 20 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 45 27 4C 8B E1 48 89 4D BF 33 C0 89 45 C7 89 45 F7 E8 ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ??"},
        {"endlessStart", &Profile::endlessStart, 0x1A8ADE0, "48 8B C4 55 41 54 41 55 41 56 41 57 48 8D 68 A1 48 81 EC A0 00 00 00 48 C7 45 EF FE FF FF FF 48 89 58 10 48 89 70 18 48 89 78 20 0F 29 70 C8 0F 29 78 B8 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 45 07 4C 8B E9 48 89 4D E7 48 8B 99 F0 00 00 00 48 85 DB"},
        {"calendarConvert", &Profile::calendarConvert, 0x11AE360, "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 48 8B 01 48 8B F2 4C 63 15 ?? ?? ?? ?? 48 99 49 C1 E2 1F 0F 57 C0 0F 57 C9 4F 8D 04 52 49 C1 E0 03 49 F7 F8 F2 49 0F 2A CA 4C 8B C2 48 8B C2 48 99 49 F7 FA 48 63 C8 48 8B F8 49 0F AF CA 4C 2B C1"},
        {"loadingPredicate", &Profile::loadingPredicate, 0xF283C0, "0F B6 05 ?? ?? ?? ?? C3 CC CC CC CC CC CC CC CC 40 53 48 83 EC 30 80 B9 B3 02 00 00 00 48 8B D9 0F 84 ?? ?? ?? ?? 4C 8D 0D ?? ?? ?? ?? 41 B0 02 33 D2 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 8B 83 E0 02 00 00 48 85 C0 74 ?? 48 8B 08 48 85 C9"},
    };

    bool allAt161Seeds = true;
    for (const auto& symbol : symbols) {
        ScanDiagnostics scan{};
        auto value = findUnique(image, symbol.pattern, symbol.seed, &scan);
        if (!value && std::strcmp(symbol.name, "loadingPredicate") == 0) {
            // Frostpunk 1.6.2 inserted an adjacent accessor before the next
            // function. Try the expanded sequence, but still require a unique
            // match across all executable code sections.
            scan = {};
            value = findUnique(image,
                "0F B6 05 ?? ?? ?? ?? C3 CC CC CC CC CC CC CC CC "
                "0F B6 81 B9 04 00 00 C3 CC CC CC CC CC CC CC CC "
                "40 53 48 83 EC 30 80 B9 B3 02 00 00 00 48 8B D9 "
                "0F 84 ?? ?? ?? ?? 4C 8D 0D ?? ?? ?? ?? 41 B0 02",
                symbol.seed, &scan);
        }
        if (!value) {
            std::ostringstream detail;
            detail << (scan.matchCount > 1 ? "ambiguous" : "missing")
                   << " engine signature: " << symbol.name
                   << " (matches=" << scan.matchCount
                   << ", executable_code_sections=" << scan.executableCodeSections
                   << ", bytes_scanned=" << scan.bytesScanned
                   << ", seed=0x" << std::hex << symbol.seed;
            if (scan.seedMatched) detail << ", seed_pattern_match=yes";
            if (scan.firstMatchRva) detail << ", first_match=0x" << scan.firstMatchRva;
            if (scan.secondMatchRva) detail << ", second_match=0x" << scan.secondMatchRva;
            detail << ')';
            error = detail.str();
            return false;
        }
        profile.*(symbol.field) = value;
        if (value != symbol.seed) allAt161Seeds = false;
    }

    // Prefer the original signature on existing builds. A missing signature
    // may use the structural fallback; ambiguous matches must still be rejected.
    constexpr std::uintptr_t kMainMenuUpdateSeed = 0x1A770F0;
    constexpr const char* kMainMenuUpdatePattern =
        "48 8B C4 55 41 54 41 55 41 56 41 57 48 8D A8 98 F7 FF FF "
        "48 81 EC 40 09 00 00 48 C7 45 B0 FE FF FF FF 48 89 58 10 "
        "48 89 70 18 48 89 78 20 48 8B 05 ?? ?? ?? ?? 48 33 C4 "
        "48 89 85 30 08 00 00 4C 8B F9 48 89 4C 24 70 45 33 E4 "
        "41 8B F4 44 89 64 24 60";
    ScanDiagnostics mainMenuUpdateScan{};
    profile.mainMenuUpdate = findUnique(
        image, kMainMenuUpdatePattern, kMainMenuUpdateSeed, &mainMenuUpdateScan);
    if (profile.mainMenuUpdate) {
        if (profile.mainMenuUpdate != kMainMenuUpdateSeed) allAt161Seeds = false;
    } else if (mainMenuUpdateScan.matchCount > 0) {
        std::ostringstream detail;
        detail << "ambiguous engine signature: mainMenuUpdate (matches="
               << mainMenuUpdateScan.matchCount << ", seed=0x" << std::hex
               << kMainMenuUpdateSeed << ')';
        error = detail.str();
        return false;
    } else {
        std::string fallbackError;
        if (!resolveNewerMainMenuUpdate(image, profile, fallbackError)) {
            std::ostringstream detail;
            detail << "missing engine signature: mainMenuUpdate; "
                   << fallbackError << " (executable_code_sections="
                   << mainMenuUpdateScan.executableCodeSections
                   << ", bytes_scanned=" << mainMenuUpdateScan.bytesScanned
                   << ", seed=0x" << std::hex << kMainMenuUpdateSeed << ')';
            error = detail.str();
            return false;
        }
        allAt161Seeds = false;
    }

    static constexpr const char* kTimeRef = "48 8D 05 ?? ?? ?? ?? 48 89 84 1F C8 04 00 00 4C 89 B4 1F D0 04 00 00 48 8B 15 ?? ?? ?? ?? 49 8B CE E8 ?? ?? ?? ?? 88 84 1F D8 04 00 00 48 8D B7 E0 1D 00 00 49 8B 56 60 48 8D 4C 24 28 E8 ?? ?? ?? ?? 90 4C 8D 85 E8 04 00 00 48 8B D0 48 8B CE";
    static constexpr const char* kEconomyRef = "48 8D 05 ?? ?? ?? ?? 48 89 84 3B C8 04 00 00 4C 89 B4 3B D0 04 00 00 48 8B 15 ?? ?? ?? ?? 49 8B CE E8 ?? ?? ?? ?? 88 84 3B D8 04 00 00 49 8B 56 60 48 8D 8D 08 01 00 00 E8 ?? ?? ?? ?? 90 4C 8D 85 E8 04 00 00 48 8B D0 48 8B CE E8 ?? ?? ?? ??";
    static constexpr const char* kDiscontentRef = "48 8D 05 ?? ?? ?? ?? 48 89 84 3B C8 04 00 00 4C 89 B4 3B D0 04 00 00 48 8B 15 ?? ?? ?? ?? 49 8B CE E8 ?? ?? ?? ?? 88 84 3B D8 04 00 00 49 8B 56 60 48 8D 8D 60 03 00 00 E8 ?? ?? ?? ?? 90 4C 8D 85 E8 04 00 00 48 8B D0 48 8B CE E8 ?? ?? ?? ??";
    static constexpr const char* kHopeRef = "48 8D 05 ?? ?? ?? ?? 48 89 84 3B C8 04 00 00 4C 89 B4 3B D0 04 00 00 48 8B 15 ?? ?? ?? ?? 49 8B CE E8 ?? ?? ?? ?? 88 84 3B D8 04 00 00 49 8B 56 60 48 8D 8D B0 04 00 00 E8 ?? ?? ?? ?? 90 4C 8D 85 E8 04 00 00 48 8B D0 48 8B CE E8 ?? ?? ?? ??";
    static constexpr const char* kSaveOwnerRef = "48 8D 0D ?? ?? ?? ?? 41 B8 58 1E 00 00 E8 ?? ?? ?? ?? 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 8D 0D ?? ?? ?? ?? 48 83 C4 28 E9 ?? ?? ?? ?? CC CC CC CC CC CC CC CC CC CC CC CC 48 83 EC 28 80 3D ?? ?? ?? ?? 00 75 ?? 65 48 8B 04 25 58 00 00 00";
    const auto timeRef = findUnique(image, kTimeRef, 0x121793B);
    const auto economyRef = findUnique(image, kEconomyRef, 0x121BED8);
    const auto discontentRef = findUnique(image, kDiscontentRef, 0x1221707);
    const auto hopeRef = findUnique(image, kHopeRef, 0x1224869);
    const auto saveOwnerRef = findUnique(image, kSaveOwnerRef, 0x8E326);
    if (!timeRef || !economyRef || !discontentRef || !hopeRef || !saveOwnerRef) {
        error = "missing or ambiguous engine data signature"; return false;
    }
    profile.timeObject = ripTarget(image, timeRef, 3, 7);
    profile.economy = ripTarget(image, economyRef, 3, 7);
    profile.discontent = ripTarget(image, discontentRef, 3, 7);
    profile.hope = ripTarget(image, hopeRef, 3, 7);
    profile.saveOwner = ripTarget(image, saveOwnerRef, 3, 7);
    profile.speedModes = ripTarget(image, profile.setSpeed + 16, 3, 7);
    profile.timer = ripTarget(image, profile.setSpeed + 28, 3, 7);
    profile.hourScale = ripTarget(image, profile.calendarConvert + 21, 3, 7);
    profile.loadingFlag = ripTarget(image, profile.loadingPredicate, 3, 7);
    if (!profile.timeObject || !profile.economy || !profile.discontent || !profile.hope ||
        !profile.saveOwner || !profile.speedModes || !profile.timer || !profile.hourScale ||
        !profile.loadingFlag) {
        error = "an engine data reference resolved outside Frostpunk.exe"; return false;
    }

    // Both controllers expose their update routine in virtual slot 32. This
    // gives us their runtime vtables without relying on RTTI names or a build
    // specific .rdata address, and enables attach-time discovery of a panel
    // that was already open before the DLL was loaded.
    if (!profile.mainMenuVtable) {
        profile.mainMenuVtable = findVtableByMethod(image, profile.mainMenuUpdate, 32);
    }
    profile.scenariosPanelVtable = findVtableByMethod(
        image, profile.scenariosPanelUpdate, 32);
    if (!profile.mainMenuVtable ||
        vtableMethodRva(image, profile.mainMenuVtable, 32) != profile.mainMenuUpdate ||
        vtableMethodRva(image, profile.mainMenuVtable, 45) != profile.mainMenuBindButtons ||
        !profile.scenariosPanelVtable) {
        error = "missing, ambiguous, or inconsistent menu controller vtable";
        return false;
    }

    profile.verified161 = allAt161Seeds && profile.timeObject == 0x2B6A710 &&
        profile.economy == 0x3FC93B0 && profile.saveOwner == 0x2B68120;
    if (profile.verified161) {
        profile.uiButtonVtable = 0x1D75E08;
        profile.timeVtable = 0x1DFCB80;
        profile.timerVtable = 0x1D716F0;
        profile.saveOwnerVtable = 0x1DF9AE0;
        profile.economyVtable = 0x1FA66A0;
    }
    out = profile;
    error.clear();
    return true;
}

inline bool plausibleObjectVtable(const Image& image, const void* object,
                                  std::uintptr_t expectedRva = 0) {
    if (!object) return false;
    std::uintptr_t vtable = 0, firstMethod = 0;
    __try {
        vtable = *reinterpret_cast<const std::uintptr_t*>(object);
        firstMethod = *reinterpret_cast<const std::uintptr_t*>(vtable);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    if (expectedRva) return vtable == image.base + expectedRva;
    return image.isReadOnly(vtable) && image.isExecutable(firstMethod);
}

} // namespace frostcompat
