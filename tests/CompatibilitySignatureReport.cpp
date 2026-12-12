// Read-only compatibility signature report.
// Usage:
//   CompatibilitySignatureReport.exe <Frostpunk.exe> [FrostpunkCompatibility.h]
//
// Maps the target executable as a PE image and applies every function and
// data-reference signature currently declared by FrostpunkCompatibility.h.
// This diagnostic does not patch or modify the target executable.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <regex>
#include <string>
#include <unordered_map>
#include <vector>

#include "../src/FrostpunkCompatibility.h"

namespace {
struct Handle {
    HANDLE value{};
    ~Handle() {
        if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
    }
};

struct View {
    void* value{};
    ~View() {
        if (value) UnmapViewOfFile(value);
    }
};

struct Signature {
    std::string name;
    std::string pattern;
    std::uintptr_t seed{};
};

std::uintptr_t parseHex(const std::string& text) {
    return static_cast<std::uintptr_t>(std::stoull(text, nullptr, 16));
}

std::uintptr_t readPointerSafely(std::uintptr_t address) {
    __try {
        return *reinterpret_cast<const std::uintptr_t*>(address);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

std::size_t report(const frostcompat::Image& image, const Signature& signature) {
    frostcompat::ScanDiagnostics stats{};
    const auto rva = frostcompat::findUnique(
        image, signature.pattern, signature.seed, &stats);

    const char* status = stats.matchCount == 1 ? "UNIQUE"
                       : stats.matchCount > 1 ? "AMBIGUOUS"
                       : "MISSING";

    std::cout << status << " " << signature.name
              << " matches=" << stats.matchCount
              << " sections=" << stats.executableCodeSections
              << " bytes=" << stats.bytesScanned
              << " seed=0x" << std::hex << signature.seed
              << " seed_match=" << (stats.seedMatched ? "yes" : "no");

    if (stats.firstMatchRva)
        std::cout << " first=0x" << stats.firstMatchRva;
    if (stats.secondMatchRva)
        std::cout << " second=0x" << stats.secondMatchRva;
    if (rva)
        std::cout << " resolved=0x" << rva;

    std::cout << std::dec << '\n';
    return stats.matchCount;
}
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2 || argc > 3) {
        std::wcerr
            << L"Usage: CompatibilitySignatureReport.exe "
            << L"Frostpunk.exe [FrostpunkCompatibility.h]\n";
        return 2;
    }

    const std::filesystem::path exePath = argv[1];
    const std::filesystem::path headerPath =
        argc >= 3 ? std::filesystem::path(argv[2])
                  : std::filesystem::path(L"src\\FrostpunkCompatibility.h");

    std::ifstream input(headerPath, std::ios::binary);
    if (!input) {
        std::wcerr << L"Cannot open compatibility header: "
                   << headerPath.wstring() << L'\n';
        return 2;
    }
    const std::string source(
        (std::istreambuf_iterator<char>(input)),
        std::istreambuf_iterator<char>());

    std::vector<Signature> signatures;
    const std::regex symbolRegex(
        R"RX(\{"([^"]+)",\s*&Profile::[A-Za-z0-9_]+,\s*(0x[0-9A-Fa-f]+),\s*"([^"]+)"\})RX");

    for (std::sregex_iterator it(source.begin(), source.end(), symbolRegex), end;
         it != end; ++it) {
        signatures.push_back({
            (*it)[1].str(),
            (*it)[3].str(),
            parseHex((*it)[2].str())
        });
    }

    std::unordered_map<std::string, std::uintptr_t> dataSeeds;
    const std::regex seedRegex(
        R"RX(findUnique\(image,\s*(k[A-Za-z0-9_]+Ref),\s*(0x[0-9A-Fa-f]+)\))RX");
    for (std::sregex_iterator it(source.begin(), source.end(), seedRegex), end;
         it != end; ++it) {
        dataSeeds[(*it)[1].str()] = parseHex((*it)[2].str());
    }

    const std::regex dataRegex(
        R"RX(static constexpr const char\*\s*(k[A-Za-z0-9_]+Ref)\s*=\s*"([^"]+)";)RX");
    for (std::sregex_iterator it(source.begin(), source.end(), dataRegex), end;
         it != end; ++it) {
        const std::string name = (*it)[1].str();
        const auto seed = dataSeeds.find(name);
        signatures.push_back({
            name,
            (*it)[2].str(),
            seed == dataSeeds.end() ? 0 : seed->second
        });
    }

    // The resolver has a special expanded fallback for the 1.6.2
    // loading-predicate signature. Report it separately as well.
    signatures.push_back({
        "loadingPredicate_162_fallback",
        "0F B6 05 ?? ?? ?? ?? C3 CC CC CC CC CC CC CC CC "
        "0F B6 81 B9 04 00 00 C3 CC CC CC CC CC CC CC CC "
        "40 53 48 83 EC 30 80 B9 B3 02 00 00 00 48 8B D9 "
        "0F 84 ?? ?? ?? ?? 4C 8D 0D ?? ?? ?? ?? 41 B0 02",
        0xF283C0
    });

    if (signatures.empty()) {
        std::cerr << "No signatures were parsed from the compatibility header.\n";
        return 2;
    }

    Handle file{CreateFileW(
        exePath.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (!file.value || file.value == INVALID_HANDLE_VALUE) {
        std::wcerr << L"Cannot open executable: " << exePath.wstring()
                   << L" (Win32 error " << GetLastError() << L")\n";
        return 2;
    }

    Handle mapping{CreateFileMappingW(
        file.value, nullptr, PAGE_READONLY | SEC_IMAGE, 0, 0, nullptr)};
    View view{mapping.value
        ? MapViewOfFile(mapping.value, FILE_MAP_READ, 0, 0, 0)
        : nullptr};

    if (!view.value) {
        std::wcerr << L"Cannot map executable as a PE image: "
                   << exePath.wstring() << L" (Win32 error "
                   << GetLastError() << L")\n";
        return 2;
    }

    frostcompat::Image image{};
    if (!frostcompat::inspectImage(
            reinterpret_cast<std::uintptr_t>(view.value), image)) {
        std::cerr << "The target is not a valid loaded x64 PE image.\n";
        return 2;
    }

    std::cout << "Executable: " << exePath.string() << '\n';
    std::cout << "Header:     " << headerPath.string() << '\n';
    std::cout << "Signatures parsed: " << signatures.size() << '\n';
    std::cout << "Image size: 0x" << std::hex << image.size << std::dec << '\n';
    std::cout << "---- FUNCTION AND DATA SIGNATURE RESULTS ----\n";

    std::size_t unique = 0, missing = 0, ambiguous = 0;
    for (const auto& signature : signatures) {
        const auto matches = report(image, signature);
        if (matches == 1) ++unique;
        else if (matches == 0) ++missing;
        else ++ambiguous;
    }

    // mainMenuUpdate is virtual slot 32. If the sibling button-binding
    // method is also present in a vtable, recover that table and inspect slot
    // 32 as a candidate. This is diagnostic only; it does not validate or
    // install a hook at the recovered address.
    const auto bindIt = std::find_if(signatures.begin(), signatures.end(),
        [](const Signature& s) { return s.name == "mainMenuBindButtons"; });
    if (bindIt != signatures.end()) {
        frostcompat::ScanDiagnostics bindStats{};
        const auto bindRva = frostcompat::findUnique(
            image, bindIt->pattern, bindIt->seed, &bindStats);
        if (bindRva) {
            std::cout << "---- MAIN MENU VTABLE CANDIDATES ----\n";
            bool foundTable = false;
            for (std::size_t slot = 0; slot <= 64; ++slot) {
                const auto tableRva = frostcompat::findVtableByMethod(image, bindRva, slot);
                if (!tableRva) continue;
                foundTable = true;
                const auto tableAddress = image.base + tableRva;
                const auto method32 = readPointerSafely(
                    tableAddress + 32 * sizeof(std::uintptr_t));
                std::cout << "bind_slot=" << slot
                          << " vtable=0x" << std::hex << tableRva;
                if (method32 && image.isExecutable(method32)) {
                    std::cout << " slot32_method=0x" << (method32 - image.base);
                } else {
                    std::cout << " slot32_method=not_executable";
                }
                std::cout << std::dec << '\n';
            }
            if (!foundTable) {
                std::cout << "No vtable entry found for mainMenuBindButtons "
                             "in slots 0..64.\n";
            }
        }
    }

    std::cout << "---- SUMMARY ----\n"
              << "unique=" << unique
              << " missing=" << missing
              << " ambiguous=" << ambiguous
              << " total=" << signatures.size() << '\n';

    return missing == 0 && ambiguous == 0 ? 0 : 1;
}
