#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <array>
#include <cassert>
#include <cstdint>
#include <iostream>

#include "../src/FrostpunkCompatibility.h"

int main() {
    std::array<std::uint8_t, 128> bytes{};
    const std::uint8_t signature[]{0x48,0x8B,0xC4,0x55,0x41,0x54};
    std::copy(std::begin(signature), std::end(signature), bytes.begin()+16);
    std::copy(std::begin(signature), std::end(signature), bytes.begin()+64);

    frostcompat::Image image{};
    image.base = reinterpret_cast<std::uintptr_t>(bytes.data());
    image.size = bytes.size();
    image.sections.push_back({bytes.data(), bytes.size(),
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ});

    frostcompat::ScanDiagnostics diagnostics{};
    auto found = frostcompat::findUnique(image,
        "48 8B C4 55 41 54", 16, &diagnostics);
    assert(found == 0); // A matching seed must not hide a duplicate.
    assert(diagnostics.seedMatched);
    assert(diagnostics.matchCount == 2);
    assert(diagnostics.firstMatchRva == 16);
    assert(diagnostics.secondMatchRva == 64);

    bytes[64] = 0x90;
    found = frostcompat::findUnique(image,
        "48 8B C4 55 41 54", 16, &diagnostics);
    assert(found == 16);
    assert(diagnostics.matchCount == 1);

    found = frostcompat::findUnique(image,
        "48 8B C4 ?? 41 54", 16, &diagnostics);
    assert(found == 16); // Wildcard byte is ignored.

    image.sections[0].characteristics = IMAGE_SCN_MEM_EXECUTE;
    found = frostcompat::findUnique(image,
        "48 8B C4 55 41 54", 16, &diagnostics);
    assert(found == 0 && diagnostics.executableCodeSections == 0);

    image.sections[0].characteristics =
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE;
    image.sections[0].size = 4;
    found = frostcompat::findUnique(image,
        "48 8B C4 55 41 54", 16, &diagnostics);
    assert(found == 0 && diagnostics.matchCount == 0);

    std::cout << "PASS: unique, ambiguous, wildcard, ineligible-section and boundary cases.\n";
}
