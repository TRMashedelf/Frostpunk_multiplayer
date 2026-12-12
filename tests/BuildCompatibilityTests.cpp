#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>

#include "../src/FrostpunkCompatibility.h"

namespace {
struct Handle {
    HANDLE value{};
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
struct View {
    void* value{};
    ~View() { if (value) UnmapViewOfFile(value); }
};
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        std::wcerr << L"Usage: BuildCompatibilityTests.exe Frostpunk.exe [...]\n";
        return 2;
    }
    bool passed = true;
    for (int index = 1; index < argc; ++index) {
        const std::filesystem::path path = argv[index];
        Handle file{CreateFileW(path.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
        if (!file.value || file.value == INVALID_HANDLE_VALUE) {
            std::wcerr << L"FAIL " << path << L": cannot open\n";
            passed = false;
            continue;
        }
        Handle mapping{CreateFileMappingW(file.value, nullptr,
            PAGE_READONLY | SEC_IMAGE, 0, 0, nullptr)};
        View view{mapping.value ? MapViewOfFile(mapping.value, FILE_MAP_READ, 0, 0, 0)
                                : nullptr};
        if (!view.value) {
            std::wcerr << L"FAIL " << path << L": cannot map as PE image\n";
            passed = false;
            continue;
        }
        frostcompat::Profile profile{};
        std::string error;
        if (!frostcompat::resolve(reinterpret_cast<std::uintptr_t>(view.value),
                                  profile, error)) {
            std::wcerr << L"FAIL " << path << L": "
                       << std::wstring(error.begin(), error.end()) << L"\n";
            passed = false;
            continue;
        }
        frostcompat::Image image{};
        constexpr std::uint8_t legacyPrologue[] = {
            0x48, 0x8B, 0xC4, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56,
            0x41, 0x57, 0x48, 0x8D, 0xA8, 0x98, 0xF7, 0xFF, 0xFF,
        };
        const auto* expectedPrologue = profile.mainMenuUpdateUsesNewerPrologue
            ? frostcompat::kMainMenuUpdateNewerPrologue
            : legacyPrologue;
        const auto imageBase = reinterpret_cast<std::uintptr_t>(view.value);
        const bool imageValid = frostcompat::inspectImage(imageBase, image);
        const bool prologueValid = imageValid &&
            image.isExecutableRange(
                imageBase + profile.mainMenuUpdate, sizeof(legacyPrologue)) &&
            std::memcmp(
                reinterpret_cast<const void*>(imageBase + profile.mainMenuUpdate),
                expectedPrologue, sizeof(legacyPrologue)) == 0;
        const bool updateSlotValid = imageValid &&
            frostcompat::vtableMethodRva(
                image, profile.mainMenuVtable, 32) == profile.mainMenuUpdate;
        const bool binderSlotValid = imageValid &&
            (!profile.mainMenuUpdateUsesNewerPrologue ||
             frostcompat::vtableMethodRva(
                 image, profile.mainMenuVtable, 45) == profile.mainMenuBindButtons);
        if (!prologueValid || !updateSlotValid || !binderSlotValid) {
            std::wcerr << L"FAIL " << path
                       << L": main-menu prologue/vtable validation\n";
            passed = false;
            continue;
        }

        const wchar_t* profileName = profile.mainMenuUpdateUsesNewerPrologue
            ? L"newer Steam structural profile"
            : (profile.verified161 ? L"verified 1.6.1" : L"signature profile");
        std::wcout << L"PASS " << path << L" [" << profileName
                   << L"] menu=0x" << std::hex << profile.mainMenuUpdate
                   << L" economy=0x" << profile.economy
                   << L" time=0x" << profile.timeObject
                   << L" loading=0x" << profile.loadingFlag << std::dec << L"\n";
    }
    return passed ? 0 : 1;
}
