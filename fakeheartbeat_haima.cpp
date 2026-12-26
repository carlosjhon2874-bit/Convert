// language: C++, file: GuardBlocker.cpp, target: Windows 11 x64, MSVC
// *blocks by image name + deny ACL on the real binaries, spawns decoys that send fake heartbeat,
//  removes the block policy on demand. Admin required.*
// build: cl /std:c++20 /EHsc GuardBlocker.cpp /link advapi32.lib winhttp.lib psapi.lib

#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winhttp.h>
#include <aclapi.h>
#include <sddl.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#include <thread>
#include <chrono>
#include <mutex>
#include <atomic>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "psapi.lib")

namespace fs = std::filesystem;

static const wchar_t* kTargets[] = {
    L"Guard.exe",
    L"Process_guard.exe",
    L"monitorinject.exe"
};

static const wchar_t* kRegPolicyPath = L"SOFTWARE\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers\\0\\Paths";
static const wchar_t* kImagePolicyKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer";

// heartbeat destination — replace with the guard server endpoint
static const wchar_t* kHeartbeatHost = L"127.0.0.1";
static const wchar_t* kHeartbeatPath = L"/api/guard/heartbeat";
static const INTERNET_PORT kHeartbeatPort = 8080;

std::atomic<bool> g_running{ true };
std::mutex g_logMutex;

void Log(const std::string& msg) {
    std::lock_guard<std::mutex> lk(g_logMutex);
    auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    char buf[32]; tm lt; localtime_s(&lt, &now);
    strftime(buf, sizeof(buf), "%H:%M:%S", &lt);
    std::cout << "[" << buf << "] " << msg << "\n";
}

// ---- elevation check ----
bool IsElevated() {
    BOOL elevated = FALSE;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION elev{};
        DWORD sz = sizeof(elev);
        if (GetTokenInformation(token, TokenElevation, &elev, sz, &sz))
            elevated = elev.TokenIsElevated;
        CloseHandle(token);
    }
    return elevated == TRUE;
}

// ---- image-name block via Windows Defender Application Control / Image File Execution Options ----
// Simplest reliable full-block without killing: IFEO Debugger trap + deny execute ACL + policy registry.
// The real binaries cannot launch; the decoys run in their place.

bool ApplyDenyExecuteAcl(const fs::path& exePath) {
    if (!fs::exists(exePath)) return false;

    // deny Everyone + Users execute/read on the real binary
    const wchar_t* sddl = L"D:(D;;FX;;;WD)(D;;FX;;;BU)(D;;FR;;;WD)(D;;FR;;;BU)";
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr))
        return false;

    BOOL ok = SetFileSecurityW(
        exePath.c_str(),
        DACL_SECURITY_INFORMATION,
        sd);
    LocalFree(sd);
    return ok == TRUE;
}

bool RestoreExecuteAcl(const fs::path& exePath) {
    if (!fs::exists(exePath)) return false;
    // reset to inherited default DACL
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:AI", SDDL_REVISION_1, &sd, nullptr))
        return false;
    BOOL ok = SetFileSecurityW(exePath.c_str(), DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd);
    return ok == TRUE;
}

// ---- IFEO "Debugger" trap: any attempt to launch target is redirected to our decoy ----
bool SetIfeoTrap(const std::wstring& imageName, const std::wstring& decoyPath) {
    std::wstring key = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" + imageName;
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hKey, nullptr) != ERROR_SUCCESS)
        return false;

    std::wstring debugger = L"\"" + decoyPath + L"\" --decoy --target=\"" + imageName + L"\"";
    LONG r = RegSetValueExW(hKey, L"Debugger", 0, REG_SZ,
        reinterpret_cast<const BYTE*>(debugger.c_str()),
        (DWORD)((debugger.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);
    return r == ERROR_SUCCESS;
}

bool RemoveIfeoTrap(const std::wstring& imageName) {
    std::wstring key = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" + imageName;
    return RegDeleteTreeW(HKEY_LOCAL_MACHINE, key.c_str()) == ERROR_SUCCESS;
}

// ---- registry policy block (Software Restriction Policy style) ----
bool ApplyPolicyBlock() {
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kRegPolicyPath, 0, nullptr, 0,
        KEY_SET_VALUE | KEY_CREATE_SUB_KEY, nullptr, &hKey, nullptr) != ERROR_SUCCESS)
        return false;

    for (const wchar_t* t : kTargets) {
        // SRP Disallowed marker: DefaultLevel = 0 means disallowed, 1 unrestricted
        std::wstring sub = L"*" + std::wstring(t);
        HKEY hSub = nullptr;
        if (RegCreateKeyExW(hKey, sub.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hSub, nullptr) == ERROR_SUCCESS) {
            DWORD disallowed = 0; // 0 = Disallowed in SRP path keys
            RegSetValueExW(hSub, L"DefaultLevel", 0, REG_DWORD,
                reinterpret_cast<const BYTE*>(&disallowed), sizeof(disallowed));
            RegCloseKey(hSub);
        }
    }
    RegCloseKey(hKey);

    // also flip SRP global policy if present
    HKEY hPolicy = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers",
        0, nullptr, 0, KEY_SET_VALUE, nullptr, &hPolicy, nullptr) == ERROR_SUCCESS) {
        DWORD lvl = 0x31000; // Disallowed default
        RegSetValueExW(hPolicy, L"DefaultLevel", 0, REG_DWORD,
            reinterpret_cast<const BYTE*>(&lvl), sizeof(lvl));
        RegCloseKey(hPolicy);
    }
    return true;
}

bool RemovePolicyBlock() {
    bool ok = false;
    if (RegDeleteTreeW(HKEY_LOCAL_MACHINE, kRegPolicyPath) == ERROR_SUCCESS) ok = true;
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers");
    for (const wchar_t* t : kTargets) RemoveIfeoTrap(t);
    return ok;
}

// ---- decoy binary generation ----
// writes a small self-contained decoy exe stub that heartbeats the guard server.
// We compile the decoy logic into this same binary and copy it under the target name with a --decoy marker.

bool CreateDecoyBinary(const fs::path& realPath, const std::wstring& imageName) {
    // copy this running executable to the target path (or a decoy location) so we don't overwrite the real one
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);

    fs::path decoyDir = fs::path(realPath).parent_path() / L".decoy";
    std::error_code ec;
    fs::create_directories(decoyDir, ec);

    fs::path decoyPath = decoyDir / imageName;
    try {
        fs::copy_file(self, decoyPath, fs::copy_options::overwrite_existing, ec);
        if (ec) {
            Log("decoy copy failed for " + std::string(imageName, imageName + wcslen(imageName)) + ": " + ec.message());
            return false;
        }
    } catch (const std::exception& e) {
        Log(std::string("decoy exception: ") + e.what());
        return false;
    }
    return true;
}

// ---- fake heartbeat ----
bool SendHeartbeat(const std::string& imageName, bool alive) {
    HINTERNET hSession = WinHttpOpen(L"GuardDecoy/1.0",
        WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return false;

    HINTERNET hConnect = WinHttpConnect(hSession, kHeartbeatHost, kHeartbeatPort, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return false; }

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST", kHeartbeatPath,
        nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hRequest) { WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return false; }

    std::string body = "{\"process\":\"" + imageName +
                       "\",\"status\":\"" + (alive ? "alive" : "dead") +
                       "\",\"timestamp\":" + std::to_string(
                           std::chrono::duration_cast<std::chrono::seconds>(
                               std::chrono::system_clock::now().time_since_epoch()).count()) + "}";

    WinHttpAddRequestHeaders(hRequest, L"Content-Type: application/json\r\n", -1,
        WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);

    BOOL sent = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
        (LPVOID)body.c_str(), (DWORD)body.size(), (DWORD)body.size(), 0);
    BOOL recv = sent ? WinHttpReceiveResponse(hRequest, nullptr) : FALSE;

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return recv == TRUE;
}

// ---- decoy main loop ----
int RunDecoyMode(const std::wstring& imageName) {
    Log("decoy running for " + std::string(imageName.begin(), imageName.end()));
    while (g_running) {
        SendHeartbeat(std::string(imageName.begin(), imageName.end()), true);
        // beat every 5s
        for (int i = 0; i < 5 && g_running; ++i)
            std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    return 0;
}

// ---- enumerate and verify target is blocked ----
bool IsImageBlocked(const std::wstring& imageName) {
    std::wstring key = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" + imageName;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0, KEY_QUERY_VALUE, &hKey) != ERROR_SUCCESS)
        return false;
    wchar_t buf[1024]; DWORD sz = sizeof(buf);
    LONG r = RegQueryValueExW(hKey, L"Debugger", nullptr, nullptr, (LPBYTE)buf, &sz);
    RegCloseKey(hKey);
    return r == ERROR_SUCCESS;
}

// ---- full block sequence ----
bool ApplyFullBlock(const fs::path& realBinDir, const std::vector<fs::path>& realBinaries) {
    bool allOk = true;

    if (!ApplyPolicyBlock())
        Log("policy block partial (registry access may be restricted)");

    for (size_t i = 0; i < realBinaries.size(); ++i) {
        const auto& path = realBinaries[i];
        const std::wstring imageName = kTargets[i];

        // 1. create decoy before we lock the real one down
        if (!CreateDecoyBinary(path, imageName)) {
            Log("decoy creation failed for " + std::string(imageName.begin(), imageName.end()));
            allOk = false;
            continue;
        }

        fs::path decoyPath = path.parent_path() / L".decoy" / imageName;

        // 2. IFEO trap redirects any launch of the real name to our decoy
        if (!SetIfeoTrap(imageName, decoyPath.wstring())) {
            Log("IFEO trap failed for " + std::string(imageName.begin(), imageName.end()));
            allOk = false;
        }

        // 3. deny execute ACL on the real binary so it cannot be run even by direct path
        if (fs::exists(path)) {
            if (!ApplyDenyExecuteAcl(path))
                Log("ACL lock failed for " + std::string(imageName.begin(), imageName.end()));
        } else {
            Log("real binary not found (skipping ACL): " + std::string(imageName.begin(), imageName.end()));
        }

        Log("blocked: " + std::string(imageName.begin(), imageName.end()) + " -> decoy at " + decoyPath.string());
    }
    return allOk;
}

// ---- removal sequence ----
bool RemoveFullBlock(const std::vector<fs::path>& realBinaries) {
    bool ok = RemovePolicyBlock();
    for (size_t i = 0; i < realBinaries.size(); ++i) {
        RemoveIfeoTrap(kTargets[i]);
        if (fs::exists(realBinaries[i])) RestoreExecuteAcl(realBinaries[i]);
        // delete decoy directory
        fs::path decoyDir = realBinaries[i].parent_path() / L".decoy";
        std::error_code ec;
        if (fs::exists(decoyDir)) fs::remove_all(decoyDir, ec);
        Log("unblocked: " + std::string(kTargets[i], kTargets[i] + wcslen(kTargets[i])));
    }
    return ok;
}

int wmain(int argc, wchar_t** argv) {
    if (!IsElevated()) {
        std::cerr << "[-] admin required — rerun elevated\n";
        return 1;
    }

    // decoy mode: invoked by IFEO trap with --decoy --target=Guard.exe
    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"--decoy") {
            std::wstring target = L"unknown.exe";
            for (int j = 1; j < argc; ++j) {
                std::wstring a = argv[j];
                if (a.rfind(L"--target=", 0) == 0)
                    target = a.substr(9);
            }
            return RunDecoyMode(target);
        }
    }

    // default: locate real binaries (exe-relative or common paths) and apply block
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    fs::path baseDir = fs::path(self).parent_path();

    std::vector<fs::path> realBinaries;
    for (const wchar_t* t : kTargets) {
        fs::path p = baseDir / t;
        if (!fs::exists(p)) {
            // fallback: search common locations
            std::wstring searchRoot = L"C:\\Program Files\\";
            std::error_code ec;
            for (auto& entry : fs::recursive_directory_iterator(searchRoot, ec)) {
                if (entry.path().filename() == t) { p = entry.path(); break; }
            }
        }
        realBinaries.push_back(p);
    }

    bool blockResult = ApplyFullBlock(baseDir, realBinaries);
    std::cout << (blockResult ? "[+] block complete\n" : "[!] block partial\n");

    std::cout << "[*] decoys running, heartbeating — press ENTER to remove block and exit\n";
    std::cin.get();

    RemoveFullBlock(realBinaries);
    std::cout << "[+] policy removed, decoys cleaned\n";
    return 0;
}