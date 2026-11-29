#include "core/posture.hpp"

#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>

#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iterator>

#include "core/cf_raii.hpp"
#include "core/dns_trust.hpp"

namespace sentinel {
namespace {

CFRef<CFPropertyListRef> load_plist(const char* path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return CFRef<CFPropertyListRef>();
    std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (bytes.empty() || bytes.size() > 4 * 1024 * 1024) return CFRef<CFPropertyListRef>();
    CFRef<CFDataRef> data(CFDataCreate(nullptr, reinterpret_cast<const UInt8*>(bytes.data()),
                                       static_cast<CFIndex>(bytes.size())));
    if (!data) return CFRef<CFPropertyListRef>();
    return CFRef<CFPropertyListRef>(CFPropertyListCreateWithData(
        nullptr, data.get(), kCFPropertyListImmutable, nullptr, nullptr));
}

int int_value(CFDictionaryRef dict, CFStringRef key, int fallback) {
    auto value = static_cast<CFNumberRef>(CFDictionaryGetValue(dict, key));
    if (!value || CFGetTypeID(value) != CFNumberGetTypeID()) return fallback;
    int out = fallback;
    if (!CFNumberGetValue(value, kCFNumberIntType, &out)) return fallback;
    return out;
}

std::string string_value(CFDictionaryRef dict, CFStringRef key) {
    auto value = static_cast<CFStringRef>(CFDictionaryGetValue(dict, key));
    if (!value || CFGetTypeID(value) != CFStringGetTypeID()) return {};
    char buffer[64] = {0};
    if (!CFStringGetCString(value, buffer, sizeof(buffer), kCFStringEncodingUTF8)) return {};
    return buffer;
}

// Apple's libsecurity_codesigning exposes csr_check() only to the dyld lookup.
TriState read_sip() {
    constexpr uint32_t kAllowUnrestrictedFs = 1u << 1;
    using CsrCheck = int (*)(uint32_t);
    auto check = reinterpret_cast<CsrCheck>(dlsym(RTLD_DEFAULT, "csr_check"));
    if (!check) return TriState::Unknown;
    // 0 means unrestricted FS is *allowed*, i.e. SIP is off. Refusal is EPERM.
    errno = 0;
    const int result = check(kAllowUnrestrictedFs);
    if (result == 0) return TriState::Disabled;
    if (result < 0 && errno == EPERM) return TriState::Enabled;
    return TriState::Unknown;
}

// Runs a status subcommand and captures stdout+stderr. No timeout: the helpers
// used here (fdesetup, spctl, socketfilterfw) answer immediately.
bool run_tool(const char* path, std::initializer_list<const char*> args, std::string& out) {
    int fds[2];
    if (pipe(fds) != 0) return false;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    // spctl reports "assessments disabled" on stderr, so merge both streams.
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, fds[0]);
    posix_spawn_file_actions_addclose(&actions, fds[1]);
    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(path));
    for (const char* arg : args) argv.push_back(const_cast<char*>(arg));
    argv.push_back(nullptr);
    // A minimal environment: tool output must not depend on the parent's
    // debugging variables (MallocStackLogging, DYLD_*, ...).
    char* env[] = {nullptr};
    pid_t pid = 0;
    const int rc = posix_spawn(&pid, path, &actions, nullptr, argv.data(), env);
    posix_spawn_file_actions_destroy(&actions);
    close(fds[1]);
    if (rc != 0) {
        close(fds[0]);
        return false;
    }
    out.clear();
    char buffer[256];
    for (;;) {
        const ssize_t got = read(fds[0], buffer, sizeof(buffer));
        if (got > 0) {
            out.append(buffer, static_cast<size_t>(got));
            continue;
        }
        if (got < 0 && errno == EINTR) continue;
        break;
    }
    close(fds[0]);
    int status = 0;
    pid_t waited = 0;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0) return false;
    // Tools may exit non-zero and still print the answer (spctl does).
    return !out.empty();
}

TriState read_firewall(bool& stealth) {
    // Modern macOS has no readable com.apple.alf.plist; ask the daemon tool.
    std::string out;
    TriState state = TriState::Unknown;
    if (run_tool("/usr/libexec/ApplicationFirewall/socketfilterfw", {"--getglobalstate"}, out)) {
        if (out.find("is enabled") != std::string::npos) state = TriState::Enabled;
        if (out.find("is disabled") != std::string::npos) state = TriState::Disabled;
    }
    if (run_tool("/usr/libexec/ApplicationFirewall/socketfilterfw", {"--getstealthmode"}, out)) {
        stealth = out.find("stealth mode is on") != std::string::npos;
    }
    if (state != TriState::Unknown) return state;

    auto plist = load_plist("/Library/Preferences/com.apple.alf.plist");
    if (!plist || CFGetTypeID(plist.get()) != CFDictionaryGetTypeID()) return TriState::Unknown;
    auto dict = static_cast<CFDictionaryRef>(plist.get());
    const int global = int_value(dict, CFSTR("globalstate"), -1);
    const int stealth_flag = int_value(dict, CFSTR("stealthenabled"), 0);
    stealth = stealth_flag >= 1;
    if (global < 0) return TriState::Unknown;
    return global >= 1 ? TriState::Enabled : TriState::Disabled;
}

TriState read_gatekeeper() {
    std::string out;
    if (run_tool("/usr/sbin/spctl", {"--status"}, out)) {
        if (out.find("assessments enabled") != std::string::npos) return TriState::Enabled;
        if (out.find("assessments disabled") != std::string::npos) return TriState::Disabled;
    }
    auto plist = load_plist("/var/db/SystemPolicy-prefs.plist");
    if (!plist || CFGetTypeID(plist.get()) != CFDictionaryGetTypeID()) return TriState::Unknown;
    const std::string enabled = string_value(static_cast<CFDictionaryRef>(plist.get()),
                                             CFSTR("enabled"));
    if (enabled == "yes") return TriState::Enabled;
    if (enabled == "no") return TriState::Disabled;
    return TriState::Unknown;
}

TriState read_filevault() {
    // kCFURLVolumeIsEncryptedKey is false on Apple Silicon even when FileVault
    // is on, so ask fdesetup first and only trust the volume flag when true.
    std::string out;
    if (run_tool("/usr/bin/fdesetup", {"status"}, out)) {
        if (out.find("FileVault is On") != std::string::npos) return TriState::Enabled;
        if (out.find("FileVault is Off") != std::string::npos) return TriState::Disabled;
    }
    CFRef<CFURLRef> url(CFURLCreateWithFileSystemPath(nullptr, CFSTR("/"), kCFURLPOSIXPathStyle,
                                                      true));
    if (!url) return TriState::Unknown;
    CFRef<CFTypeRef> encrypted;
    if (!CFURLCopyResourcePropertyForKey(url.get(), kCFURLVolumeIsEncryptedKey,
                                         encrypted.put(), nullptr)) {
        return TriState::Unknown;
    }
    if (!encrypted || CFGetTypeID(encrypted.get()) != CFBooleanGetTypeID()) {
        return TriState::Unknown;
    }
    return CFBooleanGetValue(static_cast<CFBooleanRef>(encrypted.get())) ? TriState::Enabled
                                                                        : TriState::Unknown;
}

int64_t now_unix() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

}  // namespace

PostureSnapshot collect_posture(bool canary_active, bool baseline_ready) {
    PostureSnapshot snapshot;
    snapshot.checked_unix = now_unix();
    snapshot.sip = read_sip();
    snapshot.gatekeeper = read_gatekeeper();
    snapshot.filevault = read_filevault();
    snapshot.firewall = read_firewall(snapshot.firewall_stealth);
    snapshot.dns_servers = DnsTrustMonitor::read_current_dns();
    snapshot.canary_active = canary_active;
    snapshot.baseline_ready = baseline_ready;
    return snapshot;
}

}  // namespace sentinel
