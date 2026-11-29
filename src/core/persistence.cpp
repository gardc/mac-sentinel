#include "core/persistence.hpp"

#include <CoreFoundation/CoreFoundation.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <system_error>

#include "core/cf_raii.hpp"
#include "core/fs_watcher.hpp"

namespace fs = std::filesystem;

namespace sentinel {
namespace {

std::string canonical_path(const std::string& path) {
    std::error_code ec;
    fs::path resolved = fs::weakly_canonical(path, ec);
    return ec ? fs::path(path).lexically_normal().string() : resolved.string();
}

std::string cf_string(CFDictionaryRef dict, CFStringRef key) {
    auto value = static_cast<CFStringRef>(CFDictionaryGetValue(dict, key));
    if (!value || CFGetTypeID(value) != CFStringGetTypeID()) return {};
    char buffer[4096] = {0};
    if (!CFStringGetCString(value, buffer, sizeof(buffer), kCFStringEncodingUTF8)) return {};
    return buffer;
}

bool boolean_value(CFTypeRef value) {
    if (!value) return false;
    if (CFGetTypeID(value) == CFBooleanGetTypeID()) {
        return CFBooleanGetValue(static_cast<CFBooleanRef>(value));
    }
    return false;
}

// Returns true and fills `out` when `path` is a readable plist dictionary.
bool read_plist(const std::string& path, CFRef<CFPropertyListRef>& out) {
    std::error_code ec;
    const auto size = fs::file_size(path, ec);
    if (ec || size == 0 || size > 4 * 1024 * 1024) return false;

    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (bytes.empty()) return false;

    CFRef<CFDataRef> data(CFDataCreate(nullptr, reinterpret_cast<const UInt8*>(bytes.data()),
                                       static_cast<CFIndex>(bytes.size())));
    if (!data) return false;
    CFRef<CFPropertyListRef> plist(CFPropertyListCreateWithData(
        nullptr, data.get(), kCFPropertyListImmutable, nullptr, nullptr));
    if (!plist || CFGetTypeID(plist.get()) != CFDictionaryGetTypeID()) return false;
    out = std::move(plist);
    return true;
}

std::string category_for(const std::string& path, AlertKind kind) {
    if (path.find("/LaunchAgents/") != std::string::npos) return "LaunchAgent";
    if (path.find("/LaunchDaemons/") != std::string::npos) return "LaunchDaemon";
    if (path.find("/StartupItems/") != std::string::npos) return "StartupItem";
    if (path.find("/.ssh") != std::string::npos) return "SSH";
    if (path.find("/Extensions") != std::string::npos) return "Browser extension";
    const std::string name = fs::path(path).filename().string();
    if (name == ".zshrc" || name == ".zshenv" || name == ".zprofile" || name == ".bashrc" ||
        name == ".bash_profile" || name == ".profile") {
        return "Shell";
    }
    return kind == AlertKind::StartupFileChanged ? "Launch item" : "Config";
}

void fill_item(GuardedItem& item, Store& store, CodeSignInspector& inspector) {
    const std::string baseline = store.get_meta("fs:" + item.path);
    if (item.sha256.empty()) item.sha256 = hash_file_sha256(item.path);
    if (baseline.empty()) {
        item.status = GuardStatus::Untracked;
    } else if (baseline != item.sha256) {
        item.status = GuardStatus::Modified;
    } else {
        item.status = GuardStatus::BaselineMatched;
    }

    if (item.target_exe.empty()) return;
    item.target = inspector.inspect(item.target_exe);
    std::error_code ec;
    if (!fs::exists(item.target_exe, ec)) item.status = GuardStatus::MissingTarget;
}

void add_item(std::vector<GuardedItem>& items, Store& store, CodeSignInspector& inspector,
              const std::string& raw_path, AlertKind kind) {
    std::error_code ec;
    if (!fs::is_regular_file(raw_path, ec)) return;
    if (fs::path(raw_path).filename() == ".DS_Store") return;
    if (fs::file_size(raw_path, ec) > 4 * 1024 * 1024 || ec) return;

    GuardedItem item;
    item.path = canonical_path(raw_path);
    item.kind = kind;
    item.name = fs::path(item.path).filename().string();
    item.category = category_for(item.path, kind);

    if (item.path.ends_with(".plist")) {
        CFRef<CFPropertyListRef> plist;
        if (read_plist(item.path, plist)) {
            auto dict = static_cast<CFDictionaryRef>(plist.get());
            item.label = cf_string(dict, CFSTR("Label"));
            item.target_exe = cf_string(dict, CFSTR("Program"));
            if (item.target_exe.empty()) {
                auto arguments = static_cast<CFArrayRef>(
                    CFDictionaryGetValue(dict, CFSTR("ProgramArguments")));
                if (arguments && CFGetTypeID(arguments) == CFArrayGetTypeID() &&
                    CFArrayGetCount(arguments) > 0) {
                    auto first = static_cast<CFStringRef>(CFArrayGetValueAtIndex(arguments, 0));
                    if (first && CFGetTypeID(first) == CFStringGetTypeID()) {
                        char buffer[4096] = {0};
                        if (CFStringGetCString(first, buffer, sizeof(buffer),
                                               kCFStringEncodingUTF8)) {
                            item.target_exe = buffer;
                        }
                    }
                }
            }
            item.run_at_load = boolean_value(CFDictionaryGetValue(dict, CFSTR("RunAtLoad")));
            auto keep = CFDictionaryGetValue(dict, CFSTR("KeepAlive"));
            item.keep_alive =
                boolean_value(keep) || (keep && CFGetTypeID(keep) == CFDictionaryGetTypeID());
        }
    }

    fill_item(item, store, inspector);
    items.push_back(std::move(item));
}

void walk_tree(std::vector<GuardedItem>& items, Store& store, CodeSignInspector& inspector,
               const fs::path& root, AlertKind kind, int depth, int max_depth, int& budget) {
    std::error_code ec;
    if (depth > max_depth || budget <= 0 || !fs::is_directory(root, ec)) return;
    fs::directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    for (; !ec && it != fs::directory_iterator(); it.increment(ec)) {
        if (--budget <= 0) return;
        std::error_code entry_ec;
        if (it->is_directory(entry_ec)) {
            walk_tree(items, store, inspector, it->path(), kind, depth + 1, max_depth, budget);
        } else if (it->is_regular_file(entry_ec)) {
            add_item(items, store, inspector, it->path().string(), kind);
        }
    }
}

}  // namespace

std::vector<GuardedItem> collect_guarded_items(Store& store, CodeSignInspector& inspector) {
    return collect_guarded_items(store, inspector, default_watch_paths());
}

std::vector<GuardedItem> collect_guarded_items(Store& store, CodeSignInspector& inspector,
                                               const std::vector<std::string>& paths) {
    std::vector<GuardedItem> items;
    int budget = 2000;
    for (const std::string& raw : paths) {
        const std::string path = canonical_path(raw);
        std::error_code ec;
        const AlertKind kind = FsWatcher::kind_for_path(path);
        if (fs::is_regular_file(path, ec)) {
            add_item(items, store, inspector, path, kind);
        } else if (fs::is_directory(path, ec)) {
            // Launch dirs are small and worth listing fully; other trees (browser
            // extensions) are already guarded by FSEvents, so scan shallowly.
            const bool launch = kind == AlertKind::StartupFileChanged;
            walk_tree(items, store, inspector, path, kind, 0, launch ? 8 : 1, budget);
        }
        if (budget <= 0) break;
    }
    std::sort(items.begin(), items.end(), [](const GuardedItem& a, const GuardedItem& b) {
        return a.path < b.path;
    });
    return items;
}

}  // namespace sentinel
