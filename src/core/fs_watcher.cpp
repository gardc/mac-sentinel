#include "core/fs_watcher.hpp"

#include <CoreServices/CoreServices.h>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <vector>

#include "core/codesign.hpp"
#include "core/cf_raii.hpp"

namespace fs = std::filesystem;

namespace sentinel {
namespace {

constexpr const char* kBaselinePrefix = "fs:";

std::string canonical_path(const std::string& path) {
    std::error_code ec;
    fs::path resolved = fs::weakly_canonical(path, ec);
    return ec ? fs::path(path).lexically_normal().string() : resolved.string();
}

std::string home_dir() {
    const char* home = std::getenv("HOME");
    return home ? home : "";
}

int64_t now_unix() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

void seed_tree(Store& store, const fs::path& root, int depth, int& budget) {
    std::error_code ec;
    if (!fs::is_directory(root, ec) || depth > 8 || budget <= 0) return;
    fs::directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    for (; !ec && it != fs::directory_iterator(); it.increment(ec)) {
        if (--budget <= 0) return;
        std::error_code entry_ec;
        const fs::path& child = it->path();
        if (it->is_directory(entry_ec)) {
            seed_tree(store, child, depth + 1, budget);
        } else if (it->is_regular_file(entry_ec)) {
            if (child.filename() == ".DS_Store") continue;
            const auto size = fs::file_size(child, entry_ec);
            if (entry_ec || size > 16 * 1024 * 1024) continue;
            const std::string hash = hash_file_sha256(child.string());
            if (hash.empty()) continue;
            store.set_meta(kBaselinePrefix + canonical_path(child.string()), hash);
        }
    }
}

}  // namespace

std::vector<std::string> default_watch_paths() {
    const std::string home = home_dir();
    std::vector<std::string> paths = {
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        "/private/etc/hosts",
        "/Library/Keychains/System.keychain",
    };
    if (!home.empty()) {
        paths.insert(paths.end(),
                     {
                         home + "/Library/LaunchAgents",
                         home + "/.zshenv",
                         home + "/.zprofile",
                         home + "/.zshrc",
                         home + "/.bashrc",
                         home + "/.ssh",
                         home + "/.gitconfig",
                         home + "/.config/opencode/opencode.json",
                         home + "/.claude.json",
                         home + "/.claude/settings.json",
                         home + "/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions",
                     });
    }
    std::vector<std::string> existing;
    for (const std::string& path : paths) {
        std::error_code ec;
        if (fs::exists(path, ec)) existing.push_back(canonical_path(path));
    }
    return existing;
}

AlertKind FsWatcher::kind_for_path(const std::string& path) {
    const bool is_launch = path.ends_with("/LaunchAgents") || path.ends_with("/LaunchDaemons");
    if (path.find("/LaunchAgents/") != std::string::npos ||
        path.find("/LaunchDaemons/") != std::string::npos ||
        path.find("/StartupItems/") != std::string::npos || is_launch) {
        return AlertKind::StartupFileChanged;
    }
    return AlertKind::ConfigFileChanged;
}

FsWatcher::FsWatcher(Store& store, Callback callback)
    : store_(store), callback_(std::move(callback)) {}

FsWatcher::~FsWatcher() {
    stop();
}

void FsWatcher::seed_paths(const std::vector<std::string>& paths) {
    int budget = 5000;
    for (const std::string& raw : paths) {
        const std::string path = canonical_path(raw);
        std::error_code ec;
        if (fs::is_regular_file(path, ec)) {
            store_.set_meta(kBaselinePrefix + path, hash_file_sha256(path));
        } else if (fs::is_directory(path, ec)) {
            seed_tree(store_, path, 0, budget);
        }
    }
}

bool FsWatcher::start(const std::vector<std::string>& paths, dispatch_queue_t queue) {
    stop();
    if (paths.empty()) return false;

    CFRef<CFMutableArrayRef> array(CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks));
    if (!array) return false;
    for (const std::string& path : paths) {
        CFRef<CFStringRef> string(CFStringCreateWithCString(nullptr, path.c_str(),
                                                            kCFStringEncodingUTF8));
        if (string) CFArrayAppendValue(array.get(), string.get());
    }
    if (CFArrayGetCount(array.get()) == 0) return false;

    FSEventStreamContext context {};
    context.version = 0;
    context.info = this;

    auto callback = [](ConstFSEventStreamRef, void* info, size_t num_events, void* event_paths,
                       const FSEventStreamEventFlags* flags,
                       const FSEventStreamEventId*) {
        auto* self = static_cast<FsWatcher*>(info);
        auto paths_array = static_cast<CFArrayRef>(event_paths);
        for (size_t i = 0; i < num_events; ++i) {
            if (flags && (flags[i] & kFSEventStreamEventFlagItemIsDir)) continue;
            auto string =
                static_cast<CFStringRef>(CFArrayGetValueAtIndex(paths_array, static_cast<CFIndex>(i)));
            char buffer[PATH_MAX] = {0};
            if (string && CFStringGetCString(string, buffer, sizeof(buffer),
                                             kCFStringEncodingUTF8)) {
                self->check_path(buffer);
            }
        }
    };

    const FSEventStreamCreateFlags stream_flags = kFSEventStreamCreateFlagFileEvents |
                                                  kFSEventStreamCreateFlagUseCFTypes |
                                                  kFSEventStreamCreateFlagNoDefer;
    stream_ = FSEventStreamCreate(nullptr, callback, &context, array.get(),
                                  kFSEventStreamEventIdSinceNow, 0.2, stream_flags);
    if (!stream_) return false;

    FSEventStreamSetDispatchQueue(static_cast<FSEventStreamRef>(stream_), queue);
    if (!FSEventStreamStart(static_cast<FSEventStreamRef>(stream_))) {
        stop();
        return false;
    }
    return true;
}

void FsWatcher::stop() {
    if (!stream_) return;
    auto stream = static_cast<FSEventStreamRef>(stream_);
    FSEventStreamStop(stream);
    FSEventStreamInvalidate(stream);
    FSEventStreamRelease(stream);
    stream_ = nullptr;
}

void FsWatcher::check_path(const std::string& raw_path) {
    const std::string path = canonical_path(raw_path);
    if (path.empty() || path.find("/.DS_Store") != std::string::npos) return;

    const std::string meta_key = kBaselinePrefix + path;
    const std::string baseline = store_.get_meta(meta_key);
    std::error_code ec;
    const bool exists = fs::exists(path, ec);

    std::string action;
    std::string current;
    if (!exists) {
        if (baseline.empty()) return;
        store_.erase_meta(meta_key);
        action = "removed";
    } else {
        std::error_code ec2;
        // fopen() would block forever on a FIFO (e.g. the canary in ~/.ssh).
        if (!fs::is_regular_file(path, ec2)) return;
        current = hash_file_sha256(path);
        if (current.empty()) return;
        if (baseline.empty()) {
            store_.set_meta(meta_key, current);
            action = "created";
        } else if (baseline != current) {
            store_.set_meta(meta_key, current);
            action = "modified";
        } else {
            return;
        }
    }

    AlertEvent event;
    event.timestamp_unix = now_unix();
    event.kind = kind_for_path(path);
    event.title = std::string(action == "removed" ? "Removed: "
                                                  : action == "created" ? "Created: " : "Changed: ") +
                  fs::path(path).filename().string();
    event.summary = path + " (" + action + ")";
    event.details = "path: " + path + "\nchange: " + action + "\nsha256: " +
                    (current.empty() ? "-" : current) +
                    "\nprevious: " + (baseline.empty() ? "-" : baseline) +
                    "\nkind: " + alert_kind_name(event.kind);
    callback_(event);
}

}  // namespace sentinel
