#pragma once

#include <dispatch/dispatch.h>

#include <functional>
#include <string>
#include <vector>

#include "core/store.hpp"
#include "core/types.hpp"

namespace sentinel {

// Paths worth guarding: launch items, shell startup, ssh, AI/browser configs.
std::vector<std::string> default_watch_paths();

// FSEvents based file tripwire. Zero CPU while nothing changes.
class FsWatcher {
public:
    using Callback = std::function<void(const AlertEvent&)>;

    FsWatcher(Store& store, Callback callback);
    ~FsWatcher();
    FsWatcher(const FsWatcher&) = delete;
    FsWatcher& operator=(const FsWatcher&) = delete;

    bool start(const std::vector<std::string>& paths, dispatch_queue_t queue);
    void stop();

    // Records current state without alerting (first run).
    void seed_paths(const std::vector<std::string>& paths);
    // Re-checks one path; alerts on create/delete/content change.
    void check_path(const std::string& path);

    static AlertKind kind_for_path(const std::string& path);

private:
    Store& store_;
    Callback callback_;
    void* stream_ = nullptr;
};

}  // namespace sentinel
