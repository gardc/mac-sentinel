#pragma once

#include <dispatch/dispatch.h>

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "core/canary.hpp"
#include "core/codesign.hpp"
#include "core/dns_trust.hpp"
#include "core/fs_watcher.hpp"
#include "core/net_monitor.hpp"
#include "core/persistence.hpp"
#include "core/posture.hpp"
#include "core/store.hpp"
#include "core/types.hpp"

namespace sentinel {

// Owns every sensor and the serial queue they run on. Observe-only: it never
// signals processes, it only records and reports.
class Engine {
public:
    using Callback = std::function<void(const AlertEvent&)>;

    explicit Engine(const std::string& db_path);
    ~Engine();
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    void start(Callback on_alert);
    void stop();
    void scan_network_now();

    Store& store() { return store_; }
    NetMonitor& net() { return net_; }

    // -- dashboard -----------------------------------------------------------
    std::shared_ptr<const LiveSnapshot> live_snapshot() const {
        return net_.latest_snapshot();
    }
    std::shared_ptr<const std::vector<GuardedItem>> guarded_snapshot() const;
    std::shared_ptr<const PostureSnapshot> posture_snapshot() const;

    // Recomputes persistence + posture on the engine queue. `on_done` runs on
    // that queue (callers hop to the main queue themselves).
    void refresh_overview_async(std::function<void()> on_done = {});

    // Silently re-seeds every baseline; history is kept. `on_done` runs on the
    // engine queue once the fresh overview is published.
    void rebaseline(std::function<void()> on_done = {});

private:
    static void tick(void* context);
    void emit(const AlertEvent& event);
    void refresh_overview_now();
    void rebaseline_now();

    Store store_;
    CodeSignInspector inspector_;
    NetMonitor net_;
    FsWatcher fs_;
    DnsTrustMonitor dns_;
    CanaryMonitor canary_;
    std::atomic<bool> running_{false};
    dispatch_queue_t queue_ = nullptr;
    dispatch_source_t timer_ = nullptr;
    Callback callback_;

    mutable std::mutex overview_mutex_;
    std::shared_ptr<const std::vector<GuardedItem>> guarded_;
    std::shared_ptr<const PostureSnapshot> posture_;
};

}  // namespace sentinel
