#pragma once

#include <dispatch/dispatch.h>

#include <functional>
#include <string>

#include "core/canary.hpp"
#include "core/codesign.hpp"
#include "core/dns_trust.hpp"
#include "core/fs_watcher.hpp"
#include "core/net_monitor.hpp"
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

private:
    static void tick(void* context);
    void emit(const AlertEvent& event);

    Store store_;
    CodeSignInspector inspector_;
    NetMonitor net_;
    FsWatcher fs_;
    DnsTrustMonitor dns_;
    CanaryMonitor canary_;
    dispatch_queue_t queue_ = nullptr;
    dispatch_source_t timer_ = nullptr;
    Callback callback_;
};

}  // namespace sentinel
