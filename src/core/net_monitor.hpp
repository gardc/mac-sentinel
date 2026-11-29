#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "core/codesign.hpp"
#include "core/store.hpp"
#include "core/types.hpp"

namespace sentinel {

// Enumerates open sockets through libproc (same kernel data `nettop` uses),
// alerts once per new (binary, destination) pair and once per new listener,
// and publishes a LiveSnapshot of the current sweep for the dashboard.
class NetMonitor {
public:
    NetMonitor(Store& store, CodeSignInspector& inspector);

    // seed_baseline_only: record what is already open without alerting.
    void scan_once(bool seed_baseline_only, const std::function<void(const AlertEvent&)>& emit);

    // Same work for a single process (used by tests).
    void scan_pid(pid_t pid, bool seed_baseline_only,
                  const std::function<void(const AlertEvent&)>& emit);

    // Test hook: sockets owned by a single pid.
    std::vector<SocketEndpoint> endpoints_for_pid(pid_t pid);

    // Latest published sweep, or null before the first scan_once().
    std::shared_ptr<const LiveSnapshot> latest_snapshot() const;

private:
    struct ProcCacheEntry {
        uint64_t start_sec = 0;
        pid_t ppid = 0;
        BinaryIdentity identity;
    };

    const ProcCacheEntry* process_info(pid_t pid);
    void scan_pid_internal(pid_t pid, bool seed_baseline_only,
                           const std::function<void(const AlertEvent&)>& emit,
                           LiveSnapshot* snapshot);

    Store& store_;
    CodeSignInspector& inspector_;
    std::map<pid_t, ProcCacheEntry> procs_;
    mutable std::mutex snapshot_mutex_;
    std::shared_ptr<const LiveSnapshot> snapshot_;
};

}  // namespace sentinel
