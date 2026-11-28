#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "core/codesign.hpp"
#include "core/store.hpp"
#include "core/types.hpp"

namespace sentinel {

struct SocketEndpoint {
    pid_t pid = 0;
    std::string exe_path;
    std::string local_ip;
    std::string remote_ip;
    uint16_t local_port = 0;
    uint16_t remote_port = 0;
    bool listening = false;
    bool tcp = true;
};

// Enumerates open sockets through libproc (same kernel data `nettop` uses),
// alerts once per new (binary, destination) pair and once per new listener.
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

private:
    struct ProcCacheEntry {
        uint64_t start_sec = 0;
        pid_t ppid = 0;
        BinaryIdentity identity;
    };

    const ProcCacheEntry* process_info(pid_t pid);

    Store& store_;
    CodeSignInspector& inspector_;
    std::map<pid_t, ProcCacheEntry> procs_;
};

}  // namespace sentinel
