#pragma once

#include <dispatch/dispatch.h>

#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "core/store.hpp"
#include "core/types.hpp"

namespace sentinel {

// DNS server list + system trust store tripwire.
class DnsTrustMonitor {
public:
    using Callback = std::function<void(const AlertEvent&)>;

    DnsTrustMonitor(Store& store, Callback callback);
    ~DnsTrustMonitor();
    DnsTrustMonitor(const DnsTrustMonitor&) = delete;
    DnsTrustMonitor& operator=(const DnsTrustMonitor&) = delete;

    bool start(dispatch_queue_t queue);
    void stop();

    // Reads current state, compares with stored baseline, alerts on change.
    void poll_now();

    static std::vector<std::string> read_current_dns();
    static std::string system_keychain_hash();
    static std::optional<AlertEvent> check_dns_diff(const std::vector<std::string>& before,
                                                    const std::vector<std::string>& after);

private:
    Store& store_;
    Callback callback_;
    const void* store_ref_ = nullptr;
};

}  // namespace sentinel
