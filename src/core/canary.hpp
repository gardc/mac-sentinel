#pragma once

#include <dispatch/dispatch.h>
#include <sys/types.h>

#include <atomic>
#include <functional>
#include <string>
#include <thread>

#include "core/codesign.hpp"
#include "core/types.hpp"

namespace sentinel {

// Read canary: a 0600 FIFO inside ~/.ssh that no real tool opens. A blocked
// writer open() is the tripwire; whoever opens it for reading gets reported.
class CanaryMonitor {
public:
    using Callback = std::function<void(const AlertEvent&)>;

    CanaryMonitor(CodeSignInspector& inspector, Callback callback);
    ~CanaryMonitor();
    CanaryMonitor(const CanaryMonitor&) = delete;
    CanaryMonitor& operator=(const CanaryMonitor&) = delete;

    bool start(const std::string& fifo_path, dispatch_queue_t emit_queue);
    void stop();
    bool active() const { return thread_.joinable(); }

private:
    void run();
    pid_t find_reader();

    CodeSignInspector& inspector_;
    Callback callback_;
    std::string path_;
    dispatch_queue_t emit_queue_ = nullptr;
    std::thread thread_;
    std::atomic<bool> stopping_{false};
    dev_t dev_ = 0;
    ino_t ino_ = 0;
    bool created_ = false;
};

}  // namespace sentinel
