#pragma once

#include <functional>
#include <string>
#include <vector>

#include "core/types.hpp"

namespace sentinel {

// Menu bar icon + a single lazily created events window.
class StatusBar {
public:
    StatusBar();
    ~StatusBar();
    StatusBar(const StatusBar&) = delete;
    StatusBar& operator=(const StatusBar&) = delete;

    void set_recent_provider(std::function<std::vector<std::string>()> provider);
    void set_log_provider(std::function<std::string()> provider);
    void set_on_quit(std::function<void()> handler);

    void note_event(const AlertEvent& event);

    // Brings up (or refreshes) the focus-stealing critical alert panel.
    void show_critical_alert(const AlertEvent& event);

private:
    struct Impl;
    Impl* impl_ = nullptr;
};

}  // namespace sentinel
