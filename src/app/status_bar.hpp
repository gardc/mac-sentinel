#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "core/types.hpp"

namespace sentinel {

struct RecentItem {
    int64_t id = 0;
    std::string line;
};

// Menu bar icon, quick summary and a jump list into the dashboard.
class StatusBar {
public:
    StatusBar();
    ~StatusBar();
    StatusBar(const StatusBar&) = delete;
    StatusBar& operator=(const StatusBar&) = delete;

    void set_summary_provider(std::function<std::string()> provider);
    void set_recent_provider(std::function<std::vector<RecentItem>()> provider);
    void set_on_open(std::function<void()> handler);
    void set_on_ack(std::function<void()> handler);
    void set_on_event(std::function<void(int64_t)> handler);
    void set_on_quit(std::function<void()> handler);

    void note_event(const AlertEvent& event);
    void clear_badge();

    // Brings up (or refreshes) the focus-stealing critical alert panel.
    void show_critical_alert(const AlertEvent& event);

private:
    struct Impl;
    Impl* impl_ = nullptr;
};

}  // namespace sentinel
