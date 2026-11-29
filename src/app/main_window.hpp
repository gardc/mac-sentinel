#pragma once

#import <AppKit/AppKit.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "core/persistence.hpp"
#include "core/posture.hpp"
#include "core/types.hpp"

namespace sentinel {

// Everything the dashboard draws in one pull. Cheap: all snapshots are shared
// pointers already produced by the engine; events are the pruned recent log.
struct DashboardData {
    std::shared_ptr<const LiveSnapshot> live;
    std::shared_ptr<const std::vector<GuardedItem>> guarded;
    std::shared_ptr<const PostureSnapshot> posture;
    std::vector<AlertEvent> events;
    int64_t last_ack_event_id = 0;
    int64_t latest_event_id = 0;
    int64_t now_unix = 0;
    std::string db_path;
};

// Main dashboard window: sidebar, overview, live tables, inspector.
class MainWindow {
public:
    struct Impl;

    MainWindow();
    ~MainWindow();
    MainWindow(const MainWindow&) = delete;
    MainWindow& operator=(const MainWindow&) = delete;

    void set_data_provider(std::function<DashboardData()> provider);
    void set_on_refresh(std::function<void()> handler);
    void set_on_ack(std::function<void()> handler);
    void set_on_rebaseline(std::function<void()> handler);
    void set_on_close(std::function<void()> handler);

    void show();
    void refresh();
    void reload_if_visible();
    bool visible() const;

    void select_tab(int index);
    // Selects the first row of the active tab (used by the smoke gate).
    void select_first_row();
    void show_event(int64_t event_id);
    void focus_search();
    void acknowledge();

    // Target for menu items (⌘1…⌘5, ⌘F, ⌘R).
    id menu_target() const;

    // One-line runtime state dump, used by the SENTINEL_SMOKE_TEST gate.
    std::string debug_state() const;

private:
    Impl* impl_ = nullptr;
};

}  // namespace sentinel
