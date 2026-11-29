#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "core/types.hpp"

struct sqlite3;
struct sqlite3_stmt;

namespace sentinel {

// Persistence for de-duplication ("have I alerted about this before?") and the
// recent-event log. Thread-safe: callable from any thread.
class Store {
public:
    explicit Store(const std::string& db_path);
    ~Store();
    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;

    // Returns true when (category, key) was never seen before.
    bool mark_seen(const std::string& category, const std::string& key,
                   const std::string& detail = "");
    bool has_seen(const std::string& category, const std::string& key);
    void forget_seen(const std::string& category, const std::string& key);

    void record_event(const AlertEvent& event);
    std::vector<AlertEvent> recent_events(int limit);
    int64_t event_count();
    int64_t latest_event_id();

    // Drops the de-duplication keys and file/DNS baselines so the next sweep
    // re-seeds silently. The alert history and last-ack pointer are kept.
    void clear_baselines();

    // Free-form small state (file baselines, dns baseline, flags).
    std::string get_meta(const std::string& key);
    void set_meta(const std::string& key, const std::string& value);
    void erase_meta(const std::string& key);

private:
    // Caller must hold mutex_.
    void prune_events_locked(int keep);
    sqlite3* db_ = nullptr;
    int inserts_since_prune_ = 0;
    std::mutex mutex_;
};

}  // namespace sentinel
