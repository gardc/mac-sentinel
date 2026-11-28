#include "test_framework.hpp"

#include "core/store.hpp"

using sentinel::AlertEvent;
using sentinel::AlertKind;
using sentinel::Store;

TEST_CASE(store_dedup_and_persistence) {
    const std::string dir = tf::make_temp_dir("sentinel-store");
    const std::string db = dir + "/test.db";

    {
        Store store(db);
        CHECK(store.mark_seen("net_out", "apple:com.apple.curl"));
        CHECK(!store.mark_seen("net_out", "apple:com.apple.curl"));
        CHECK(store.has_seen("net_out", "apple:com.apple.curl"));
        CHECK(!store.has_seen("net_out", "apple:com.apple.other"));

        for (int i = 0; i < 15; ++i) {
            AlertEvent event;
            event.timestamp_unix = i;
            event.kind = AlertKind::NetOutgoing;
            event.title = "t" + std::to_string(i);
            event.summary = "s";
            event.details = "d";
            store.record_event(event);
        }
        CHECK_EQ(store.event_count(), static_cast<int64_t>(15));

        auto recent = store.recent_events(10);
        CHECK_EQ(recent.size(), static_cast<size_t>(10));
        CHECK_EQ(recent.front().title, std::string("t14"));
        CHECK_EQ(recent.back().title, std::string("t5"));
    }

    {
        Store reopened(db);
        CHECK(!reopened.mark_seen("net_out", "apple:com.apple.curl"));
        CHECK_EQ(reopened.event_count(), static_cast<int64_t>(15));
        CHECK_EQ(reopened.get_meta("missing"), std::string());
        reopened.set_meta("dns", "10.2.0.1");
        CHECK_EQ(reopened.get_meta("dns"), std::string("10.2.0.1"));
        reopened.erase_meta("dns");
        CHECK_EQ(reopened.get_meta("dns"), std::string());
    }
}

TEST_CASE(store_prunes_old_events) {
    const std::string dir = tf::make_temp_dir("sentinel-prune");
    Store store(dir + "/prune.db");
    AlertEvent event;
    event.kind = AlertKind::ConfigFileChanged;
    event.title = "t";
    for (int i = 0; i < 1105; ++i) store.record_event(event);
    CHECK(store.event_count() <= static_cast<int64_t>(1100));
}
