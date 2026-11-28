#include <dispatch/dispatch.h>

#include <chrono>
#include <mutex>
#include <semaphore>
#include <string>
#include <thread>
#include <vector>

#include "core/fs_watcher.hpp"
#include "test_framework.hpp"

using sentinel::AlertEvent;
using sentinel::AlertKind;
using sentinel::FsWatcher;
using sentinel::Store;

namespace {

struct Collector {
    std::mutex mutex;
    std::vector<AlertEvent> events;
    std::binary_semaphore signal{0};

    void add(const AlertEvent& event) {
        {
            std::lock_guard<std::mutex> lock(mutex);
            events.push_back(event);
        }
        signal.release();
    }

    // Waits until an event matching the predicate shows up.
    bool wait_for(const std::string& needle, AlertKind kind, int seconds = 6) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
        while (std::chrono::steady_clock::now() < deadline) {
            {
                std::lock_guard<std::mutex> lock(mutex);
                for (const AlertEvent& event : events) {
                    if (event.kind == kind && event.summary.find(needle) != std::string::npos) {
                        return true;
                    }
                }
            }
            (void)signal.try_acquire_for(std::chrono::milliseconds(200));
        }
        return false;
    }

    size_t count() {
        std::lock_guard<std::mutex> lock(mutex);
        return events.size();
    }
};

}  // namespace

TEST_CASE(fs_watcher_reports_create_modify_remove) {
    const std::string dir = tf::make_temp_dir("sentinel-fs");
    const std::string agents = dir + "/LaunchAgents";
    const std::string rc = dir + "/zshrc";
    ::mkdir(agents.c_str(), 0700);
    tf::write_file(rc, "export PATH=/usr/bin:/bin\n");

    Store store(dir + "/fs.db");
    Collector collector;
    FsWatcher watcher(store, [&collector](const AlertEvent& event) { collector.add(event); });

    const std::vector<std::string> paths = {agents, rc};
    watcher.seed_paths(paths);

    dispatch_queue_t queue = dispatch_queue_create("local.sentinel.test.fs", DISPATCH_QUEUE_SERIAL);
    CHECK(watcher.start(paths, queue));

    // Same content: no alert even though mtime changes.
    tf::write_file(rc, "export PATH=/usr/bin:/bin\n");
    std::this_thread::sleep_for(std::chrono::milliseconds(900));
    CHECK_EQ(collector.count(), static_cast<size_t>(0));

    const std::string plist = agents + "/com.test.agent.plist";
    tf::write_file(plist, "<plist><dict/></plist>\n");
    CHECK(collector.wait_for(plist, AlertKind::StartupFileChanged));

    tf::write_file(rc, "export PATH=/usr/bin:/bin\nexport FOO=1\n");
    CHECK(collector.wait_for(rc, AlertKind::ConfigFileChanged));

    ::unlink(plist.c_str());
    CHECK(collector.wait_for(plist, AlertKind::StartupFileChanged));

    watcher.stop();
    dispatch_release(queue);
}

TEST_CASE(fs_watcher_seeded_dir_file_touch_is_quiet) {
    const std::string dir = tf::make_temp_dir("sentinel-fs-dir");
    const std::string file = dir + "/seeded.conf";
    tf::write_file(file, "key=value\n");

    Store store(tf::make_temp_dir("sentinel-fs-dir-db") + "/fs.db");
    Collector collector;
    FsWatcher watcher(store, [&collector](const AlertEvent& event) { collector.add(event); });

    const std::vector<std::string> paths = {dir};
    watcher.seed_paths(paths);

    dispatch_queue_t queue = dispatch_queue_create("local.sentinel.test.fsdir", DISPATCH_QUEUE_SERIAL);
    CHECK(watcher.start(paths, queue));

    // Seeded baseline is the file hash, so an identical rewrite must not alert.
    tf::write_file(file, "key=value\n");
    std::this_thread::sleep_for(std::chrono::milliseconds(900));
    CHECK_EQ(collector.count(), static_cast<size_t>(0));

    watcher.stop();
    dispatch_release(queue);
}

TEST_CASE(fs_watcher_kind_classification) {
    CHECK(FsWatcher::kind_for_path("/Users/x/Library/LaunchAgents/a.plist") ==
          AlertKind::StartupFileChanged);
    CHECK(FsWatcher::kind_for_path("/Library/LaunchDaemons/com.evil.plist") ==
          AlertKind::StartupFileChanged);
    CHECK(FsWatcher::kind_for_path("/Users/x/.zshrc") == AlertKind::ConfigFileChanged);
    CHECK(FsWatcher::kind_for_path("/Users/x/.ssh/authorized_keys") ==
          AlertKind::ConfigFileChanged);
    CHECK(FsWatcher::kind_for_path("/Users/x/.sh") == AlertKind::ConfigFileChanged);
    CHECK(FsWatcher::kind_for_path("/tmp/x") == AlertKind::ConfigFileChanged);
    CHECK(FsWatcher::kind_for_path("/Users/x/Library/LaunchAgents") ==
          AlertKind::StartupFileChanged);
}

TEST_CASE(fs_watcher_default_paths_exclude_browser_local_state) {
    for (const std::string& path : sentinel::default_watch_paths()) {
        CHECK(!path.ends_with("/Local State"));
    }
}
