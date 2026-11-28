#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cerrno>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "core/canary.hpp"
#include "core/codesign.hpp"
#include "core/store.hpp"
#include "test_framework.hpp"

using sentinel::AlertEvent;
using sentinel::AlertKind;
using sentinel::CanaryMonitor;
using sentinel::CodeSignInspector;
using sentinel::Store;

namespace {

struct Collector {
    std::mutex mutex;
    std::vector<AlertEvent> events;

    void add(const AlertEvent& event) {
        std::lock_guard<std::mutex> lock(mutex);
        events.push_back(event);
    }

    bool wait_for_kind(AlertKind kind, AlertEvent& out, int seconds = 5) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
        while (std::chrono::steady_clock::now() < deadline) {
            {
                std::lock_guard<std::mutex> lock(mutex);
                for (const AlertEvent& event : events) {
                    if (event.kind == kind) {
                        out = event;
                        return true;
                    }
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return false;
    }

    size_t count() {
        std::lock_guard<std::mutex> lock(mutex);
        return events.size();
    }
};

}  // namespace

TEST_CASE(canary_reports_reader_of_ssh_fifo) {
    const std::string dir = tf::make_temp_dir("sentinel-canary");
    const std::string fifo = dir + "/id_ed25519_canary";
    Store store(dir + "/c.db");
    CodeSignInspector inspector;
    Collector collector;

    dispatch_queue_t queue = dispatch_queue_create("local.sentinel.test.canary", DISPATCH_QUEUE_SERIAL);
    CanaryMonitor monitor(inspector, [&collector](const AlertEvent& event) { collector.add(event); });
    CHECK(monitor.start(fifo, queue));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    const pid_t child = ::fork();
    CHECK(child >= 0);
    if (child == 0) {
        const int rfd = ::open(fifo.c_str(), O_RDONLY);
        if (rfd >= 0) {
            char byte = 0;
            (void)::read(rfd, &byte, 1);
            ::close(rfd);
        }
        ::_exit(0);
    }

    AlertEvent event;
    CHECK(collector.wait_for_kind(AlertKind::CanaryTriggered, event));
    CHECK_EQ(event.pid, child);
    CHECK(!event.title.empty());
    CHECK(event.details.find("pid:") != std::string::npos);

    // the monitor closed its writer, so the child sees EOF and exits
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    bool reaped = false;
    while (std::chrono::steady_clock::now() < deadline) {
        int status = 0;
        const pid_t done = ::waitpid(child, &status, WNOHANG);
        if (done == child || (done < 0 && errno == ECHILD)) {
            reaped = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (!reaped) {
        ::kill(child, SIGKILL);
        ::waitpid(child, nullptr, 0);
    }

    monitor.stop();
    dispatch_release(queue);
}

TEST_CASE(canary_never_replaces_a_regular_file) {
    const std::string dir = tf::make_temp_dir("sentinel-canary-file");
    const std::string path = dir + "/id_ed25519_canary";
    tf::write_file(path, "real key material\n");

    Store store(dir + "/c.db");
    CodeSignInspector inspector;
    CanaryMonitor monitor(inspector, [](const AlertEvent&) {});
    dispatch_queue_t queue = dispatch_queue_create("local.sentinel.test.canaryfile",
                                                   DISPATCH_QUEUE_SERIAL);
    CHECK(!monitor.start(path, queue));

    struct stat st {};
    CHECK(::lstat(path.c_str(), &st) == 0);
    CHECK(S_ISREG(st.st_mode));
    CHECK_EQ(tf::read_file(path), std::string("real key material\n"));

    monitor.stop();
    dispatch_release(queue);
}

TEST_CASE(canary_is_quiet_and_stops_when_no_reader) {
    const std::string dir = tf::make_temp_dir("sentinel-canary-quiet");
    const std::string fifo = dir + "/canary";
    Store store(dir + "/c.db");
    CodeSignInspector inspector;
    Collector collector;

    dispatch_queue_t queue = dispatch_queue_create("local.sentinel.test.canaryquiet",
                                                   DISPATCH_QUEUE_SERIAL);
    CanaryMonitor monitor(inspector, [&collector](const AlertEvent& event) { collector.add(event); });
    CHECK(monitor.start(fifo, queue));
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    CHECK_EQ(collector.count(), static_cast<size_t>(0));

    const auto start = std::chrono::steady_clock::now();
    monitor.stop();
    const auto waited = std::chrono::steady_clock::now() - start;
    CHECK(waited < std::chrono::seconds(1));

    dispatch_release(queue);
}

TEST_CASE(is_critical_alert_classification) {
    AlertEvent event;
    event.kind = AlertKind::CanaryTriggered;
    CHECK(sentinel::is_critical_alert(event));
    event.kind = AlertKind::TrustStoreChanged;
    CHECK(sentinel::is_critical_alert(event));
    event.kind = AlertKind::StartupFileChanged;
    CHECK(sentinel::is_critical_alert(event));
    event.kind = AlertKind::ConfigFileChanged;
    event.details = "path: /Users/x/.ssh/config\nchange: modified\n";
    CHECK(sentinel::is_critical_alert(event));
    event.details = "path: /Users/x/.ssh\nchange: modified\n";
    CHECK(sentinel::is_critical_alert(event));
    event.details = "path: /Users/x/.zshrc\nchange: modified\n";
    CHECK(!sentinel::is_critical_alert(event));
    event.kind = AlertKind::NetOutgoing;
    event.details = "/Users/x/.ssh/key";
    CHECK(!sentinel::is_critical_alert(event));
}
