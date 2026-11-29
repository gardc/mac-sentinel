// Exercises every sensor repeatedly so `/usr/bin/leaks --atExit` can prove the
// process exits with zero leaked allocations.
#include <dispatch/dispatch.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <string>
#include <thread>

#include "core/canary.hpp"
#include "core/codesign.hpp"
#include "core/dns_trust.hpp"
#include "core/engine.hpp"
#include "core/fs_watcher.hpp"
#include "core/net_monitor.hpp"
#include "core/persistence.hpp"
#include "core/posture.hpp"
#include "core/store.hpp"
#include "test_framework.hpp"

namespace {

void noop(const sentinel::AlertEvent&) {}

}  // namespace

int main() {
    // never let the harness arm a tripwire inside the real ~/.ssh
    ::setenv("SENTINEL_DISABLE_CANARY", "1", 1);
    const std::string dir = tf::make_temp_dir("sentinel-leak");
    tf::write_file(dir + "/watched.txt", "hello");
    const auto stop = [](const sentinel::AlertEvent&) {};

    {
        sentinel::Store store(dir + "/leak.db");
        sentinel::CodeSignInspector inspector;
        sentinel::NetMonitor net(store, inspector);
        sentinel::FsWatcher watcher(store, stop);

        for (int i = 0; i < 100; ++i) {
            inspector.inspect("/bin/ls");
            inspector.inspect("/bin/sh");
            inspector.inspect(dir + "/watched.txt");
            net.endpoints_for_pid(getpid());
            net.scan_pid(getpid(), false, noop);
            watcher.check_path(dir + "/watched.txt");

            sentinel::AlertEvent event;
            event.kind = sentinel::AlertKind::NetOutgoing;
            event.title = "leak harness";
            event.summary = "iteration " + std::to_string(i);
            event.details = "details";
            store.record_event(event);
            store.mark_seen("leak", std::to_string(i % 7));
            store.has_seen("leak", std::to_string(i % 7));
            store.recent_events(5);

            sentinel::DnsTrustMonitor::read_current_dns();
            sentinel::DnsTrustMonitor::system_keychain_hash();
            sentinel::collect_guarded_items(store, inspector, {dir});
            sentinel::collect_posture(false, true);
        }

        dispatch_queue_t queue = dispatch_queue_create("local.sentinel.leak", DISPATCH_QUEUE_SERIAL);
        for (int i = 0; i < 20; ++i) {
            sentinel::FsWatcher cycle(store, stop);
            cycle.start({dir}, queue);
            cycle.stop();
        }
        for (int i = 0; i < 20; ++i) {
            sentinel::DnsTrustMonitor monitor(store, stop);
            monitor.start(queue);
            monitor.stop();
        }
        for (int i = 0; i < 20; ++i) {
            sentinel::CanaryMonitor monitor(inspector, stop);
            monitor.start(dir + "/leak-canary", queue);
            monitor.stop();
        }
        dispatch_release(queue);
    }

    {
        sentinel::Engine engine(dir + "/engine.db");
        engine.start([](const sentinel::AlertEvent&) {});
        std::this_thread::sleep_for(std::chrono::milliseconds(2500));
        engine.stop();
        if (!engine.live_snapshot()) {
            std::fprintf(stderr, "leak harness: no live snapshot\n");
            return 1;
        }
    }

    std::fprintf(stdout, "leak harness done\n");
    return 0;
}
