#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "core/net_monitor.hpp"
#include "test_framework.hpp"

using sentinel::AlertEvent;
using sentinel::AlertKind;
using sentinel::CodeSignInspector;
using sentinel::NetMonitor;
using sentinel::Store;

namespace {

bool has_event(const std::vector<AlertEvent>& events, AlertKind kind, const std::string& needle) {
    for (const AlertEvent& event : events) {
        if (event.kind == kind && event.summary.find(needle) != std::string::npos) return true;
    }
    return false;
}

}  // namespace

TEST_CASE(net_monitor_detects_listen_and_connect) {
    const std::string dir = tf::make_temp_dir("sentinel-net");
    Store store(dir + "/net.db");
    CodeSignInspector inspector;
    NetMonitor monitor(store, inspector);

    std::vector<AlertEvent> events;
    auto emit = [&events](const AlertEvent& event) { events.push_back(event); };

    monitor.scan_pid(getpid(), true, emit);
    CHECK_EQ(events.size(), static_cast<size_t>(0));

    const int server = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(server >= 0);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    CHECK(::bind(server, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
    CHECK(::listen(server, 4) == 0);

    socklen_t length = sizeof(address);
    CHECK(::getsockname(server, reinterpret_cast<sockaddr*>(&address), &length) == 0);
    const auto port = ntohs(address.sin_port);
    CHECK(port != 0);

    monitor.scan_pid(getpid(), false, emit);
    CHECK(has_event(events, AlertKind::NetListen, ":" + std::to_string(port)));

    const int client = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(client >= 0);
    sockaddr_in server_address {};
    server_address.sin_family = AF_INET;
    server_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    server_address.sin_port = htons(port);
    CHECK(::connect(client, reinterpret_cast<sockaddr*>(&server_address), sizeof(server_address)) ==
          0);

    events.clear();
    monitor.scan_pid(getpid(), false, emit);
    CHECK(has_event(events, AlertKind::NetOutgoing,
                    "127.0.0.1:" + std::to_string(port)));

    const size_t after_first = events.size();
    CHECK(after_first > 0);

    monitor.scan_pid(getpid(), false, emit);
    CHECK_EQ(events.size(), after_first);

    ::close(client);
    ::close(server);
}

TEST_CASE(net_monitor_lists_own_sockets) {
    const std::string dir = tf::make_temp_dir("sentinel-endpoints");
    Store store(dir + "/endpoints.db");
    CodeSignInspector inspector;
    NetMonitor monitor(store, inspector);

    const int server = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(server >= 0);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    CHECK(::bind(server, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
    CHECK(::listen(server, 1) == 0);

    socklen_t length = sizeof(address);
    CHECK(::getsockname(server, reinterpret_cast<sockaddr*>(&address), &length) == 0);
    const auto port = ntohs(address.sin_port);

    bool found = false;
    for (const auto& endpoint : monitor.endpoints_for_pid(getpid())) {
        if (endpoint.listening && endpoint.local_port == port) found = true;
        CHECK(endpoint.pid == getpid());
    }
    CHECK(found);

    ::close(server);
}

TEST_CASE(net_monitor_identities_are_stable_keys) {
    const std::string dir = tf::make_temp_dir("sentinel-ident");
    Store store(dir + "/ident.db");
    CodeSignInspector inspector;
    NetMonitor monitor(store, inspector);

    monitor.scan_pid(getpid(), true, [](const AlertEvent&) {});
    std::vector<AlertEvent> events;
    monitor.scan_pid(getpid(), false, [&events](const AlertEvent& e) { events.push_back(e); });
    CHECK(events.empty());
}

TEST_CASE(net_monitor_publishes_live_snapshot) {
    const std::string dir = tf::make_temp_dir("sentinel-snapshot");
    Store store(dir + "/snapshot.db");
    CodeSignInspector inspector;
    NetMonitor monitor(store, inspector);
    CHECK(monitor.latest_snapshot() == nullptr);

    const int server = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(server >= 0);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    CHECK(::bind(server, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
    CHECK(::listen(server, 1) == 0);
    socklen_t length = sizeof(address);
    CHECK(::getsockname(server, reinterpret_cast<sockaddr*>(&address), &length) == 0);
    const auto port = ntohs(address.sin_port);

    monitor.scan_once(false, [](const AlertEvent&) {});
    auto snapshot = monitor.latest_snapshot();
    CHECK(snapshot != nullptr);
    CHECK(snapshot->captured_unix > 0);

    bool found_process = false;
    for (const auto& process : snapshot->processes) {
        if (process.pid != getpid()) continue;
        found_process = true;
        CHECK(process.listening_ports >= 1);
        CHECK(!process.identity.exe_path.empty());
    }
    CHECK(found_process);

    bool found_socket = false;
    for (const auto& socket : snapshot->sockets) {
        CHECK(!socket.identity.exe_path.empty());
        if (socket.endpoint.pid == getpid() && socket.endpoint.local_port == port) {
            found_socket = true;
        }
    }
    CHECK(found_socket);

    ::close(server);
}
