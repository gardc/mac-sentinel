#include <vector>

#include "core/dns_trust.hpp"
#include "test_framework.hpp"

using sentinel::AlertEvent;
using sentinel::AlertKind;
using sentinel::DnsTrustMonitor;
using sentinel::Store;

TEST_CASE(dns_reads_current_servers) {
    const auto servers = DnsTrustMonitor::read_current_dns();
    CHECK(!servers.empty());
    for (const std::string& server : servers) CHECK(!server.empty());
}

TEST_CASE(trust_store_hash_is_readable) {
    const std::string hash = DnsTrustMonitor::system_keychain_hash();
    CHECK_EQ(hash.size(), static_cast<size_t>(64));
}

TEST_CASE(dns_diff_is_order_insensitive) {
    auto changed = DnsTrustMonitor::check_dns_diff({"10.2.0.1"}, {"1.1.1.1"});
    CHECK(changed.has_value());
    CHECK(changed->kind == AlertKind::DnsChanged);
    CHECK(changed->summary.find("10.2.0.1") != std::string::npos);

    CHECK(!DnsTrustMonitor::check_dns_diff({"1.1.1.1"}, {"1.1.1.1"}).has_value());
    CHECK(!DnsTrustMonitor::check_dns_diff({"1.1.1.1", "9.9.9.9"}, {"9.9.9.9", "1.1.1.1"})
               .has_value());
}

TEST_CASE(dns_monitor_alerts_only_on_change) {
    const std::string dir = tf::make_temp_dir("sentinel-dns");
    Store store(dir + "/dns.db");
    std::vector<AlertEvent> events;
    DnsTrustMonitor monitor(store, [&events](const AlertEvent& event) { events.push_back(event); });

    monitor.poll_now();
    CHECK_EQ(events.size(), static_cast<size_t>(0));
    monitor.poll_now();
    CHECK_EQ(events.size(), static_cast<size_t>(0));

    store.set_meta("dns", "203.0.113.9");
    monitor.poll_now();
    CHECK_EQ(events.size(), static_cast<size_t>(1));
    CHECK(events.front().kind == AlertKind::DnsChanged);

    monitor.poll_now();
    CHECK_EQ(events.size(), static_cast<size_t>(1));
}
