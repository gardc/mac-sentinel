#include "core/dns_trust.hpp"

#include <SystemConfiguration/SystemConfiguration.h>

#include <algorithm>
#include <chrono>

#include "core/cf_raii.hpp"
#include "core/codesign.hpp"

namespace sentinel {
namespace {

constexpr const char* kSystemKeychain = "/Library/Keychains/System.keychain";

int64_t now_unix() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string join(const std::vector<std::string>& values) {
    std::string out;
    for (size_t i = 0; i < values.size(); ++i) {
        if (i) out += ", ";
        out += values[i];
    }
    return out;
}

std::string to_std_string(CFStringRef string) {
    if (!string) return {};
    char buffer[512] = {0};
    if (!CFStringGetCString(string, buffer, sizeof(buffer), kCFStringEncodingUTF8)) return {};
    return buffer;
}

}  // namespace

std::vector<std::string> DnsTrustMonitor::read_current_dns() {
    std::vector<std::string> servers;
    CFRef<SCDynamicStoreRef> store(
        SCDynamicStoreCreate(nullptr, CFSTR("sentinel-dns-read"), nullptr, nullptr));
    if (!store) return servers;

    CFRef<CFPropertyListRef> value(SCDynamicStoreCopyValue(store.get(), CFSTR("State:/Network/Global/DNS")));
    if (!value || CFGetTypeID(value.get()) != CFDictionaryGetTypeID()) return servers;

    auto dictionary = static_cast<CFDictionaryRef>(value.get());
    auto addresses =
        static_cast<CFArrayRef>(CFDictionaryGetValue(dictionary, CFSTR("ServerAddresses")));
    if (!addresses || CFGetTypeID(addresses) != CFArrayGetTypeID()) return servers;

    const CFIndex count = CFArrayGetCount(addresses);
    for (CFIndex i = 0; i < count; ++i) {
        auto item = static_cast<CFStringRef>(CFArrayGetValueAtIndex(addresses, i));
        if (!item || CFGetTypeID(item) != CFStringGetTypeID()) continue;
        std::string text = to_std_string(item);
        if (!text.empty()) servers.push_back(text);
    }
    std::sort(servers.begin(), servers.end());
    return servers;
}

std::string DnsTrustMonitor::system_keychain_hash() {
    return hash_file_sha256(kSystemKeychain);
}

std::optional<AlertEvent> DnsTrustMonitor::check_dns_diff(const std::vector<std::string>& before,
                                                          const std::vector<std::string>& after) {
    std::vector<std::string> a = before;
    std::vector<std::string> b = after;
    std::sort(a.begin(), a.end());
    std::sort(b.begin(), b.end());
    if (a == b) return std::nullopt;

    AlertEvent event;
    event.timestamp_unix = now_unix();
    event.kind = AlertKind::DnsChanged;
    event.title = "DNS servers changed";
    event.summary = (a.empty() ? "none" : join(a)) + " -> " + (b.empty() ? "none" : join(b));
    event.details = "previous: " + (a.empty() ? "none" : join(a)) + "\ncurrent: " +
                    (b.empty() ? "none" : join(b));
    return event;
}

DnsTrustMonitor::DnsTrustMonitor(Store& store, Callback callback)
    : store_(store), callback_(std::move(callback)) {}

DnsTrustMonitor::~DnsTrustMonitor() {
    stop();
}

namespace {
void dns_store_changed(SCDynamicStoreRef, CFArrayRef, void* info) {
    static_cast<DnsTrustMonitor*>(info)->poll_now();
}
}  // namespace

bool DnsTrustMonitor::start(dispatch_queue_t queue) {
    stop();
    SCDynamicStoreContext context {};
    context.info = this;
    store_ref_ = SCDynamicStoreCreate(nullptr, CFSTR("sentinel-dns-watch"), dns_store_changed, &context);
    if (!store_ref_) return false;

    CFRef<CFMutableArrayRef> keys(CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks));
    CFArrayAppendValue(keys.get(), CFSTR("State:/Network/Global/DNS"));
    CFArrayAppendValue(keys.get(), CFSTR("State:/Network/Global/IPv4"));
    if (!SCDynamicStoreSetNotificationKeys(static_cast<SCDynamicStoreRef>(store_ref_), keys.get(),
                                           nullptr)) {
        stop();
        return false;
    }
    SCDynamicStoreSetDispatchQueue(static_cast<SCDynamicStoreRef>(store_ref_), queue);
    poll_now();
    return true;
}

void DnsTrustMonitor::stop() {
    if (!store_ref_) return;
    auto store = static_cast<SCDynamicStoreRef>(store_ref_);
    SCDynamicStoreSetDispatchQueue(store, nullptr);
    CFRelease(store);
    store_ref_ = nullptr;
}

void DnsTrustMonitor::poll_now() {
    const std::vector<std::string> current = read_current_dns();
    const std::string baseline = store_.get_meta("dns");
    if (baseline.empty()) {
        store_.set_meta("dns", join(current));
    } else if (baseline != join(current)) {
        std::vector<std::string> before;
        std::string token;
        for (char c : baseline) {
            if (c == ',') {
                if (!token.empty()) before.push_back(token);
                token.clear();
            } else if (c != ' ') {
                token += c;
            }
        }
        if (!token.empty()) before.push_back(token);

        if (auto event = check_dns_diff(before, current)) {
            store_.set_meta("dns", join(current));
            callback_(*event);
        }
    }

    const std::string keychain = system_keychain_hash();
    if (keychain.empty()) return;
    const std::string previous = store_.get_meta("trust:system.keychain");
    if (previous.empty()) {
        store_.set_meta("trust:system.keychain", keychain);
    } else if (previous != keychain) {
        store_.set_meta("trust:system.keychain", keychain);
        AlertEvent event;
        event.timestamp_unix = now_unix();
        event.kind = AlertKind::TrustStoreChanged;
        event.title = "System keychain changed";
        event.summary = "Certificates may have been added or removed";
        event.details = "path: " + std::string(kSystemKeychain) + "\nprevious sha256: " + previous +
                        "\ncurrent sha256: " + keychain;
        callback_(event);
    }
}

}  // namespace sentinel
