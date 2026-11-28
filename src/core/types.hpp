#pragma once

#include <cstdint>
#include <string>

namespace sentinel {

enum class AlertKind : int {
    NetOutgoing = 0,
    NetListen = 1,
    StartupFileChanged = 2,
    ConfigFileChanged = 3,
    DnsChanged = 4,
    TrustStoreChanged = 5,
    CanaryTriggered = 6,
};

inline const char* alert_kind_name(AlertKind kind) {
    switch (kind) {
        case AlertKind::NetOutgoing: return "net_out";
        case AlertKind::NetListen: return "net_listen";
        case AlertKind::StartupFileChanged: return "startup_file";
        case AlertKind::ConfigFileChanged: return "config_file";
        case AlertKind::DnsChanged: return "dns";
        case AlertKind::TrustStoreChanged: return "trust_store";
        case AlertKind::CanaryTriggered: return "canary";
    }
    return "unknown";
}

struct BinaryIdentity {
    std::string exe_path;
    std::string signing_id;  // "apple:com.apple.ls" / "team:TEAMID:bundle.id" / ""
    std::string sha256;      // 64 hex chars, "" when hashing failed
    bool is_validly_signed = false;
    bool is_adhoc_or_unsigned = true;

    // Identity used for de-duplication: stable across app updates for properly
    // signed code, content-exact for everything else.
    std::string canonical_key() const {
        if (is_validly_signed && !is_adhoc_or_unsigned && !signing_id.empty()) {
            return signing_id;
        }
        return "sha256:" + sha256;
    }
};

struct AlertEvent {
    int64_t timestamp_unix = 0;
    AlertKind kind = AlertKind::NetOutgoing;
    int32_t pid = 0;
    int32_t ppid = 0;
    std::string title;
    std::string summary;
    std::string details;
};

// Alerts that should be surfaced urgently. Derived, never stored.
inline bool is_critical_alert(const AlertEvent& event) {
    switch (event.kind) {
        case AlertKind::CanaryTriggered:
        case AlertKind::TrustStoreChanged:
        case AlertKind::StartupFileChanged:
            return true;
        case AlertKind::ConfigFileChanged:
            return event.details.find("/.ssh/") != std::string::npos ||
                   event.details.find("/.ssh\n") != std::string::npos;
        default:
            return false;
    }
}

}  // namespace sentinel
