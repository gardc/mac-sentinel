#pragma once

#include <cstdint>
#include <string>
#include <vector>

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
    int64_t id = 0;  // set when read back from the store
    int64_t timestamp_unix = 0;
    AlertKind kind = AlertKind::NetOutgoing;
    int32_t pid = 0;
    int32_t ppid = 0;
    std::string title;
    std::string summary;
    std::string details;
};

struct SocketEndpoint {
    int32_t pid = 0;
    std::string exe_path;
    std::string local_ip;
    std::string remote_ip;
    uint16_t local_port = 0;
    uint16_t remote_port = 0;
    bool listening = false;
    bool tcp = true;
};

// One live process observed by the network sweep.
struct RunningProcess {
    int32_t pid = 0;
    int32_t ppid = 0;
    std::string parent_name;
    BinaryIdentity identity;
    int open_connections = 0;
    int listening_ports = 0;
};

// One live socket plus the process that owns it.
struct ActiveSocket {
    SocketEndpoint endpoint;
    int32_t ppid = 0;
    BinaryIdentity identity;
};

// Immutable view of "what is running and talking right now", rebuilt by the
// existing 2 s sweep. Deriving the dashboard from this keeps sensors untouched.
struct LiveSnapshot {
    int64_t captured_unix = 0;
    std::vector<RunningProcess> processes;
    std::vector<ActiveSocket> sockets;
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
