#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace sentinel {

enum class TriState { Unknown = 0, Enabled = 1, Disabled = 2 };

inline const char* tri_state_name(TriState state) {
    switch (state) {
        case TriState::Enabled: return "On";
        case TriState::Disabled: return "Off";
        case TriState::Unknown: return "Unknown";
    }
    return "Unknown";
}

// Rootless, read-only view of the Mac's security switches.
struct PostureSnapshot {
    int64_t checked_unix = 0;
    TriState sip = TriState::Unknown;
    TriState gatekeeper = TriState::Unknown;
    TriState filevault = TriState::Unknown;
    TriState firewall = TriState::Unknown;
    bool firewall_stealth = false;
    std::vector<std::string> dns_servers;
    bool canary_active = false;
    bool baseline_ready = false;
};

// Never prompts and never mutates: reads plists, CFURL volume properties and
// dlsym()s csr_check. Unknown is an acceptable answer.
PostureSnapshot collect_posture(bool canary_active, bool baseline_ready);

}  // namespace sentinel
