#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "core/codesign.hpp"
#include "core/store.hpp"
#include "core/types.hpp"

namespace sentinel {

enum class GuardStatus {
    BaselineMatched = 0,
    Modified = 1,
    Untracked = 2,
    MissingTarget = 3,
};

inline const char* guard_status_name(GuardStatus status) {
    switch (status) {
        case GuardStatus::BaselineMatched: return "Matched";
        case GuardStatus::Modified: return "Modified";
        case GuardStatus::Untracked: return "Untracked";
        case GuardStatus::MissingTarget: return "Missing target";
    }
    return "Unknown";
}

// One launch item or guarded config file, with the signature of whatever it
// launchd would actually run.
struct GuardedItem {
    std::string path;
    std::string name;       // filename
    std::string category;   // LaunchAgent / LaunchDaemon / Shell / SSH / ...
    std::string label;      // plist Label, when present
    std::string target_exe; // Program or ProgramArguments[0], when present
    bool run_at_load = false;
    bool keep_alive = false;
    BinaryIdentity target;
    std::string sha256;
    GuardStatus status = GuardStatus::Untracked;
    AlertKind kind = AlertKind::ConfigFileChanged;
};

// Walks the watched paths (same list FSEvents guards) and parses any plists.
std::vector<GuardedItem> collect_guarded_items(Store& store, CodeSignInspector& inspector);

// Test seam: same walk over explicit paths.
std::vector<GuardedItem> collect_guarded_items(Store& store, CodeSignInspector& inspector,
                                               const std::vector<std::string>& paths);

}  // namespace sentinel
