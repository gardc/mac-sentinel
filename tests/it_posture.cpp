#include "core/posture.hpp"
#include "test_framework.hpp"

using sentinel::collect_posture;
using sentinel::PostureSnapshot;
using sentinel::TriState;

namespace {

bool valid_state(TriState state) {
    return state == TriState::Enabled || state == TriState::Disabled ||
           state == TriState::Unknown;
}

}  // namespace

TEST_CASE(posture_reports_rootless_readonly_state) {
    const PostureSnapshot snapshot = collect_posture(true, true);
    CHECK(snapshot.checked_unix > 0);
    CHECK(snapshot.canary_active);
    CHECK(snapshot.baseline_ready);
    CHECK(valid_state(snapshot.sip));
    CHECK(valid_state(snapshot.gatekeeper));
    CHECK(valid_state(snapshot.filevault));
    CHECK(valid_state(snapshot.firewall));
    // DNS may legitimately be empty (offline); reading it must not crash.
    for (const std::string& server : snapshot.dns_servers) CHECK(!server.empty());
}
