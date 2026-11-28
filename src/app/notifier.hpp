#pragma once

#include <string>

namespace sentinel {

// Asks macOS once whether we may post banners (non-blocking, may show a
// standard permission prompt).
void request_notification_permission();

// Posts a banner. No-op when unavailable (unbundled run, permission denied).
// Critical alerts additionally carry the default notification sound.
void notify(const std::string& title, const std::string& body, bool critical = false);

// Plays the local alarm sound (independent of Notification Center, so muted
// banners or Focus do not silence it). Coalesced to at most once per 2 s.
// Must be called on the main thread.
void play_alarm();

}  // namespace sentinel
