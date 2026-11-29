# MacSentinel

Observe-only tripwire and system overview for macOS. It reports new outgoing
connections, new listening ports, login-item and shell-config changes, DNS
changes and system trust-store changes, and shows what is running, talking and
persisting on your Mac right now. It never kills, freezes or blocks anything:
no root, no kernel extension, no Apple-granted entitlements, no third-party
libraries. C++20 core in `src/core` (libproc, FSEvents, Security,
SystemConfiguration, system SQLite), Objective-C++ AppKit in `src/app`.

![MacSentinel dashboard: overview, security posture and recent activity](docs/dashboard-overview.png)

## Requirements

- macOS 13 or newer
- Xcode Command Line Tools (`codesign`, libproc headers)
- CMake 3.25 or newer

## Build & run

```sh
cmake -B build-rel -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build-rel -j
open build-rel/MacSentinel.app
```

The bundle is ad-hoc signed in a post-build step (`codesign --force --sign -`).
`open` brings up the dashboard; the 🛡 icon stays in the menu bar when the
window is closed. Re-opening the app (Finder, Spotlight, Dock) reopens the
dashboard.

First launch seeds a baseline — running binaries and sockets, current file
hashes, DNS servers, keychain hash — then sets `baseline_done` and stays quiet.

## Dashboard

Five views, driven by the same data the tripwires already collect. Everything
is inspect-only: reveal in Finder, copy SHA-256/details, acknowledge. No
process is ever signalled.

| View | Answers | Contents |
| --- | --- | --- |
| Overview | "Is anything wrong?" | Status banner + Acknowledge, live cards (connections/apps/listeners, unsigned processes, startup items, alerts/24h), Mac security posture (SIP, Gatekeeper, FileVault, firewall + stealth, DNS, canary), recent activity, reset & re-baseline |
| Network | "What is talking or listening?" | Live sockets grouped by app, trust badge (Apple / Signed / Unsigned), direction, `ip:port` both ends, protocol, pid. Filters: All / Outgoing / Listening / Unsigned Only |
| Processes | "What code is running?" | User-visible processes with parent, open connections, listeners and executable path. Defaults to Unsigned / Ad-hoc |
| Startup & Files | "What survives a reboot?" | LaunchAgents/Daemons plus guarded configs, parsed plist `Label`/`Program(Arguments)`, target-binary signature, baseline status (Matched / Modified / Missing target) |
| Timeline | "What changed?" | The pruned alert history with severity, category, title, summary. Filters: All / Critical / Network / Files & Startup / DNS & Trust |

The menu bar shows a live summary, the five most recent events (click to jump
to the timeline) and acknowledgements. Critical alerts keep their floating
panel and alarm.

`Acknowledge` stores `last_ack_event_id`; unread state is derived from it, so
there is no second copy of that fact.

## What it watches

| Sensor | Mechanism | Fires on |
| --- | --- | --- |
| Network | `libproc` socket enumeration every 2 s | New signed binary on the network (keyed by TeamID/SigningID, one alert per binary); new `ip:port` for an unsigned/ad-hoc binary (keyed by SHA-256 + `ip:port`); new listening port (keyed by binary + port) |
| Filesystem | FSEvents with SHA-256 baselines, seeded on first run | Create, modify or remove of launch items, shell rc files, `~/.ssh`, `~/.gitconfig`, `~/.config/opencode/opencode.json`, `~/.claude.json`, `~/.claude/settings.json`, `/etc/hosts`, Brave `Extensions` |
| SSH read canary | 0600 FIFO `~/.ssh/id_ed25519_canary`; a writer `open()` blocks until a reader appears | Any process that opens the FIFO for reading; pid, ppid, binary and signature are resolved via `libproc`. Disable with `SENTINEL_DISABLE_CANARY=1` |
| DNS + trust | `SystemConfiguration` notification for `State:/Network/Global/DNS`; SHA-256 of `System.keychain` | DNS server list changes; keychain content hash changes |

Launch items means `~/Library/LaunchAgents`, `/Library/LaunchAgents` and
`/Library/LaunchDaemons`; only paths that exist at startup are watched.
Seeding hashes regular files up to 16 MB and skips `.DS_Store`.

The canary is a tripwire, not a lock. A writer stays blocked on the FIFO, and a
reader is sampled by pid (10 tries, 2 ms apart). It sleeps 250 ms between cycles
and on stop unlinks the FIFO only if it created it in temp — never `~/.ssh`.

## Alert tiers

Quiet alerts post a notification banner and set the menu icon to 🛡•. Critical
alerts also play an alarm and open a floating 560x320 panel, with 🛡⚠ in the
menu bar. `is_critical_alert` in `src/core/types.hpp` marks canary reads,
launch-item changes, `System.keychain` changes and config-file changes whose
path contains `/.ssh/` as critical. Everything else is quiet.

## State

SQLite at `~/Library/Application Support/MacSentinel/sentinel.db`, WAL mode.
Event history is pruned to the last 1000 rows.

Reset the baseline — the next launch re-seeds silently:

```sh
rm -rf "$HOME/Library/Application Support/MacSentinel"
```

Or use **Reset & Re-baseline…** in the dashboard, which silently re-seeds
connections, file hashes, DNS and trust state and keeps the alert history.

Query it while running (`kind` is 0 `net_out`, 1 `net_listen`, 2
`startup_file`, 3 `config_file`, 4 `dns`, 5 `trust_store`, 6 `canary`):

```sh
DB="$HOME/Library/Application Support/MacSentinel/sentinel.db"
sqlite3 -header -column "$DB" \
  "SELECT datetime(ts,'unixepoch','localtime') AS time, title FROM events ORDER BY id DESC LIMIT 20;"
sqlite3 -header -column "$DB" \
  "SELECT kind, count(*) AS n FROM events GROUP BY kind ORDER BY n DESC;"
```

## Notifications

Ad-hoc signed bundles may not get notification permission on their own. If
banners never appear, enable MacSentinel manually under System Settings >
Notifications. The critical panel and alarm work regardless of that or Focus.

## Test

```sh
ctest --test-dir build-rel --output-on-failure

# memory / UB gate
cmake -B build-asan -DCMAKE_BUILD_TYPE=Debug -DSENTINEL_SANITIZE=ON
cmake --build build-asan -j && ./build-asan/sentinel_tests
MallocStackLogging=1 /usr/bin/leaks --atExit -- ./build-rel/sentinel_leak_harness

# GUI smoke check: renders every tab headlessly, prints row counts, exits.
# Add SENTINEL_SMOKE_SHOTS=<dir> to also write one PNG per tab; set
# SENTINEL_SMOKE_APPEARANCE=light|dark to pin the appearance.
SENTINEL_DISABLE_CANARY=1 SENTINEL_SMOKE_TEST=1 \
  ./build-rel/MacSentinel.app/Contents/MacOS/MacSentinel
```

## Limits

- User session only. Other users' processes are invisible.
- Network sampling is a 2 s poll; shorter-lived connections can be missed.
- Homebrew binaries are ad-hoc signed and reported as unsigned, keyed by
  content hash.
- The canary only catches processes that actually open files in `~/.ssh`. A
  reader that only `stat()`s, or refuses non-regular files, is not caught. It
  tells you after the read.
- Readers owned by a different uid cannot be attributed via `libproc`
  (`proc_pidfdinfo` permission).
- Posture is best-effort and read-only: values can be `Unknown` when a plist is
  missing, and nothing is ever changed or prompted for.
- No packet filtering and no pre-exec blocking. That needs EndpointSecurity /
  NetworkExtension entitlements or disabled SIP.

## License

MIT. See [LICENSE](LICENSE).
