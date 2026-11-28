# MacSentinel

Observe-only tripwire for macOS. It reports new outgoing connections, new
listening ports, login-item and shell-config changes, DNS changes and system
trust-store changes. It never kills, freezes or blocks anything: no root, no
kernel extension, no Apple-granted entitlements, no third-party libraries.
C++20 core in `src/core` (libproc, FSEvents, Security, SystemConfiguration,
system SQLite), roughly 450 lines of Objective-C++ AppKit in `src/app`.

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
`open` starts it as a menu-bar app; the icon is 🛡.

First launch seeds a baseline — running binaries and sockets, current file
hashes, DNS servers, keychain hash — then sets `baseline_done` and stays quiet.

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
- No packet filtering and no pre-exec blocking. That needs EndpointSecurity /
  NetworkExtension entitlements or disabled SIP.

## License

MIT. See [LICENSE](LICENSE).
