#pragma once

#include <mutex>
#include <string>
#include <unordered_map>

#include "core/types.hpp"

namespace sentinel {

std::string hash_file_sha256(const std::string& path);

// Inspects a binary's code signature + content hash, with a stat-keyed cache so
// re-scanning the same process costs no syscalls beyond stat().
class CodeSignInspector {
public:
    BinaryIdentity inspect(const std::string& path);

private:
    struct CacheEntry {
        uint64_t dev = 0;
        uint64_t ino = 0;
        int64_t mtime_sec = 0;
        int64_t mtime_nsec = 0;
        int64_t size = 0;
        BinaryIdentity identity;
    };
    // inspect() runs on the canary thread and the engine queue.
    std::mutex mutex_;
    std::unordered_map<std::string, CacheEntry> cache_;
    static constexpr size_t kMaxEntries = 512;
};

}  // namespace sentinel
