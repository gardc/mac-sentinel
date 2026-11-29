#include "core/codesign.hpp"

#include <CommonCrypto/CommonDigest.h>
#include <Security/Security.h>
#include <sys/stat.h>

#include <cstdio>
#include <vector>

#include "core/cf_raii.hpp"

namespace sentinel {
namespace {

std::string to_std_string(CFStringRef string) {
    if (!string) return {};
    CFIndex length = CFStringGetLength(string);
    CFIndex max_size = CFStringGetMaximumSizeForEncoding(length, kCFStringEncodingUTF8) + 1;
    std::vector<char> buffer(static_cast<size_t>(max_size));
    if (!CFStringGetCString(string, buffer.data(), max_size, kCFStringEncodingUTF8)) {
        return {};
    }
    return std::string(buffer.data());
}

std::string hex_encode(const unsigned char* bytes, size_t length) {
    static const char* digits = "0123456789abcdef";
    std::string out(length * 2, '\0');
    for (size_t i = 0; i < length; ++i) {
        out[i * 2] = digits[bytes[i] >> 4];
        out[i * 2 + 1] = digits[bytes[i] & 0xF];
    }
    return out;
}

}  // namespace

std::string hash_file_sha256(const std::string& path) {
    FILE* file = std::fopen(path.c_str(), "rb");
    if (!file) return {};
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    std::vector<unsigned char> buffer(64 * 1024);
    size_t read = 0;
    while ((read = std::fread(buffer.data(), 1, buffer.size(), file)) > 0) {
        CC_SHA256_Update(&ctx, buffer.data(), static_cast<CC_LONG>(read));
    }
    bool failed = std::ferror(file) != 0;
    std::fclose(file);
    if (failed) return {};
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    return hex_encode(digest, sizeof(digest));
}

BinaryIdentity CodeSignInspector::inspect(const std::string& path) {
    BinaryIdentity identity;
    identity.exe_path = path;
    if (path.empty()) return identity;

    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) return identity;

    std::lock_guard<std::mutex> lock(mutex_);

    auto cached = cache_.find(path);
    if (cached != cache_.end()) {
        const CacheEntry& entry = cached->second;
        if (entry.dev == static_cast<uint64_t>(st.st_dev) &&
            entry.ino == static_cast<uint64_t>(st.st_ino) &&
            entry.mtime_sec == static_cast<int64_t>(st.st_mtimespec.tv_sec) &&
            entry.mtime_nsec == static_cast<int64_t>(st.st_mtimespec.tv_nsec) &&
            entry.size == static_cast<int64_t>(st.st_size)) {
            return entry.identity;
        }
    }

    identity.sha256 = hash_file_sha256(path);

    CFRef<CFURLRef> url(CFURLCreateFromFileSystemRepresentation(
        nullptr, reinterpret_cast<const UInt8*>(path.c_str()), static_cast<CFIndex>(path.size()),
        false));
    if (url) {
        CFRef<SecStaticCodeRef> code;
        if (SecStaticCodeCreateWithPath(url.get(), kSecCSDefaultFlags, code.put()) ==
            errSecSuccess) {
            // BasicValidateOnly verifies the CMS signature locally; it never
            // contacts Apple's notarization servers.
            OSStatus valid =
                SecStaticCodeCheckValidity(code.get(), kSecCSBasicValidateOnly, nullptr);

            CFRef<CFDictionaryRef> info;
            if (SecCodeCopySigningInformation(const_cast<SecCodeRef>(code.get()),
                                              kSecCSSigningInformation, info.put()) ==
                    errSecSuccess &&
                info) {
                uint32_t flags = 0;
                auto number =
                    static_cast<CFNumberRef>(CFDictionaryGetValue(info.get(), kSecCodeInfoFlags));
                if (number) {
                    CFNumberGetValue(number, kCFNumberSInt32Type, &flags);
                }
                bool adhoc = (flags & kSecCodeSignatureAdhoc) != 0;

                CFStringRef identifier =
                    static_cast<CFStringRef>(CFDictionaryGetValue(info.get(), kSecCodeInfoIdentifier));
                CFStringRef team = static_cast<CFStringRef>(
                    CFDictionaryGetValue(info.get(), kSecCodeInfoTeamIdentifier));

                std::string identifier_str = to_std_string(identifier);
                std::string team_str = to_std_string(team);

                identity.is_adhoc_or_unsigned = adhoc || valid != errSecSuccess;
                identity.is_validly_signed = (valid == errSecSuccess) && !adhoc;
                if (identity.is_validly_signed) {
                    identity.signing_id = team_str.empty()
                                              ? "apple:" + identifier_str
                                              : "team:" + team_str + ":" + identifier_str;
                }
            }
        }
    }

    if (cache_.size() >= kMaxEntries) cache_.clear();
    CacheEntry entry;
    entry.dev = static_cast<uint64_t>(st.st_dev);
    entry.ino = static_cast<uint64_t>(st.st_ino);
    entry.mtime_sec = static_cast<int64_t>(st.st_mtimespec.tv_sec);
    entry.mtime_nsec = static_cast<int64_t>(st.st_mtimespec.tv_nsec);
    entry.size = static_cast<int64_t>(st.st_size);
    entry.identity = identity;
    cache_[path] = std::move(entry);
    return identity;
}

}  // namespace sentinel
