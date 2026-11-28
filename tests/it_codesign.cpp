#include <cstdio>

#include "core/codesign.hpp"
#include "test_framework.hpp"

using sentinel::CodeSignInspector;

TEST_CASE(codesign_apple_binary_is_signed) {
    CodeSignInspector inspector;
    const auto identity = inspector.inspect("/bin/ls");
    CHECK_EQ(identity.exe_path, std::string("/bin/ls"));
    CHECK_EQ(identity.sha256.size(), static_cast<size_t>(64));
    CHECK(identity.is_validly_signed);
    CHECK(!identity.is_adhoc_or_unsigned);
    CHECK_EQ(identity.canonical_key().rfind("apple:", 0), static_cast<size_t>(0));
    CHECK(identity.canonical_key().find("com.apple") != std::string::npos);
}

TEST_CASE(codesign_cache_is_stable) {
    CodeSignInspector inspector;
    const auto first = inspector.inspect("/bin/sh");
    for (int i = 0; i < 50; ++i) {
        const auto again = inspector.inspect("/bin/sh");
        CHECK_EQ(again.canonical_key(), first.canonical_key());
        CHECK_EQ(again.sha256, first.sha256);
    }
}

TEST_CASE(codesign_unsigned_blob_is_hashed) {
    const std::string dir = tf::make_temp_dir("sentinel-cs");
    const std::string path = dir + "/blob.bin";

    std::string payload;
    payload.resize(4096);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<char>((i * 37) % 251);

    tf::write_file(path, payload);

    CodeSignInspector inspector;
    const auto identity = inspector.inspect(path);
    CHECK(!identity.is_validly_signed);
    CHECK(identity.is_adhoc_or_unsigned);
    CHECK_EQ(identity.sha256.size(), static_cast<size_t>(64));
    CHECK_EQ(identity.canonical_key().rfind("sha256:", 0), static_cast<size_t>(0));
    CHECK_EQ(identity.canonical_key().size(), static_cast<size_t>(71));

    tf::write_file(path, payload + "x");
    const auto changed = inspector.inspect(path);
    CHECK(changed.sha256 != identity.sha256);
}

TEST_CASE(hash_matches_known_value) {
    const std::string dir = tf::make_temp_dir("sentinel-hash");
    const std::string path = dir + "/abc.txt";
    tf::write_file(path, "abc");
    CHECK_EQ(sentinel::hash_file_sha256(path),
             std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK(sentinel::hash_file_sha256(dir + "/does-not-exist").empty());
}
