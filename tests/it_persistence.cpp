#include <CoreFoundation/CoreFoundation.h>
#include <sys/stat.h>

#include <filesystem>
#include <string>

#include "core/codesign.hpp"
#include "core/persistence.hpp"
#include "core/store.hpp"
#include "test_framework.hpp"

using sentinel::collect_guarded_items;
using sentinel::CodeSignInspector;
using sentinel::GuardStatus;
using sentinel::GuardedItem;
using sentinel::Store;

namespace {

const char* kPlist =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
    "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\"><dict>\n"
    "  <key>Label</key><string>com.test.agent</string>\n"
    "  <key>ProgramArguments</key><array><string>/bin/ls</string></array>\n"
    "  <key>RunAtLoad</key><true/>\n"
    "  <key>KeepAlive</key><true/>\n"
    "</dict></plist>\n";

const GuardedItem* find_by_name(const std::vector<GuardedItem>& items, const std::string& name) {
    for (const GuardedItem& item : items) {
        if (item.name == name) return &item;
    }
    return nullptr;
}

void write_binary_plist(const std::string& path) {
    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
        nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFStringRef label = CFSTR("com.test.binary");
    CFDictionarySetValue(dict, CFSTR("Label"), label);
    const void* values[] = {CFSTR("/bin/echo")};
    CFArrayRef arguments = CFArrayCreate(nullptr, values, 1, &kCFTypeArrayCallBacks);
    CFDictionarySetValue(dict, CFSTR("ProgramArguments"), arguments);
    CFDataRef data = CFPropertyListCreateData(nullptr, dict, kCFPropertyListBinaryFormat_v1_0, 0,
                                              nullptr);
    CHECK(data != nullptr);
    tf::write_file(path, std::string(reinterpret_cast<const char*>(CFDataGetBytePtr(data)),
                                     static_cast<size_t>(CFDataGetLength(data))));
    CFRelease(data);
    CFRelease(arguments);
    CFRelease(dict);
}

}  // namespace

TEST_CASE(persistence_parses_launch_agents) {
    const std::string dir = tf::make_temp_dir("sentinel-persist");
    const std::string agents = dir + "/LaunchAgents";
    std::filesystem::create_directories(agents);
    const std::string plist = agents + "/com.test.agent.plist";
    tf::write_file(plist, kPlist);
    write_binary_plist(agents + "/com.test.binary.plist");

    Store store(dir + "/persist.db");
    CodeSignInspector inspector;
    std::vector<GuardedItem> items =
        collect_guarded_items(store, inspector, {agents});
    CHECK_EQ(items.size(), static_cast<size_t>(2));

    const GuardedItem* xml = find_by_name(items, "com.test.agent.plist");
    CHECK(xml != nullptr);
    CHECK_EQ(xml->label, std::string("com.test.agent"));
    CHECK_EQ(xml->target_exe, std::string("/bin/ls"));
    CHECK(xml->run_at_load);
    CHECK(xml->keep_alive);
    CHECK_EQ(xml->category, std::string("LaunchAgent"));
    CHECK(xml->kind == sentinel::AlertKind::StartupFileChanged);
    CHECK(xml->status == GuardStatus::Untracked);
    CHECK_EQ(xml->sha256.size(), static_cast<size_t>(64));

    const GuardedItem* binary = find_by_name(items, "com.test.binary.plist");
    CHECK(binary != nullptr);
    CHECK_EQ(binary->label, std::string("com.test.binary"));
    CHECK_EQ(binary->target_exe, std::string("/bin/echo"));

    // Seed the baseline hash: status flips to Matched.
    store.set_meta("fs:" + xml->path, xml->sha256);
    items = collect_guarded_items(store, inspector, {agents});
    xml = find_by_name(items, "com.test.agent.plist");
    CHECK(xml != nullptr);
    CHECK(xml->status == GuardStatus::BaselineMatched);

    // Edit the file: status flips to Modified.
    tf::write_file(plist, std::string(kPlist) + "<!-- edited -->\n");
    items = collect_guarded_items(store, inspector, {agents});
    xml = find_by_name(items, "com.test.agent.plist");
    CHECK(xml != nullptr);
    CHECK(xml->status == GuardStatus::Modified);
}

TEST_CASE(persistence_flags_missing_targets) {
    const std::string dir = tf::make_temp_dir("sentinel-missing");
    const std::string agents = dir + "/LaunchAgents";
    std::filesystem::create_directories(agents);
    tf::write_file(agents + "/com.test.missing.plist",
                   "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                   "<plist version=\"1.0\"><dict>"
                   "<key>Label</key><string>com.test.missing</string>"
                   "<key>Program</key><string>/nonexistent/sentinel-binary</string>"
                   "</dict></plist>\n");

    Store store(dir + "/missing.db");
    CodeSignInspector inspector;
    auto items = collect_guarded_items(store, inspector, {agents});
    const GuardedItem* item = find_by_name(items, "com.test.missing.plist");
    CHECK(item != nullptr);
    CHECK(item->status == GuardStatus::MissingTarget);
    CHECK(!item->target.is_validly_signed);
    CHECK_EQ(item->target.sha256, std::string());
}
