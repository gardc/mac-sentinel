#import <AppKit/AppKit.h>

#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include "app/notifier.hpp"
#include "app/status_bar.hpp"
#include "core/engine.hpp"

namespace {

std::string default_db_path() {
    const char* home = std::getenv("HOME");
    return std::string(home ? home : ".") +
           "/Library/Application Support/MacSentinel/sentinel.db";
}

std::string format_time(int64_t unix_seconds) {
    time_t seconds = static_cast<time_t>(unix_seconds);
    struct tm parts {};
    localtime_r(&seconds, &parts);
    char buffer[32] = {0};
    strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", &parts);
    return buffer;
}

std::string one_line(const sentinel::AlertEvent& event) {
    return format_time(event.timestamp_unix) + "  " + event.title;
}

}  // namespace

@interface SentinelAppDelegate : NSObject <NSApplicationDelegate>
@end

@implementation SentinelAppDelegate {
    std::unique_ptr<sentinel::Engine> _engine;
    std::unique_ptr<sentinel::StatusBar> _bar;
}

- (void)applicationDidFinishLaunching:(NSNotification*)notification {
    (void)notification;

    _bar = std::make_unique<sentinel::StatusBar>();
    _engine = std::make_unique<sentinel::Engine>(default_db_path());

    sentinel::Engine* engine = _engine.get();
    sentinel::StatusBar* bar = _bar.get();

    _bar->set_recent_provider([engine]() {
        std::vector<std::string> lines;
        for (const sentinel::AlertEvent& event : engine->store().recent_events(8)) {
            lines.push_back(one_line(event));
        }
        return lines;
    });

    _bar->set_log_provider([engine]() {
        std::string text;
        const auto events = engine->store().recent_events(50);
        if (events.empty()) return std::string("No events recorded yet.");
        for (const sentinel::AlertEvent& event : events) {
            text += format_time(event.timestamp_unix) + "  [" + sentinel::alert_kind_name(event.kind) +
                    "]  " + event.title + "\n";
            text += "  " + event.summary + "\n";
            std::string details = event.details;
            size_t start = 0;
            while (start <= details.size()) {
                const size_t end = details.find('\n', start);
                const std::string line =
                    details.substr(start, end == std::string::npos ? std::string::npos : end - start);
                text += "    " + line + "\n";
                if (end == std::string::npos) break;
                start = end + 1;
            }
            text += "\n";
        }
        return text;
    });

    _bar->set_on_quit([engine]() { engine->stop(); });

    sentinel::request_notification_permission();

    _engine->start([bar](const sentinel::AlertEvent& event) {
        const bool critical = sentinel::is_critical_alert(event);
        sentinel::notify(event.title, event.summary, critical);
        const sentinel::AlertEvent copy = event;
        dispatch_async(dispatch_get_main_queue(), ^{
            bar->note_event(copy);
            if (critical) {
                sentinel::play_alarm();
                bar->show_critical_alert(copy);
            }
        });
    });
}

- (void)applicationWillTerminate:(NSNotification*)notification {
    (void)notification;
    if (_engine) _engine->stop();
}

@end

namespace {
SentinelAppDelegate* g_delegate = nil;
}

int main(int argc, const char* argv[]) {
    (void)argc;
    (void)argv;
    @autoreleasepool {
        NSApplication* app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        g_delegate = [[SentinelAppDelegate alloc] init];
        app.delegate = g_delegate;
        [app run];
    }
    return 0;
}
