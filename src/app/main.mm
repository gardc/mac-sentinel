#import <AppKit/AppKit.h>

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "app/main_window.hpp"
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

int64_t now_unix() {
    return static_cast<int64_t>(time(nullptr));
}

// Meta values come from SQLite; a corrupt string must not abort the app.
int64_t parse_int64(const std::string& text) {
    try {
        return std::stoll(text);
    } catch (...) {
        return 0;
    }
}

std::string status_summary(sentinel::Engine* engine) {
    if (!engine) return "🛡 MacSentinel";
    int apps = 0;
    int listeners = 0;
    if (auto live = engine->live_snapshot()) {
        std::set<int32_t> pids;
        for (const sentinel::ActiveSocket& socket : live->sockets) {
            pids.insert(socket.endpoint.pid);
            if (socket.endpoint.listening) ++listeners;
        }
        apps = static_cast<int>(pids.size());
    }
    const std::string ack = engine->store().get_meta("last_ack_event_id");
    const int64_t last_ack = parse_int64(ack);
    int unread = 0;
    bool critical = false;
    for (const sentinel::AlertEvent& event : engine->store().recent_events(50)) {
        if (event.id <= last_ack) continue;
        ++unread;
        if (sentinel::is_critical_alert(event)) critical = true;
    }
    if (critical) return "⚠ Unacknowledged critical alert";
    if (unread > 0) return "• " + std::to_string(unread) + " new event(s) since review";
    return "All clear · " + std::to_string(apps) + " apps · " + std::to_string(listeners) +
           " listeners";
}

}  // namespace

namespace {

// Renders the window's content view into a PNG. Used by the headless smoke gate
// (no screen-recording permission needed) to eyeball the layout in CI.
void sentinel_capture_window(NSWindow* window, NSString* path) {
    NSWindow* target = window ?: [NSApp mainWindow] ?: [NSApp windows].firstObject;
    NSView* view = target.contentView;
    if (!view) return;
    // Give AppKit a run-loop turn so scroll views materialise their rows.
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.35]];
    [view layoutSubtreeIfNeeded];
    [view displayIfNeeded];
    [target.effectiveAppearance performAsCurrentDrawingAppearance:^{
        NSRect bounds = view.bounds;
        const NSInteger width = (NSInteger)(NSWidth(bounds) * 2);
        const NSInteger height = (NSInteger)(NSHeight(bounds) * 2);
        NSBitmapImageRep* rep = [[NSBitmapImageRep alloc]
            initWithBitmapDataPlanes:NULL
                          pixelsWide:width
                          pixelsHigh:height
                       bitsPerSample:8
                     samplesPerPixel:4
                            hasAlpha:YES
                            isPlanar:NO
                      colorSpaceName:NSCalibratedRGBColorSpace
                         bytesPerRow:0
                        bitsPerPixel:0];
        NSGraphicsContext* context = [NSGraphicsContext graphicsContextWithBitmapImageRep:rep];
        [NSGraphicsContext saveGraphicsState];
        [NSGraphicsContext setCurrentContext:context];
        CGContextScaleCTM(context.CGContext, 2, 2);
        [[target backgroundColor] setFill];
        NSRectFillUsingOperation(bounds, NSCompositingOperationSourceOver);
        [view displayRectIgnoringOpacity:bounds inContext:context];
        [NSGraphicsContext restoreGraphicsState];
        NSData* png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        [png writeToFile:path atomically:YES];
    }];
}

}  // namespace

@interface SentinelAppDelegate : NSObject <NSApplicationDelegate>
@end

@implementation SentinelAppDelegate {
    std::unique_ptr<sentinel::Engine> _engine;
    std::unique_ptr<sentinel::StatusBar> _bar;
    std::unique_ptr<sentinel::MainWindow> _window;
    dispatch_source_t _uiTimer;
    BOOL _started;
}

- (void)showDashboard {
    if (!_window) return;
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
    _window->show();
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)openEvent:(int64_t)eventID {
    [self showDashboard];
    _window->show_event(eventID);
}

- (void)acknowledgeAlerts {
    // Same path as the dashboard button: store, badge, and rebuild in one place.
    if (_window) _window->acknowledge();
}

- (void)buildMainMenu {
    NSMenu* mainMenu = [[NSMenu alloc] init];

    NSMenuItem* appItem = [[NSMenuItem alloc] initWithTitle:@"MacSentinel"
                                                     action:nil
                                              keyEquivalent:@""];
    NSMenu* appMenu = [[NSMenu alloc] initWithTitle:@"MacSentinel"];
    id target = _window ? _window->menu_target() : nil;

    NSMenuItem* open = [[NSMenuItem alloc] initWithTitle:@"Open Dashboard"
                                                  action:@selector(showDashboard)
                                           keyEquivalent:@"o"];
    open.target = self;
    [appMenu addItem:open];

    NSMenuItem* refresh = [[NSMenuItem alloc] initWithTitle:@"Refresh Now"
                                                     action:@selector(reload:)
                                              keyEquivalent:@"r"];
    refresh.target = target;
    [appMenu addItem:refresh];

    NSMenuItem* ack = [[NSMenuItem alloc] initWithTitle:@"Acknowledge Alerts"
                                                 action:@selector(acknowledge:)
                                          keyEquivalent:@""];
    ack.target = target;
    [appMenu addItem:ack];

    [appMenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem* quit = [[NSMenuItem alloc] initWithTitle:@"Quit MacSentinel"
                                                 action:@selector(terminate:)
                                          keyEquivalent:@"q"];
    quit.target = NSApp;
    [appMenu addItem:quit];
    appItem.submenu = appMenu;
    [mainMenu addItem:appItem];

    NSMenuItem* viewItem = [[NSMenuItem alloc] initWithTitle:@"View"
                                                      action:nil
                                               keyEquivalent:@""];
    NSMenu* viewMenu = [[NSMenu alloc] initWithTitle:@"View"];

    NSMenuItem* findItem = [[NSMenuItem alloc] initWithTitle:@"Find"
                                                      action:@selector(focusSearch:)
                                               keyEquivalent:@"f"];
    findItem.target = target;
    [viewMenu addItem:findItem];

    NSMenuItem* inspector = [[NSMenuItem alloc] initWithTitle:@"Toggle Inspector"
                                                       action:@selector(toggleInspector:)
                                                keyEquivalent:@"i"];
    inspector.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagOption;
    inspector.target = target;
    [viewMenu addItem:inspector];
    [viewMenu addItem:[NSMenuItem separatorItem]];

    NSArray<NSString*>* titles =
        @[ @"Overview", @"Network", @"Processes", @"Startup & Files", @"Timeline" ];
    for (NSInteger i = 0; i < (NSInteger)titles.count; ++i) {
        NSMenuItem* item = [[NSMenuItem alloc]
            initWithTitle:titles[(NSUInteger)i]
                   action:@selector(selectTab:)
            keyEquivalent:[NSString stringWithFormat:@"%ld", (long)(i + 1)]];
        item.tag = i;
        item.target = target;
        [viewMenu addItem:item];
    }
    viewItem.submenu = viewMenu;
    [mainMenu addItem:viewItem];

    [NSApp setMainMenu:mainMenu];
}

- (void)applicationDidFinishLaunching:(NSNotification*)notification {
    (void)notification;
    [self startUp];
}

// Idempotent so either AppKit's launch notification or main()'s queued call
// starts the dashboard exactly once.
- (void)startUp {
    if (_started) return;
    _started = YES;

    if (const char* appearance = std::getenv("SENTINEL_SMOKE_APPEARANCE")) {
        [NSApp setAppearance:[NSAppearance
                                appearanceNamed:(std::string(appearance) == "light"
                                                    ? NSAppearanceNameAqua
                                                    : NSAppearanceNameDarkAqua)]];
    }

    _bar = std::make_unique<sentinel::StatusBar>();
    _engine = std::make_unique<sentinel::Engine>(default_db_path());
    _window = std::make_unique<sentinel::MainWindow>();

    sentinel::Engine* engine = _engine.get();
    sentinel::StatusBar* bar = _bar.get();
    sentinel::MainWindow* window = _window.get();

    window->set_data_provider([engine]() {
        sentinel::DashboardData data;
        data.live = engine->live_snapshot();
        data.guarded = engine->guarded_snapshot();
        data.posture = engine->posture_snapshot();
        data.events = engine->store().recent_events(500);
        const std::string ack = engine->store().get_meta("last_ack_event_id");
        data.last_ack_event_id = parse_int64(ack);
        data.latest_event_id = engine->store().latest_event_id();
        data.now_unix = now_unix();
        data.db_path = default_db_path();
        return data;
    });

    // Every async hop resolves the delegate weakly so a callback that lands
    // after teardown cannot touch a released MainWindow or StatusBar.
    __weak SentinelAppDelegate* weakSelf = self;
    window->set_on_refresh([engine, weakSelf]() {
        engine->refresh_overview_async([weakSelf]() {
            dispatch_async(dispatch_get_main_queue(), ^{
                SentinelAppDelegate* delegate = weakSelf;
                if (delegate && delegate->_window) delegate->_window->refresh();
            });
        });
    });

    window->set_on_ack([engine, weakSelf]() {
        engine->store().set_meta("last_ack_event_id",
                                 std::to_string(engine->store().latest_event_id()));
        SentinelAppDelegate* delegate = weakSelf;
        if (delegate && delegate->_bar) delegate->_bar->clear_badge();
    });

    window->set_on_rebaseline([engine, weakSelf]() {
        // rebaseline() already refreshes the overview; rebuild once it is done.
        engine->rebaseline([weakSelf]() {
            dispatch_async(dispatch_get_main_queue(), ^{
                SentinelAppDelegate* delegate = weakSelf;
                if (delegate && delegate->_window) delegate->_window->refresh();
            });
        });
    });

    window->set_on_close([]() {
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    });

    bar->set_summary_provider([engine]() { return status_summary(engine); });
    bar->set_recent_provider([engine]() {
        std::vector<sentinel::RecentItem> items;
        for (const sentinel::AlertEvent& event : engine->store().recent_events(5)) {
            sentinel::RecentItem item;
            item.id = event.id;
            item.line = one_line(event);
            items.push_back(std::move(item));
        }
        return items;
    });
    bar->set_on_open([weakSelf]() { [weakSelf showDashboard]; });
    bar->set_on_ack([weakSelf]() { [weakSelf acknowledgeAlerts]; });
    bar->set_on_event([weakSelf](int64_t event_id) { [weakSelf openEvent:event_id]; });
    bar->set_on_quit([engine]() { engine->stop(); });

    sentinel::request_notification_permission();

    _engine->start([weakSelf](const sentinel::AlertEvent& event) {
        const bool critical = sentinel::is_critical_alert(event);
        sentinel::notify(event.title, event.summary, critical);
        const sentinel::AlertEvent copy = event;
        dispatch_async(dispatch_get_main_queue(), ^{
            SentinelAppDelegate* delegate = weakSelf;
            if (!delegate) return;
            if (delegate->_bar) delegate->_bar->note_event(copy);
            if (critical) {
                sentinel::play_alarm();
                if (delegate->_bar) delegate->_bar->show_critical_alert(copy);
            }
            if (delegate->_window) delegate->_window->reload_if_visible();
        });
    });

    [self buildMainMenu];

    _uiTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                      dispatch_get_main_queue());
    dispatch_source_set_timer(_uiTimer, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC),
                              2 * NSEC_PER_SEC, 500ull * NSEC_PER_MSEC);
    __block int tick = 0;
    dispatch_source_set_event_handler(_uiTimer, ^{
        ++tick;
        SentinelAppDelegate* delegate = weakSelf;
        if (!delegate || !delegate->_window) return;
        sentinel::MainWindow* live = delegate->_window.get();
        live->reload_if_visible();
        if (tick % 8 == 0 && live->visible()) {
            sentinel::Engine* running = delegate->_engine.get();
            running->refresh_overview_async([weakSelf]() {
                dispatch_async(dispatch_get_main_queue(), ^{
                    SentinelAppDelegate* inner = weakSelf;
                    if (inner && inner->_window) inner->_window->refresh();
                });
            });
        }
    });
    dispatch_resume(_uiTimer);

    [self showDashboard];

    if (std::getenv("SENTINEL_SMOKE_TEST")) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{
                           const char* tabs[] = {"overview", "network", "processes",
                                                 "startup", "timeline"};
                           const char* shots = std::getenv("SENTINEL_SMOKE_SHOTS");
                           for (int i = 0; i < 5; ++i) {
                               window->select_tab(i);
                               if (i > 0) window->select_first_row();
                               std::fprintf(stdout, "smoke %s: %s\n", tabs[i],
                                            window->debug_state().c_str());
                               if (shots) {
                                   NSString* dir = [NSString stringWithUTF8String:shots];
                                   [[NSFileManager defaultManager]
                                       createDirectoryAtPath:dir
                                 withIntermediateDirectories:YES
                                                  attributes:nil
                                                       error:nil];
                                   NSString* path =
                                       [dir stringByAppendingPathComponent:
                                                [NSString stringWithFormat:@"%s.png", tabs[i]]];
                                   sentinel_capture_window(nil, path);
                               }
                           }
                           std::fflush(stdout);
                           [NSApp terminate:nil];
                       });
    }
}

- (BOOL)applicationShouldHandleReopen:(NSApplication*)sender hasVisibleWindows:(BOOL)flag {
    (void)sender;
    (void)flag;
    [self showDashboard];
    return YES;
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication*)sender {
    (void)sender;
    return NO;
}

- (void)applicationWillTerminate:(NSNotification*)notification {
    (void)notification;
    if (_uiTimer) {
        dispatch_source_cancel(_uiTimer);
        _uiTimer = nil;
    }
    if (_engine) _engine->stop();
}

@end

namespace {
SentinelAppDelegate* g_delegate = nil;
}

int main(int argc, const char* argv[]) {
    // Smoke/CI runs are redirected to files; keep their progress visible.
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    (void)argc;
    (void)argv;
    @autoreleasepool {
        NSApplication* app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        g_delegate = [[SentinelAppDelegate alloc] init];
        app.delegate = g_delegate;
        // Depending on how the bundle was started, AppKit may not post
        // didFinishLaunching at all; drive startup from the main queue.
        dispatch_async(dispatch_get_main_queue(), ^{
            [g_delegate startUp];
        });
        [app run];
    }
    return 0;
}
