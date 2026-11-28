#import <AppKit/AppKit.h>

#include <string>
#include <utility>
#include <vector>

#include "app/status_bar.hpp"

namespace {

NSString* ns(const std::string& value) {
    return [NSString stringWithUTF8String:value.c_str()];
}

}  // namespace

@interface SentinelStatusBarImpl : NSObject <NSMenuDelegate>
@property (nonatomic, strong) NSStatusItem* item;
@property (nonatomic, strong) NSPanel* panel;
@property (nonatomic, strong) NSTextView* textView;
@property (nonatomic, strong) NSPanel* criticalPanel;
@property (nonatomic, strong) NSTextField* criticalTitleLabel;
@property (nonatomic, strong) NSTextField* criticalSummaryLabel;
@property (nonatomic, strong) NSTextView* criticalTextView;
@property (nonatomic, copy) NSArray<NSString*>* (^recentProvider)(void);
@property (nonatomic, copy) NSString* (^logProvider)(void);
@property (nonatomic, copy) void (^quitHandler)(void);
- (void)showCriticalAlert:(const sentinel::AlertEvent*)event;
@end

@implementation SentinelStatusBarImpl

- (instancetype)init {
    if ((self = [super init])) {
        _item = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
        _item.button.title = @"🛡";
        NSMenu* menu = [[NSMenu alloc] init];
        menu.delegate = self;
        _item.menu = menu;
    }
    return self;
}

- (void)showLog:(id)sender {
    (void)sender;
    NSString* text = self.logProvider ? self.logProvider() : @"";
    if (!self.panel) {
        self.panel = [[NSPanel alloc]
            initWithContentRect:NSMakeRect(0, 0, 760, 500)
                      styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                                 NSWindowStyleMaskResizable)
                        backing:NSBackingStoreBuffered
                          defer:NO];
        self.panel.title = @"MacSentinel — Recent Events";
        NSScrollView* scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(0, 0, 760, 500)];
        scroll.hasVerticalScroller = YES;
        scroll.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        NSTextView* text_view = [[NSTextView alloc] initWithFrame:scroll.contentView.bounds];
        text_view.editable = NO;
        text_view.font = [NSFont monospacedSystemFontOfSize:11 weight:NSFontWeightRegular];
        text_view.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        scroll.documentView = text_view;
        self.panel.contentView = scroll;
        self.textView = text_view;
        [self.panel center];
    }
    self.textView.string = text;
    [self.panel makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)dismissCritical:(id)sender {
    (void)sender;
    [self.criticalPanel orderOut:nil];
}

- (void)copyCriticalDetails:(id)sender {
    (void)sender;
    NSPasteboard* pasteboard = [NSPasteboard generalPasteboard];
    [pasteboard clearContents];
    [pasteboard setString:(self.criticalTextView.string ?: @"") forType:NSPasteboardTypeString];
}

- (void)buildCriticalPanel {
    NSPanel* panel = [[NSPanel alloc]
        initWithContentRect:NSMakeRect(0, 0, 560, 320)
                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    panel.title = @"MacSentinel Alert";
    panel.level = NSStatusWindowLevel;
    panel.collectionBehavior = NSWindowCollectionBehaviorCanJoinAllSpaces |
                               NSWindowCollectionBehaviorFullScreenAuxiliary;
    panel.hidesOnDeactivate = NO;
    panel.releasedWhenClosed = NO;

    const CGFloat width = 560 - 32;

    NSTextField* header = [NSTextField labelWithString:@"⚠️ Security Tripwire Triggered"];
    header.font = [NSFont boldSystemFontOfSize:15];
    header.textColor = [NSColor systemRedColor];

    NSTextField* title = [NSTextField wrappingLabelWithString:@""];
    title.font = [NSFont boldSystemFontOfSize:20];
    title.lineBreakMode = NSLineBreakByWordWrapping;
    title.maximumNumberOfLines = 0;
    title.preferredMaxLayoutWidth = width;

    NSTextField* summary = [NSTextField wrappingLabelWithString:@""];
    summary.font = [NSFont systemFontOfSize:13];
    summary.selectable = YES;
    summary.lineBreakMode = NSLineBreakByWordWrapping;
    summary.maximumNumberOfLines = 0;
    summary.preferredMaxLayoutWidth = width;

    NSScrollView* scroll = [[NSScrollView alloc] init];
    scroll.hasVerticalScroller = YES;
    scroll.borderType = NSBezelBorder;
    NSTextView* details = [[NSTextView alloc] initWithFrame:NSMakeRect(0, 0, width, 120)];
    details.editable = NO;
    details.selectable = YES;
    details.font = [NSFont monospacedSystemFontOfSize:11 weight:NSFontWeightRegular];
    details.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    scroll.documentView = details;

    NSButton* dismiss = [NSButton buttonWithTitle:@"Dismiss"
                                           target:self
                                           action:@selector(dismissCritical:)];
    NSButton* copy = [NSButton buttonWithTitle:@"Copy Details"
                                        target:self
                                        action:@selector(copyCriticalDetails:)];
    NSStackView* buttons = [NSStackView stackViewWithViews:@[ dismiss, copy ]];
    buttons.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    buttons.spacing = 8;

    NSStackView* stack = [NSStackView stackViewWithViews:@[ header, title, summary, scroll, buttons ]];
    stack.orientation = NSUserInterfaceLayoutOrientationVertical;
    stack.alignment = NSLayoutAttributeLeading;
    stack.spacing = 8;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [panel.contentView addSubview:stack];

    [scroll setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationVertical];
    [scroll setContentCompressionResistancePriority:1 forOrientation:NSLayoutConstraintOrientationVertical];

    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:panel.contentView.leadingAnchor constant:16],
        [stack.trailingAnchor constraintEqualToAnchor:panel.contentView.trailingAnchor constant:-16],
        [stack.topAnchor constraintEqualToAnchor:panel.contentView.topAnchor constant:16],
        [stack.bottomAnchor constraintEqualToAnchor:panel.contentView.bottomAnchor constant:-16],
        [title.widthAnchor constraintEqualToAnchor:stack.widthAnchor],
        [summary.widthAnchor constraintEqualToAnchor:stack.widthAnchor],
        [scroll.widthAnchor constraintEqualToAnchor:stack.widthAnchor],
        [scroll.heightAnchor constraintGreaterThanOrEqualToConstant:80],
    ]];

    self.criticalPanel = panel;
    self.criticalTitleLabel = title;
    self.criticalSummaryLabel = summary;
    self.criticalTextView = details;
    [panel center];
}

- (void)showCriticalAlert:(const sentinel::AlertEvent*)event {
    if (!self.criticalPanel) [self buildCriticalPanel];
    self.criticalTitleLabel.stringValue = ns(event->title);
    self.criticalSummaryLabel.stringValue = ns(event->summary);
    self.criticalTextView.string = ns(event->details);
    [self.criticalPanel makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)quit:(id)sender {
    (void)sender;
    if (self.quitHandler) self.quitHandler();
    [NSApp terminate:nil];
}

- (void)menuNeedsUpdate:(NSMenu*)menu {
    [menu removeAllItems];
    self.item.button.title = @"🛡";
    self.item.button.toolTip = nil;

    NSArray<NSString*>* recent = self.recentProvider ? self.recentProvider() : @[];

    NSMenuItem* header = [[NSMenuItem alloc]
        initWithTitle:[NSString stringWithFormat:@"MacSentinel — %lu recent", (unsigned long)recent.count]
               action:nil
        keyEquivalent:@""];
    header.enabled = NO;
    [menu addItem:header];
    [menu addItem:[NSMenuItem separatorItem]];

    if (recent.count == 0) {
        NSMenuItem* empty = [[NSMenuItem alloc] initWithTitle:@"No events yet"
                                                       action:nil
                                                keyEquivalent:@""];
        empty.enabled = NO;
        [menu addItem:empty];
    }
    for (NSString* line in recent) {
        NSMenuItem* entry = [[NSMenuItem alloc] initWithTitle:line action:nil keyEquivalent:@""];
        entry.enabled = NO;
        [menu addItem:entry];
    }

    [menu addItem:[NSMenuItem separatorItem]];
    NSMenuItem* open = [[NSMenuItem alloc] initWithTitle:@"Open Recent Events…"
                                                  action:@selector(showLog:)
                                           keyEquivalent:@""];
    open.target = self;
    [menu addItem:open];

    NSMenuItem* quit = [[NSMenuItem alloc] initWithTitle:@"Quit MacSentinel"
                                                  action:@selector(quit:)
                                           keyEquivalent:@"q"];
    quit.target = self;
    [menu addItem:quit];
}

@end

namespace sentinel {

struct StatusBar::Impl {
    SentinelStatusBarImpl* __strong bar = nil;
};

StatusBar::StatusBar() {
    impl_ = new Impl();
    impl_->bar = [[SentinelStatusBarImpl alloc] init];
}

StatusBar::~StatusBar() {
    delete impl_;
}

void StatusBar::set_recent_provider(std::function<std::vector<std::string>()> provider) {
    impl_->bar.recentProvider = ^NSArray<NSString*>* {
        NSMutableArray<NSString*>* lines = [NSMutableArray array];
        for (const std::string& line : provider()) [lines addObject:ns(line)];
        return lines;
    };
}

void StatusBar::set_log_provider(std::function<std::string()> provider) {
    impl_->bar.logProvider = ^NSString* {
        return ns(provider());
    };
}

void StatusBar::set_on_quit(std::function<void()> handler) {
    impl_->bar.quitHandler = ^{
        if (handler) handler();
    };
}

void StatusBar::note_event(const AlertEvent& event) {
    impl_->bar.item.button.title = @"🛡•";
    impl_->bar.item.button.toolTip = ns(event.summary);
}

void StatusBar::show_critical_alert(const AlertEvent& event) {
    [impl_->bar showCriticalAlert:&event];
    impl_->bar.item.button.title = @"🛡⚠";
}

}  // namespace sentinel
