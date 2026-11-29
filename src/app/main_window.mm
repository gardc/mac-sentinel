#import "app/main_window.hpp"

#import "app/inspector_view.hpp"
#import "app/ui_helpers.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

@class SentinelMainWindowImpl;
@class SentinelMainWindowTarget;

namespace sentinel {

namespace {

std::string base_name(const std::string& path) {
    if (path.empty()) return "unknown";
    return std::filesystem::path(path).filename().string();
}

std::string stamp(int64_t unix_seconds) {
    time_t seconds = static_cast<time_t>(unix_seconds);
    struct tm parts {};
    localtime_r(&seconds, &parts);
    char buffer[32] = {0};
    strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", &parts);
    return buffer;
}

std::string relative(int64_t unix_seconds, int64_t now) {
    const int64_t delta = now - unix_seconds;
    if (delta < 60) return "just now";
    if (delta < 3600) return std::to_string(delta / 60) + "m ago";
    if (delta < 86400) return std::to_string(delta / 3600) + "h ago";
    return std::to_string(delta / 86400) + "d ago";
}

std::string trust_std(const BinaryIdentity& identity) {
    return std::string([sentinel::trust_text(identity) UTF8String] ?: "");
}

std::string lower(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
}

// Timeline cells do not need the year on today's events.
std::string stamp_short(int64_t unix_seconds, int64_t now) {
    time_t seconds = static_cast<time_t>(unix_seconds);
    time_t current = static_cast<time_t>(now);
    struct tm parts {};
    struct tm today {};
    localtime_r(&seconds, &parts);
    localtime_r(&current, &today);
    char buffer[24] = {0};
    const bool same_day = parts.tm_year == today.tm_year && parts.tm_yday == today.tm_yday;
    strftime(buffer, sizeof(buffer), same_day ? "%H:%M:%S" : "%m-%d %H:%M", &parts);
    return buffer;
}

std::string kind_label(AlertKind kind) {
    switch (kind) {
        case AlertKind::NetOutgoing: return "Network";
        case AlertKind::NetListen: return "Listener";
        case AlertKind::StartupFileChanged: return "Startup";
        case AlertKind::ConfigFileChanged: return "Config";
        case AlertKind::DnsChanged: return "DNS";
        case AlertKind::TrustStoreChanged: return "Trust";
        case AlertKind::CanaryTriggered: return "Canary";
    }
    return "Unknown";
}

std::string endpoint_text(const SocketEndpoint& endpoint, bool remote) {
    const std::string& ip = remote ? endpoint.remote_ip : endpoint.local_ip;
    const uint16_t port = remote ? endpoint.remote_port : endpoint.local_port;
    if (ip.empty()) return "—";
    return ip + ":" + std::to_string(port);
}

bool signed_binary(const BinaryIdentity& identity) {
    return identity.is_validly_signed && !identity.is_adhoc_or_unsigned;
}

// Row tones: 0 neutral, 1 warning, 2 danger, 3 info.
struct Row {
    std::vector<std::string> cells;
    InspectorModel model;
    int tone = 0;
    int64_t event_id = 0;
    std::string key;
};

InspectorModel socket_model(const ActiveSocket& socket) {
    const SocketEndpoint& endpoint = socket.endpoint;
    InspectorModel model;
    model.title = base_name(socket.identity.exe_path);
    model.subtitle = socket.identity.exe_path;
    model.identity = socket.identity;
    model.reveal_path = socket.identity.exe_path;
    model.fields = {
        {"PID", std::to_string(endpoint.pid)},
        {"PPID", std::to_string(socket.ppid)},
        {"Direction", endpoint.listening ? "Listening" : "Outgoing"},
        {"Local", endpoint_text(endpoint, false)},
        {"Remote", endpoint.listening ? "—" : endpoint_text(endpoint, true)},
        {"Protocol", endpoint.tcp ? "TCP" : "UDP"},
        {"Signing ID", socket.identity.signing_id.empty() ? "none (ad-hoc / unsigned)"
                                                         : socket.identity.signing_id},
        {"SHA-256", socket.identity.sha256.empty() ? "—" : socket.identity.sha256},
    };
    return model;
}

InspectorModel process_model(const RunningProcess& process) {
    InspectorModel model;
    model.title = base_name(process.identity.exe_path);
    model.subtitle = process.identity.exe_path;
    model.identity = process.identity;
    model.reveal_path = process.identity.exe_path;
    model.fields = {
        {"PID", std::to_string(process.pid)},
        {"Parent", std::to_string(process.ppid) +
                       (process.parent_name.empty() ? "" : " (" + process.parent_name + ")")},
        {"Connections", std::to_string(process.open_connections)},
        {"Listeners", std::to_string(process.listening_ports)},
        {"Signing ID", process.identity.signing_id.empty() ? "none (ad-hoc / unsigned)"
                                                          : process.identity.signing_id},
        {"SHA-256", process.identity.sha256.empty() ? "—" : process.identity.sha256},
    };
    return model;
}

InspectorModel guarded_model(const GuardedItem& item) {
    InspectorModel model;
    model.title = item.label.empty() ? item.name : item.label;
    model.subtitle = item.path;
    model.reveal_path = item.path;
    if (!item.target_exe.empty()) {
        model.identity = item.target;
        model.identity.exe_path = item.target_exe;
    }
    model.fields = {
        {"Kind", item.category},
        {"Status", guard_status_name(item.status)},
        {"Target", item.target_exe.empty() ? "—" : item.target_exe},
        {"RunAtLoad", item.run_at_load ? "Yes" : "No"},
        {"KeepAlive", item.keep_alive ? "Yes" : "No"},
        {"File SHA-256", item.sha256.empty() ? "—" : item.sha256},
    };
    if (!item.target_exe.empty()) {
        model.fields.push_back({"Target SHA-256",
                                item.target.sha256.empty() ? "—" : item.target.sha256});
    }
    return model;
}

InspectorModel event_model(const AlertEvent& event, int64_t now) {
    InspectorModel model;
    model.title = event.title;
    model.subtitle = event.summary;
    model.fields = {
        {"Time", stamp(event.timestamp_unix) + " (" + relative(event.timestamp_unix, now) + ")"},
        {"Category", kind_label(event.kind)},
        {"Severity", is_critical_alert(event) ? "Critical" : "Quiet"},
        {"PID", std::to_string(event.pid)},
        {"PPID", std::to_string(event.ppid)},
    };
    model.details = event.details;
    return model;
}

std::vector<Row> build_network(const DashboardData& data, int filter) {
    std::vector<Row> rows;
    if (!data.live) return rows;
    for (const ActiveSocket& socket : data.live->sockets) {
        const SocketEndpoint& endpoint = socket.endpoint;
        const bool is_signed = signed_binary(socket.identity);
        if (filter == 1 && endpoint.listening) continue;
        if (filter == 2 && !endpoint.listening) continue;
        if (filter == 3 && is_signed) continue;

        Row row;
        row.cells = {
            base_name(socket.identity.exe_path),
            trust_std(socket.identity),
            endpoint.listening ? "LISTEN" : "OUT",
            endpoint_text(endpoint, false),
            endpoint.listening ? "—" : endpoint_text(endpoint, true),
            endpoint.tcp ? "TCP" : "UDP",
            std::to_string(endpoint.pid),
        };
        row.model = socket_model(socket);
        row.tone = is_signed ? 0 : 1;
        row.key = std::to_string(endpoint.pid) + "|" + endpoint_text(endpoint, false) + "|" +
                  endpoint_text(endpoint, true) + "|" + (endpoint.listening ? "L" : "O");
        rows.push_back(std::move(row));
    }
    std::stable_sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) {
        if (a.tone != b.tone) return a.tone > b.tone;
        if (a.cells[2] != b.cells[2]) return a.cells[2] > b.cells[2];
        return a.cells[0] < b.cells[0];
    });
    return rows;
}

std::vector<Row> build_processes(const DashboardData& data, int filter) {
    std::vector<Row> rows;
    if (!data.live) return rows;
    for (const RunningProcess& process : data.live->processes) {
        const bool is_signed = signed_binary(process.identity);
        if (filter == 0 && is_signed) continue;
        if (filter == 2 && process.open_connections + process.listening_ports == 0) continue;

        Row row;
        row.cells = {
            std::to_string(process.pid),
            base_name(process.identity.exe_path),
            trust_std(process.identity),
            process.parent_name.empty() ? "—" : process.parent_name,
            std::to_string(process.open_connections),
            std::to_string(process.listening_ports),
            process.identity.exe_path,
        };
        row.model = process_model(process);
        row.tone = is_signed ? 0 : 1;
        row.key = std::to_string(process.pid) + "|" + process.identity.exe_path;
        rows.push_back(std::move(row));
    }
    std::stable_sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) {
        const int activity_a = std::atoi(a.cells[4].c_str()) + std::atoi(a.cells[5].c_str());
        const int activity_b = std::atoi(b.cells[4].c_str()) + std::atoi(b.cells[5].c_str());
        if (activity_a != activity_b) return activity_a > activity_b;
        if (a.tone != b.tone) return a.tone > b.tone;
        return a.cells[1] < b.cells[1];
    });
    return rows;
}

std::vector<Row> build_guarded(const DashboardData& data, int filter) {
    std::vector<Row> rows;
    if (!data.guarded) return rows;
    for (const GuardedItem& item : *data.guarded) {
        const bool launch = item.kind == AlertKind::StartupFileChanged;
        const bool suspicious = item.status == GuardStatus::Modified ||
                                item.status == GuardStatus::MissingTarget ||
                                (!item.target_exe.empty() && !signed_binary(item.target));
        if (filter == 1 && !launch) continue;
        if (filter == 2 && launch) continue;
        if (filter == 3 && !suspicious) continue;

        Row row;
        row.cells = {
            item.label.empty() ? item.name : item.label,
            item.category,
            item.target_exe.empty() ? "—" : trust_std(item.target),
            guard_status_name(item.status),
            item.path,
        };
        row.model = guarded_model(item);
        row.tone = suspicious ? 1 : 0;
        row.key = item.path;
        rows.push_back(std::move(row));
    }
    return rows;
}

std::vector<Row> build_events(const DashboardData& data, int filter) {
    std::vector<Row> rows;
    for (const AlertEvent& event : data.events) {
        const bool critical = is_critical_alert(event);
        const bool unread = event.id > data.last_ack_event_id;
        switch (filter) {
            case 1:
                if (!critical) continue;
                break;
            case 2:
                if (event.kind != AlertKind::NetOutgoing && event.kind != AlertKind::NetListen) {
                    continue;
                }
                break;
            case 3:
                if (event.kind != AlertKind::StartupFileChanged &&
                    event.kind != AlertKind::ConfigFileChanged &&
                    event.kind != AlertKind::CanaryTriggered) {
                    continue;
                }
                break;
            case 4:
                if (event.kind != AlertKind::DnsChanged &&
                    event.kind != AlertKind::TrustStoreChanged) {
                    continue;
                }
                break;
            default:
                break;
        }

        Row row;
        row.cells = {
            unread ? "●" : "",
            stamp_short(event.timestamp_unix, data.now_unix),
            kind_label(event.kind),
            event.title,
            event.summary,
        };
        row.model = event_model(event, data.now_unix);
        row.tone = critical ? 2 : (unread ? 3 : 0);
        row.event_id = event.id;
        row.key = "e" + std::to_string(event.id);
        rows.push_back(std::move(row));
    }
    return rows;
}

bool matches_query(const Row& row, const std::string& query) {
    if (query.empty()) return true;
    for (const std::string& cell : row.cells) {
        if (lower(cell).find(query) != std::string::npos) return true;
    }
    return lower(row.model.subtitle).find(query) != std::string::npos;
}

const std::vector<std::vector<std::string>> kFilters = {
    {"All", "Outgoing", "Listening", "Unsigned"},
    {"Unsigned", "All Running", "Network Active"},
    {"All", "Launch Items", "Guarded Configs", "Unsigned / Modified"},
    {"All", "Critical", "Network", "Files & Startup", "DNS & Trust"},
};

const char* kTabTitles[] = {"Overview", "Network", "Processes", "Startup & Files", "Timeline"};

}  // namespace

struct MainWindow::Impl {
    SentinelMainWindowImpl* __strong ctrl = nil;
    SentinelMainWindowTarget* __strong target = nil;

    std::function<DashboardData()> provider;
    std::function<void()> on_refresh;
    std::function<void()> on_ack;
    std::function<void()> on_rebaseline;
    std::function<void()> on_close;

    DashboardData data;
    std::vector<Row> rows;
    int tab = 0;
    int filter = 0;
    std::string query;
    int64_t last_overview_build = 0;

    void pull_data() {
        if (provider) data = provider();
    }
    bool has_unread() const { return data.latest_event_id > data.last_ack_event_id; }
    int unread_count() const {
        int count = 0;
        for (const AlertEvent& event : data.events) {
            if (event.id > data.last_ack_event_id) ++count;
        }
        return count;
    }
    bool has_unread_critical() const {
        for (const AlertEvent& event : data.events) {
            if (event.id > data.last_ack_event_id && is_critical_alert(event)) return true;
        }
        return false;
    }
    void select(int index);
    void set_filter(int index);
    void set_query(NSString* text);
    void toggle_inspector();
    void rebuild();
    void apply_overview();
    void handle_selection(int index);
    void reveal_row(int index);
    void focus_event(int64_t event_id);
    void request_refresh() {
        if (on_refresh) on_refresh();
    }
    void acknowledge() {
        if (on_ack) on_ack();
        pull_data();
        last_overview_build = 0;
        rebuild();
    }
    void rebaseline() {
        if (on_rebaseline) on_rebaseline();
    }
};

}  // namespace sentinel

#pragma mark - small view classes

@interface SentinelSidebarRow : SentinelSurfaceView
@property (nonatomic, assign) NSInteger index;
@property (nonatomic, copy) NSString* titleText;
@property (nonatomic, strong) SentinelBadgeView* badge;
@property (nonatomic, strong) NSImageView* iconView;
- (void)configureTitle:(NSString*)title count:(NSInteger)count tone:(SentinelTone)tone;
- (void)setActive:(BOOL)active;
@end

@implementation SentinelSidebarRow {
    NSTextField* _title;
}

- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.cornerRadius = 7;
        self.borderWidth = 0;
        self.fillColor = nil;
        self.hoverFillColor = sentinel::surface_card_hover();
        self.interactive = YES;

        _iconView = [[NSImageView alloc] init];
        _iconView.contentTintColor = [NSColor secondaryLabelColor];
        _iconView.translatesAutoresizingMaskIntoConstraints = NO;

        _title = sentinel::label(@"", [NSFont systemFontOfSize:13]);
        _title.textColor = [NSColor labelColor];
        _title.translatesAutoresizingMaskIntoConstraints = NO;

        _badge = [[SentinelBadgeView alloc] initWithFrame:NSZeroRect];
        _badge.translatesAutoresizingMaskIntoConstraints = NO;

        [self addSubview:_iconView];
        [self addSubview:_title];
        [self addSubview:_badge];

        [NSLayoutConstraint activateConstraints:@[
            [_iconView.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:10],
            [_iconView.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [_iconView.widthAnchor constraintEqualToConstant:17],
            [_iconView.heightAnchor constraintEqualToConstant:17],
            [_title.leadingAnchor constraintEqualToAnchor:_iconView.trailingAnchor constant:8],
            [_title.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [_title.trailingAnchor constraintLessThanOrEqualToAnchor:_badge.leadingAnchor
                                                           constant:-8],
            [_badge.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-9],
            [_badge.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
        ]];
    }
    return self;
}

- (void)configureTitle:(NSString*)title count:(NSInteger)count tone:(SentinelTone)tone {
    self.titleText = title;
    _title.stringValue = title;
    _badge.hidden = count < 0;
    if (count >= 0) [_badge setTone:tone text:[NSString stringWithFormat:@"%ld", (long)count]];
}

- (void)setActive:(BOOL)active {
    _title.font = [NSFont systemFontOfSize:13
                                    weight:active ? NSFontWeightSemibold : NSFontWeightRegular];
    if (active) {
        self.fillColor = [NSColor.controlAccentColor colorWithAlphaComponent:0.16];
        _iconView.contentTintColor = [NSColor controlAccentColor];
    } else {
        self.fillColor = nil;
        _iconView.contentTintColor = [NSColor secondaryLabelColor];
    }
    [self setNeedsDisplay:YES];
}

- (void)setSymbol:(NSImage*)image {
    _iconView.image = image;
}

- (BOOL)isAccessibilityElement {
    return YES;
}

- (NSString*)accessibilityLabel {
    return _title.stringValue;
}

@end

@interface SentinelChipButton : SentinelSurfaceView
@property (nonatomic, assign) NSInteger index;
@property (nonatomic, copy) NSString* titleText;
@property (nonatomic, assign, getter=isChosen) BOOL chosen;
@end

@implementation SentinelChipButton {
    NSTextField* _label;
}

- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.cornerRadius = 12;
        self.borderWidth = 1;
        self.interactive = YES;
        self.fillColor = nil;
        self.hoverFillColor = sentinel::surface_card_hover();
        self.borderColor = sentinel::surface_border();
        self.hoverBorderColor = sentinel::surface_border_hover();

        _label = sentinel::label(@"", [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium]);
        _label.alignment = NSTextAlignmentCenter;
        [self addSubview:_label];
    }
    return self;
}

- (void)setTitleText:(NSString*)title {
    _titleText = [title copy];
    _label.stringValue = title ?: @"";
    [self invalidateIntrinsicContentSize];
}

- (void)setChosen:(BOOL)chosen {
    _chosen = chosen;
    if (chosen) {
        self.fillColor = [NSColor.controlAccentColor colorWithAlphaComponent:0.18];
        self.borderColor = nil;
        _label.textColor = [NSColor labelColor];
        _label.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightSemibold];
    } else {
        self.fillColor = nil;
        self.borderColor = sentinel::surface_border();
        _label.textColor = [NSColor secondaryLabelColor];
        _label.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
    }
    [self setNeedsDisplay:YES];
}

- (NSSize)intrinsicContentSize {
    NSSize text = [_label sizeThatFits:NSMakeSize(CGFLOAT_MAX, CGFLOAT_MAX)];
    return NSMakeSize(ceil(text.width) + 26, 24);
}

- (void)layout {
    [super layout];
    NSSize text = [_label sizeThatFits:NSMakeSize(CGFLOAT_MAX, CGFLOAT_MAX)];
    _label.frame = NSMakeRect(13, (NSHeight(self.bounds) - text.height) / 2,
                              NSWidth(self.bounds) - 26, text.height);
}

@end

@interface SentinelMetricCard : SentinelSurfaceView
@property (nonatomic, assign) NSInteger index;
@property (nonatomic, copy) NSString* valueText;
- (void)configureLabel:(NSString*)title
                symbol:(NSString*)symbol
                detail:(NSString*)detail
                  tone:(SentinelTone)tone;
@end

@implementation SentinelMetricCard {
    NSTextField* _title;
    NSImageView* _icon;
    NSTextField* _value;
    NSTextField* _detail;
    NSImageView* _chevron;
}

- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.cornerRadius = 11;
        self.interactive = YES;
        self.hoverFillColor = sentinel::surface_card_hover();
        self.hoverBorderColor = sentinel::surface_border_hover();

        _title = sentinel::label(@"", [NSFont systemFontOfSize:10 weight:NSFontWeightSemibold]);
        _title.textColor = [NSColor secondaryLabelColor];
        _title.translatesAutoresizingMaskIntoConstraints = NO;

        _chevron = [[NSImageView alloc] init];
        _chevron.image = sentinel::symbol_sized(@"chevron.right", 9, NSFontWeightSemibold);
        _chevron.contentTintColor = [NSColor tertiaryLabelColor];
        _chevron.translatesAutoresizingMaskIntoConstraints = NO;

        _icon = [[NSImageView alloc] init];
        _icon.contentTintColor = [NSColor tertiaryLabelColor];
        _icon.translatesAutoresizingMaskIntoConstraints = NO;

        _value = sentinel::label(@"0", [NSFont monospacedDigitSystemFontOfSize:30
                                                                       weight:NSFontWeightBold]);
        _value.translatesAutoresizingMaskIntoConstraints = NO;

        _detail = sentinel::label(@"", [NSFont systemFontOfSize:11.5]);
        _detail.textColor = [NSColor secondaryLabelColor];
        _detail.translatesAutoresizingMaskIntoConstraints = NO;

        for (NSView* view in @[ _title, _icon, _chevron, _value, _detail ]) {
            [self addSubview:view];
        }

        [NSLayoutConstraint activateConstraints:@[
            [_title.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:14],
            [_title.topAnchor constraintEqualToAnchor:self.topAnchor constant:13],
            [_icon.trailingAnchor constraintEqualToAnchor:_chevron.leadingAnchor constant:-8],
            [_icon.centerYAnchor constraintEqualToAnchor:_title.centerYAnchor],
            [_icon.widthAnchor constraintEqualToConstant:15],
            [_icon.heightAnchor constraintEqualToConstant:15],
            [_chevron.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-13],
            [_chevron.centerYAnchor constraintEqualToAnchor:_title.centerYAnchor],
            [_chevron.widthAnchor constraintEqualToConstant:9],
            [_chevron.heightAnchor constraintEqualToConstant:11],
            [_title.trailingAnchor constraintLessThanOrEqualToAnchor:_icon.leadingAnchor
                                                           constant:-6],
            [_value.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:14],
            [_value.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-14],
            [_value.topAnchor constraintEqualToAnchor:_title.bottomAnchor constant:5],
            [_detail.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:14],
            [_detail.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-14],
            [_detail.topAnchor constraintEqualToAnchor:_value.bottomAnchor constant:1],
            [_detail.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-13],
        ]];
    }
    return self;
}

- (void)configureLabel:(NSString*)title
                symbol:(NSString*)symbol
                detail:(NSString*)detail
                  tone:(SentinelTone)tone {
    NSMutableAttributedString* caption = [[NSMutableAttributedString alloc]
        initWithString:[title uppercaseString]
            attributes:@{
                NSFontAttributeName : [NSFont systemFontOfSize:10 weight:NSFontWeightSemibold],
                NSForegroundColorAttributeName : [NSColor secondaryLabelColor],
                NSKernAttributeName : @0.6,
            }];
    _title.attributedStringValue = caption;
    _icon.image = sentinel::symbol_sized(symbol, 13, NSFontWeightMedium);
    _icon.contentTintColor = sentinel::tone_color(tone);
    _detail.stringValue = detail ?: @"";
    _value.textColor = (tone == SentinelToneWarning || tone == SentinelToneDanger)
                           ? sentinel::tone_color(tone)
                           : [NSColor labelColor];
}

- (void)setValueText:(NSString*)value {
    _value.stringValue = value ?: @"0";
}

- (NSString*)valueText {
    return _value.stringValue;
}

@end

@interface SentinelPostureTile : SentinelSurfaceView
- (void)configureTitle:(NSString*)title
                detail:(NSString*)detail
                symbol:(NSString*)symbol
                status:(NSString*)status
                  tone:(SentinelTone)tone;
@end

@implementation SentinelPostureTile {
    NSImageView* _icon;
    NSTextField* _title;
    NSTextField* _detail;
    SentinelBadgeView* _badge;
}

- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.cornerRadius = 10;

        _icon = [[NSImageView alloc] init];
        _icon.contentTintColor = [NSColor tertiaryLabelColor];
        _icon.translatesAutoresizingMaskIntoConstraints = NO;

        _title = sentinel::label(@"", [NSFont systemFontOfSize:12 weight:NSFontWeightMedium]);
        _title.translatesAutoresizingMaskIntoConstraints = NO;

        _detail = sentinel::label(@"", [NSFont systemFontOfSize:11]);
        _detail.textColor = [NSColor secondaryLabelColor];
        _detail.translatesAutoresizingMaskIntoConstraints = NO;

        _badge = [[SentinelBadgeView alloc] initWithFrame:NSZeroRect];
        _badge.translatesAutoresizingMaskIntoConstraints = NO;

        [self addSubview:_icon];
        [self addSubview:_title];
        [self addSubview:_detail];
        [self addSubview:_badge];

        [NSLayoutConstraint activateConstraints:@[
            [_icon.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:12],
            [_icon.topAnchor constraintEqualToAnchor:self.topAnchor constant:12],
            [_icon.widthAnchor constraintEqualToConstant:15],
            [_icon.heightAnchor constraintEqualToConstant:15],
            [_title.leadingAnchor constraintEqualToAnchor:_icon.trailingAnchor constant:7],
            [_title.centerYAnchor constraintEqualToAnchor:_icon.centerYAnchor],
            [_badge.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-11],
            [_badge.centerYAnchor constraintEqualToAnchor:_icon.centerYAnchor],
            [_title.trailingAnchor constraintLessThanOrEqualToAnchor:_badge.leadingAnchor
                                                           constant:-6],
            [_detail.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:12],
            [_detail.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-12],
            [_detail.topAnchor constraintEqualToAnchor:_icon.bottomAnchor constant:9],
            [_detail.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-11],
        ]];
    }
    return self;
}

- (void)configureTitle:(NSString*)title
                detail:(NSString*)detail
                symbol:(NSString*)symbol
                status:(NSString*)status
                  tone:(SentinelTone)tone {
    _icon.image = sentinel::symbol_sized(symbol, 13, NSFontWeightMedium);
    _title.stringValue = title ?: @"";
    _detail.stringValue = detail ?: @"";
    [_badge setTone:tone text:status ?: @""];
}

@end

@interface SentinelActivityRow : SentinelSurfaceView
@property (nonatomic, assign) int64_t eventID;
- (void)configureTitle:(NSString*)title
               summary:(NSString*)summary
                  time:(NSString*)time
                  tone:(SentinelTone)tone;
@end

@implementation SentinelActivityRow {
    NSView* _dot;
    NSTextField* _title;
    NSTextField* _summary;
    NSTextField* _time;
    NSImageView* _chevron;
    SentinelTone _tone;
}

- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.cornerRadius = 7;
        self.borderWidth = 0;
        self.fillColor = nil;
        self.hoverFillColor = sentinel::surface_card_hover();
        self.interactive = YES;

        _dot = [[NSView alloc] initWithFrame:NSZeroRect];
        _dot.wantsLayer = YES;
        _dot.layer.cornerRadius = 3.5;
        _dot.translatesAutoresizingMaskIntoConstraints = NO;

        _title = sentinel::label(@"", [NSFont systemFontOfSize:12.5 weight:NSFontWeightMedium]);
        _title.translatesAutoresizingMaskIntoConstraints = NO;

        _summary = sentinel::label(@"", [NSFont systemFontOfSize:11]);
        _summary.textColor = [NSColor secondaryLabelColor];
        _summary.translatesAutoresizingMaskIntoConstraints = NO;

        _time = sentinel::label(@"", [NSFont monospacedDigitSystemFontOfSize:10.5
                                                                    weight:NSFontWeightRegular]);
        _time.textColor = [NSColor tertiaryLabelColor];
        _time.alignment = NSTextAlignmentRight;
        _time.translatesAutoresizingMaskIntoConstraints = NO;

        _chevron = [[NSImageView alloc] init];
        _chevron.image = sentinel::symbol_sized(@"chevron.right", 9, NSFontWeightSemibold);
        _chevron.contentTintColor = [NSColor tertiaryLabelColor];
        _chevron.translatesAutoresizingMaskIntoConstraints = NO;

        for (NSView* view in @[ _dot, _title, _summary, _time, _chevron ]) {
            [self addSubview:view];
        }

        [NSLayoutConstraint activateConstraints:@[
            [_dot.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:12],
            [_dot.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [_dot.widthAnchor constraintEqualToConstant:7],
            [_dot.heightAnchor constraintEqualToConstant:7],
            [_title.leadingAnchor constraintEqualToAnchor:_dot.trailingAnchor constant:9],
            [_title.topAnchor constraintEqualToAnchor:self.topAnchor constant:7],
            [_summary.leadingAnchor constraintEqualToAnchor:_title.leadingAnchor],
            [_summary.topAnchor constraintEqualToAnchor:_title.bottomAnchor constant:1],
            [_summary.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-7],
            [_time.trailingAnchor constraintEqualToAnchor:_chevron.leadingAnchor constant:-8],
            [_time.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [_chevron.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-12],
            [_chevron.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [_chevron.widthAnchor constraintEqualToConstant:9],
            [_chevron.heightAnchor constraintEqualToConstant:11],
            [_title.trailingAnchor constraintLessThanOrEqualToAnchor:_time.leadingAnchor
                                                           constant:-10],
            [_summary.trailingAnchor constraintLessThanOrEqualToAnchor:_time.leadingAnchor
                                                             constant:-10],
        ]];
    }
    return self;
}

- (void)updateLayer {
    [super updateLayer];
    _dot.layer.backgroundColor = sentinel::tone_color(_tone).CGColor;
}

- (void)configureTitle:(NSString*)title
               summary:(NSString*)summary
                  time:(NSString*)time
                  tone:(SentinelTone)tone {
    _title.stringValue = title ?: @"";
    _summary.stringValue = summary.length ? summary : @"";
    _time.stringValue = time ?: @"";
    _tone = tone;
    [self setNeedsDisplay:YES];
    _dot.hidden = tone == SentinelToneNeutral;
}

@end

@interface SentinelHeroCard : SentinelSurfaceView
@property (nonatomic, strong) NSTextField* headlineLabel;
@property (nonatomic, strong) NSTextField* detailLabel;
@property (nonatomic, strong) NSButton* ackButton;
@property (nonatomic, strong) NSButton* reviewButton;
- (void)configureHeadline:(NSString*)headline
                   detail:(NSString*)detail
                     tone:(SentinelTone)tone
                hasUnread:(BOOL)hasUnread;
@end

@implementation SentinelHeroCard {
    SentinelSurfaceView* _iconBox;
    NSImageView* _icon;
}

- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.cornerRadius = 12;
        self.accentBarWidth = 3;

        _iconBox = [[SentinelSurfaceView alloc] initWithFrame:NSZeroRect];
        _iconBox.cornerRadius = 9;
        _iconBox.borderWidth = 0;
        _iconBox.translatesAutoresizingMaskIntoConstraints = NO;

        _icon = [[NSImageView alloc] init];
        _icon.translatesAutoresizingMaskIntoConstraints = NO;

        _headlineLabel =
            sentinel::label(@"", [NSFont systemFontOfSize:14 weight:NSFontWeightSemibold]);
        _headlineLabel.translatesAutoresizingMaskIntoConstraints = NO;

        _detailLabel = sentinel::label(@"", [NSFont systemFontOfSize:12]);
        _detailLabel.textColor = [NSColor secondaryLabelColor];
        _detailLabel.maximumNumberOfLines = 2;
        _detailLabel.lineBreakMode = NSLineBreakByWordWrapping;
        _detailLabel.translatesAutoresizingMaskIntoConstraints = NO;

        _reviewButton = [NSButton buttonWithTitle:@"Review Timeline"
                                           target:nil
                                           action:nil];
        _reviewButton.bezelStyle = NSBezelStyleRounded;
        _reviewButton.controlSize = NSControlSizeSmall;
        _reviewButton.font = [NSFont systemFontOfSize:11.5];
        _reviewButton.translatesAutoresizingMaskIntoConstraints = NO;

        _ackButton = [NSButton buttonWithTitle:@"Acknowledge" target:nil action:nil];
        _ackButton.bezelStyle = NSBezelStyleRounded;
        _ackButton.bezelColor = [NSColor controlAccentColor];
        _ackButton.controlSize = NSControlSizeSmall;
        _ackButton.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
        _ackButton.translatesAutoresizingMaskIntoConstraints = NO;

        [self addSubview:_iconBox];
        [_iconBox addSubview:_icon];
        [self addSubview:_headlineLabel];
        [self addSubview:_detailLabel];
        [self addSubview:_reviewButton];
        [self addSubview:_ackButton];

        [NSLayoutConstraint activateConstraints:@[
            [_iconBox.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:16],
            [_iconBox.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [_iconBox.widthAnchor constraintEqualToConstant:40],
            [_iconBox.heightAnchor constraintEqualToConstant:40],
            [_icon.centerXAnchor constraintEqualToAnchor:_iconBox.centerXAnchor],
            [_icon.centerYAnchor constraintEqualToAnchor:_iconBox.centerYAnchor],
            [_icon.widthAnchor constraintEqualToConstant:21],
            [_icon.heightAnchor constraintEqualToConstant:21],
            [_headlineLabel.leadingAnchor constraintEqualToAnchor:_iconBox.trailingAnchor
                                                          constant:14],
            [_headlineLabel.topAnchor constraintEqualToAnchor:self.topAnchor constant:14],
            [_detailLabel.leadingAnchor constraintEqualToAnchor:_headlineLabel.leadingAnchor],
            [_detailLabel.topAnchor constraintEqualToAnchor:_headlineLabel.bottomAnchor
                                                    constant:3],
            [_detailLabel.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-14],
            [_detailLabel.trailingAnchor constraintLessThanOrEqualToAnchor:_reviewButton.leadingAnchor
                                                                  constant:-16],
            [_ackButton.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-16],
            [_ackButton.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [_reviewButton.trailingAnchor constraintEqualToAnchor:_ackButton.leadingAnchor
                                                        constant:-8],
            [_reviewButton.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
        ]];
    }
    return self;
}

- (void)configureHeadline:(NSString*)headline
                   detail:(NSString*)detail
                     tone:(SentinelTone)tone
                hasUnread:(BOOL)hasUnread {
    _headlineLabel.stringValue = headline ?: @"";
    _detailLabel.stringValue = detail ?: @"";

    NSColor* color = sentinel::tone_color(tone);
    self.fillColor = [color colorWithAlphaComponent:0.09];
    self.borderColor = [color colorWithAlphaComponent:0.25];
    self.accentBarColor = color;
    _iconBox.fillColor = [color colorWithAlphaComponent:0.16];
    _icon.contentTintColor = color;

    NSString* symbol_name = @"checkmark.shield.fill";
    if (tone == SentinelToneDanger) {
        symbol_name = @"exclamationmark.shield.fill";
    } else if (tone == SentinelToneWarning) {
        symbol_name = @"bell.badge.fill";
    }
    _icon.image = sentinel::symbol_sized(symbol_name, 20, NSFontWeightMedium);

    _ackButton.hidden = !hasUnread;
    _reviewButton.hidden = !hasUnread;
}

@end

@interface SentinelMainWindowTarget : NSObject
@property (nonatomic, assign) sentinel::MainWindow::Impl* owner;
- (void)selectTab:(NSMenuItem*)sender;
- (void)focusSearch:(id)sender;
- (void)reload:(id)sender;
- (void)acknowledge:(id)sender;
- (void)toggleInspector:(id)sender;
@end

@interface SentinelMainWindowImpl : NSObject <NSWindowDelegate, NSSearchFieldDelegate,
                                                NSTableViewDataSource, NSTableViewDelegate>
@property (nonatomic, assign) sentinel::MainWindow::Impl* owner;
- (void)buildUI;
- (NSWindow*)window;
- (void)focusSearchField;
- (void)selectTableRow:(NSInteger)row;
- (void)toggleInspectorPane;
- (void)applyTab:(NSInteger)tab
         sidebar:(NSArray<NSDictionary*>*)sidebar
         filters:(NSArray<NSString*>*)filters
        selected:(NSInteger)selected
         columns:(NSArray<NSDictionary*>*)columns
            rows:(NSArray<NSArray<NSString*>*>*)rows
           tones:(NSArray<NSNumber*>*)tones
            keys:(NSArray<NSString*>*)keys
     resultCount:(NSString*)resultCount
     showOverview:(BOOL)overview
           query:(NSString*)query
           title:(NSString*)title
          status:(NSString*)status
      statusTone:(SentinelTone)statusTone;
- (void)applyTelemetryLive:(NSString*)live
                    canary:(NSString*)canary
                      tone:(SentinelTone)tone;
- (void)applyBanner:(NSString*)headline
             detail:(NSString*)detail
               tone:(SentinelTone)tone
          hasUnread:(BOOL)hasUnread;
- (void)applyCards:(NSArray<NSDictionary*>*)cards;
- (void)applyPosture:(NSArray<NSDictionary*>*)tiles checked:(NSString*)checked;
- (void)applyRecent:(NSArray<NSDictionary*>*)rows;
- (void)applyBaseline:(NSString*)text;
- (void)showInspector:(const sentinel::InspectorModel*)model;
- (void)clearInspector;
- (NSString*)debugState;
@end

@implementation SentinelMainWindowTarget
- (void)selectTab:(NSMenuItem*)sender {
    if (self.owner) self.owner->select(static_cast<int>(sender.tag));
}
- (void)focusSearch:(id)sender {
    (void)sender;
    if (self.owner) [self.owner->ctrl focusSearchField];
}
- (void)reload:(id)sender {
    (void)sender;
    if (self.owner) self.owner->request_refresh();
}
- (void)acknowledge:(id)sender {
    (void)sender;
    if (self.owner) self.owner->acknowledge();
}
- (void)toggleInspector:(id)sender {
    (void)sender;
    if (self.owner) self.owner->toggle_inspector();
}
@end

@interface SentinelTableViewCell : NSTableCellView
- (void)configureKind:(NSString*)kind text:(NSString*)text tone:(SentinelTone)tone;
@end

@implementation SentinelTableViewCell {
    NSTextField* _text;
    SentinelBadgeView* _badge;
    NSView* _dot;
    NSLayoutConstraint* _textLeading;
}

- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        _text = sentinel::label(@"", [NSFont systemFontOfSize:12]);
        _text.translatesAutoresizingMaskIntoConstraints = NO;

        _badge = [[SentinelBadgeView alloc] initWithFrame:NSZeroRect];
        _badge.translatesAutoresizingMaskIntoConstraints = NO;

        _dot = [[NSView alloc] initWithFrame:NSZeroRect];
        _dot.wantsLayer = YES;
        _dot.layer.cornerRadius = 3.5;
        _dot.translatesAutoresizingMaskIntoConstraints = NO;

        [self addSubview:_text];
        [self addSubview:_badge];
        [self addSubview:_dot];

        _textLeading = [_text.leadingAnchor constraintEqualToAnchor:self.leadingAnchor
                                                           constant:10];
        [NSLayoutConstraint activateConstraints:@[
            _textLeading,
            [_text.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-6],
            [_text.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [_badge.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:8],
            [_badge.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [_dot.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:9],
            [_dot.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [_dot.widthAnchor constraintEqualToConstant:7],
            [_dot.heightAnchor constraintEqualToConstant:7],
        ]];
    }
    return self;
}

- (void)configureKind:(NSString*)kind text:(NSString*)text tone:(SentinelTone)tone {
    _badge.hidden = YES;
    _dot.hidden = YES;
    _text.hidden = YES;

    if ([kind isEqualToString:@"badge"] && text.length > 0 && ![text isEqualToString:@"—"]) {
        _badge.hidden = NO;
        [_badge setTone:tone text:text];
        return;
    }

    if ([kind isEqualToString:@"dot"]) {
        _dot.hidden = NO;
        _dot.layer.backgroundColor = sentinel::tone_color(tone).CGColor;
        return;
    }

    _text.hidden = NO;
    _text.stringValue = text ?: @"";

    const BOOL app = [kind isEqualToString:@"app"];
    const BOOL mono = [kind isEqualToString:@"mono"];

    _text.font = app ? [NSFont systemFontOfSize:12.5 weight:NSFontWeightMedium]
                     : mono ? sentinel::mono_font(11.5, NSFontWeightRegular)
                            : [NSFont systemFontOfSize:12];

    // Colour is carried by badges and dots; block-red is reserved for critical.
    _text.textColor = tone == SentinelToneDanger ? sentinel::tone_color(SentinelToneDanger)
                     : mono ? [NSColor secondaryLabelColor]
                            : [NSColor labelColor];
    // Ports matter more than the IP prefix when a mono cell has to truncate.
    _text.lineBreakMode = mono ? NSLineBreakByTruncatingMiddle : NSLineBreakByTruncatingTail;
}

@end

@implementation SentinelMainWindowImpl {
    NSWindow* _window;
    NSView* _workspace;
    NSTextField* _headerTitle;
    SentinelBadgeView* _headerStatus;
    NSSearchField* _search;
    NSButton* _refreshButton;
    NSButton* _inspectorToggle;
    NSStackView* _sidebar;
    NSMutableArray<SentinelSidebarRow*>* _navRows;
    NSTextField* _liveLabel;
    NSTextField* _canaryLabel;
    NSView* _liveDot;
    SentinelTone _liveTone;

    NSScrollView* _overviewScroll;
    NSStackView* _overviewStack;
    SentinelHeroCard* _hero;
    NSMutableArray<SentinelMetricCard*>* _metricCards;
    NSStackView* _postureGrid;
    NSMutableArray<SentinelPostureTile*>* _postureTiles;
    NSTextField* _postureChecked;
    NSStackView* _recentStack;
    NSTextField* _baselineLabel;

    NSView* _tableArea;
    NSView* _chipsBar;
    NSStackView* _chipRow;
    NSMutableArray<SentinelChipButton*>* _chips;
    NSTextField* _resultCount;
    NSView* _tableContainer;
    NSTableView* _table;
    NSScrollView* _tableScroll;
    NSView* _emptyOverlay;

    SentinelInspectorView* _inspector;
    NSBox* _inspectorDivider;
    NSLayoutConstraint* _inspectorWidth;

    NSArray<NSArray<NSString*>*>* _rowCells;
    NSArray<NSNumber*>* _rowTones;
    NSArray<NSString*>* _rowKinds;
    NSArray<NSString*>* _rowKeys;
    NSArray<NSString*>* _chipTitles;
    NSInteger _selectedTab;
    NSInteger _builtTableTab;
    BOOL _inspectorVisible;
}

- (instancetype)init {
    if ((self = [super init])) {
        _navRows = [NSMutableArray array];
        _metricCards = [NSMutableArray array];
        _postureTiles = [NSMutableArray array];
        _chips = [NSMutableArray array];
        _rowCells = @[];
        _rowTones = @[];
        _rowKinds = @[];
        _rowKeys = @[];
        _chipTitles = @[];
        _builtTableTab = -1;
        _inspectorVisible = YES;
        [self buildUI];
    }
    return self;
}

#pragma mark - UI construction

- (NSTextField*)headingLabel:(NSString*)text {
    NSTextField* label = sentinel::label(text, [NSFont systemFontOfSize:13 weight:NSFontWeightSemibold]);
    label.translatesAutoresizingMaskIntoConstraints = NO;
    return label;
}

- (NSButton*)iconButton:(NSString*)symbolName action:(SEL)action tooltip:(NSString*)tooltip {
    NSButton* button = [NSButton buttonWithImage:sentinel::symbol_sized(symbolName, 13, NSFontWeightMedium)
                                         target:self
                                         action:action];
    button.bezelStyle = NSBezelStyleAccessoryBarAction;
    button.bordered = YES;
    button.toolTip = tooltip;
    button.translatesAutoresizingMaskIntoConstraints = NO;
    return button;
}

- (void)buildUI {
    _window = [[NSWindow alloc]
        initWithContentRect:NSMakeRect(0, 0, 1160, 740)
                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                             NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable |
                             NSWindowStyleMaskFullSizeContentView)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    _window.title = @"MacSentinel";
    _window.titleVisibility = NSWindowTitleHidden;
    _window.titlebarAppearsTransparent = YES;
    _window.minSize = NSMakeSize(940, 600);
    _window.releasedWhenClosed = NO;
    _window.delegate = self;
    _window.movableByWindowBackground = YES;
    _window.backgroundColor = sentinel::surface_canvas();
    [_window center];

    NSView* root = _window.contentView;
    root.wantsLayer = YES;
    root.layerContentsRedrawPolicy = NSViewLayerContentsRedrawOnSetNeedsDisplay;

    // ---- frosted sidebar --------------------------------------------------
    NSVisualEffectView* sidebarBox = [[NSVisualEffectView alloc] init];
    sidebarBox.material = NSVisualEffectMaterialSidebar;
    sidebarBox.blendingMode = NSVisualEffectBlendingModeWithinWindow;
    sidebarBox.state = NSVisualEffectStateActive;
    sidebarBox.translatesAutoresizingMaskIntoConstraints = NO;

    NSImageView* brandIcon = [[NSImageView alloc] init];
    brandIcon.image = sentinel::symbol_sized(@"shield.lefthalf.filled", 17, NSFontWeightSemibold);
    brandIcon.contentTintColor = [NSColor labelColor];
    brandIcon.translatesAutoresizingMaskIntoConstraints = NO;

    NSTextField* brand =
        sentinel::label(@"MacSentinel", [NSFont systemFontOfSize:14 weight:NSFontWeightSemibold]);
    brand.translatesAutoresizingMaskIntoConstraints = NO;

    NSString* symbols[] = {@"shield.lefthalf.filled", @"network", @"cpu",
                           @"bolt.horizontal.circle", @"clock.arrow.circlepath"};
    _sidebar = [[NSStackView alloc] init];
    _sidebar.orientation = NSUserInterfaceLayoutOrientationVertical;
    _sidebar.alignment = NSLayoutAttributeLeading;
    _sidebar.spacing = 3;
    _sidebar.translatesAutoresizingMaskIntoConstraints = NO;

    for (NSInteger i = 0; i < 5; ++i) {
        SentinelSidebarRow* row = [[SentinelSidebarRow alloc] initWithFrame:NSZeroRect];
        row.index = i;
        row.target = self;
        row.action = @selector(sidebarTapped:);
        [row setSymbol:sentinel::symbol_sized(symbols[i], 14, NSFontWeightMedium)];
        [row configureTitle:@"" count:-1 tone:SentinelToneNeutral];
        [row.heightAnchor constraintEqualToConstant:34].active = YES;
        [_sidebar addArrangedSubview:row];
        [row.widthAnchor constraintEqualToAnchor:_sidebar.widthAnchor].active = YES;
        [_navRows addObject:row];
    }

    _liveDot = [[NSView alloc] initWithFrame:NSZeroRect];
    _liveDot.wantsLayer = YES;
    _liveDot.layer.cornerRadius = 3.5;
    _liveDot.translatesAutoresizingMaskIntoConstraints = NO;

    _liveLabel = sentinel::label(@"Live · 2s sweep", [NSFont systemFontOfSize:10.5]);
    _liveLabel.textColor = [NSColor secondaryLabelColor];
    _liveLabel.translatesAutoresizingMaskIntoConstraints = NO;

    _canaryLabel = sentinel::label(@"Canary off", [NSFont systemFontOfSize:10.5]);
    _canaryLabel.textColor = [NSColor tertiaryLabelColor];
    _canaryLabel.translatesAutoresizingMaskIntoConstraints = NO;

    NSBox* sidebarHairline = [[NSBox alloc] init];
    sidebarHairline.boxType = NSBoxSeparator;
    sidebarHairline.translatesAutoresizingMaskIntoConstraints = NO;

    [sidebarBox addSubview:brandIcon];
    [sidebarBox addSubview:brand];
    [sidebarBox addSubview:_sidebar];
    [sidebarBox addSubview:sidebarHairline];
    [sidebarBox addSubview:_liveDot];
    [sidebarBox addSubview:_liveLabel];
    [sidebarBox addSubview:_canaryLabel];

    // ---- workspace header -------------------------------------------------
    _workspace = [[NSView alloc] init];
    _workspace.translatesAutoresizingMaskIntoConstraints = NO;

    NSView* header = [[NSView alloc] init];
    header.translatesAutoresizingMaskIntoConstraints = NO;

    _headerTitle = sentinel::label(@"Overview", [NSFont systemFontOfSize:17 weight:NSFontWeightSemibold]);
    _headerTitle.translatesAutoresizingMaskIntoConstraints = NO;

    _headerStatus = [[SentinelBadgeView alloc] initWithFrame:NSZeroRect];
    _headerStatus.translatesAutoresizingMaskIntoConstraints = NO;
    [_headerStatus setTone:SentinelToneSuccess text:@"Starting…"];

    _search = [[NSSearchField alloc] init];
    _search.placeholderString = @"Search app, pid, ip:port, path…";
    _search.delegate = self;
    _search.font = [NSFont systemFontOfSize:12];
    _search.translatesAutoresizingMaskIntoConstraints = NO;

    _refreshButton = [self iconButton:@"arrow.clockwise"
                               action:@selector(refreshTapped:)
                              tooltip:@"Refresh Now (⌘R)"];
    _inspectorToggle = [self iconButton:@"sidebar.right"
                                 action:@selector(toggleInspectorTapped:)
                                tooltip:@"Toggle Inspector (⌥⌘I)"];

    [header addSubview:_headerTitle];
    [header addSubview:_headerStatus];
    [header addSubview:_search];
    [header addSubview:_refreshButton];
    [header addSubview:_inspectorToggle];

    NSBox* headerHairline = [[NSBox alloc] init];
    headerHairline.boxType = NSBoxSeparator;
    headerHairline.translatesAutoresizingMaskIntoConstraints = NO;

    // ---- overview ---------------------------------------------------------
    _overviewScroll = [[NSScrollView alloc] init];
    _overviewScroll.hasVerticalScroller = YES;
    _overviewScroll.drawsBackground = NO;
    _overviewScroll.borderType = NSNoBorder;
    _overviewScroll.autohidesScrollers = YES;
    _overviewScroll.translatesAutoresizingMaskIntoConstraints = NO;
    [_overviewScroll.contentView setDrawsBackground:NO];

    SentinelFlippedView* document = [[SentinelFlippedView alloc] initWithFrame:NSZeroRect];
    document.translatesAutoresizingMaskIntoConstraints = NO;
    _overviewStack = [[NSStackView alloc] init];
    _overviewStack.orientation = NSUserInterfaceLayoutOrientationVertical;
    _overviewStack.alignment = NSLayoutAttributeLeading;
    _overviewStack.spacing = 16;
    _overviewStack.translatesAutoresizingMaskIntoConstraints = NO;
    [document addSubview:_overviewStack];
    _overviewScroll.documentView = document;

    [NSLayoutConstraint activateConstraints:@[
        [_overviewStack.leadingAnchor constraintEqualToAnchor:document.leadingAnchor constant:24],
        [_overviewStack.trailingAnchor constraintEqualToAnchor:document.trailingAnchor constant:-24],
        [_overviewStack.topAnchor constraintEqualToAnchor:document.topAnchor constant:20],
        [_overviewStack.bottomAnchor constraintEqualToAnchor:document.bottomAnchor constant:-20],
        [document.widthAnchor constraintEqualToAnchor:_overviewScroll.contentView.widthAnchor],
    ]];

    // Hero banner.
    _hero = [[SentinelHeroCard alloc] initWithFrame:NSZeroRect];
    _hero.translatesAutoresizingMaskIntoConstraints = NO;
    _hero.ackButton.target = self;
    _hero.ackButton.action = @selector(ackTapped:);
    _hero.reviewButton.target = self;
    _hero.reviewButton.action = @selector(reviewTimelineTapped:);
    [_overviewStack addArrangedSubview:_hero];
    [_hero.widthAnchor constraintEqualToAnchor:_overviewStack.widthAnchor].active = YES;

    // Metric cards.
    NSStackView* cards = [[NSStackView alloc] init];
    cards.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    cards.spacing = 12;
    cards.distribution = NSStackViewDistributionFillEqually;
    [_overviewStack addArrangedSubview:cards];
    [cards.widthAnchor constraintEqualToAnchor:_overviewStack.widthAnchor].active = YES;

    NSString* cardSymbols[] = {@"network", @"signature", @"bolt.horizontal.circle",
                               @"bell.badge"};
    for (NSInteger i = 0; i < 4; ++i) {
        SentinelMetricCard* card = [[SentinelMetricCard alloc] initWithFrame:NSZeroRect];
        card.index = 1 + i;
        card.target = self;
        card.action = @selector(cardTapped:);
        card.translatesAutoresizingMaskIntoConstraints = NO;
        [card configureLabel:@"" symbol:cardSymbols[i] detail:@"" tone:SentinelToneNeutral];
        [cards addArrangedSubview:card];
        [_metricCards addObject:card];
    }

    // Posture.
    NSStackView* postureHeader = [[NSStackView alloc] init];
    postureHeader.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    postureHeader.alignment = NSLayoutAttributeCenterY;
    postureHeader.spacing = 8;
    NSTextField* postureTitle = [self headingLabel:@"Security Posture"];
    _postureChecked = sentinel::label(@"", [NSFont systemFontOfSize:11]);
    _postureChecked.textColor = [NSColor tertiaryLabelColor];
    NSView* spacer = [[NSView alloc] init];
    [spacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
    [postureHeader addArrangedSubview:postureTitle];
    [postureHeader addArrangedSubview:spacer];
    [postureHeader addArrangedSubview:_postureChecked];
    [_overviewStack addArrangedSubview:postureHeader];
    [postureHeader.widthAnchor constraintEqualToAnchor:_overviewStack.widthAnchor].active = YES;

    _postureGrid = [[NSStackView alloc] init];
    _postureGrid.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    _postureGrid.alignment = NSLayoutAttributeTop;
    _postureGrid.spacing = 12;
    _postureGrid.distribution = NSStackViewDistributionFillEqually;
    [_overviewStack addArrangedSubview:_postureGrid];
    [_postureGrid.widthAnchor constraintEqualToAnchor:_overviewStack.widthAnchor].active = YES;

    for (NSInteger column = 0; column < 3; ++column) {
        NSStackView* columnStack = [[NSStackView alloc] init];
        columnStack.orientation = NSUserInterfaceLayoutOrientationVertical;
        columnStack.alignment = NSLayoutAttributeLeading;
        columnStack.spacing = 12;
        for (NSInteger row = 0; row < 2; ++row) {
            SentinelPostureTile* tile = [[SentinelPostureTile alloc] initWithFrame:NSZeroRect];
            tile.translatesAutoresizingMaskIntoConstraints = NO;
            [tile configureTitle:@"" detail:@"" symbol:@"questionmark" status:@"—"
                            tone:SentinelToneNeutral];
            [columnStack addArrangedSubview:tile];
            [tile.widthAnchor constraintEqualToAnchor:columnStack.widthAnchor].active = YES;
            [_postureTiles addObject:tile];
        }
        [_postureGrid addArrangedSubview:columnStack];
    }

    // Recent activity.
    NSStackView* recentHeader = [[NSStackView alloc] init];
    recentHeader.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    recentHeader.alignment = NSLayoutAttributeCenterY;
    recentHeader.spacing = 8;
    NSTextField* recentTitle = [self headingLabel:@"Recent Activity"];
    NSButton* viewAll = [NSButton buttonWithTitle:@"View All →" target:self
                                           action:@selector(viewAllTapped:)];
    viewAll.bezelStyle = NSBezelStyleInline;
    viewAll.bordered = NO;
    viewAll.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
    viewAll.contentTintColor = [NSColor controlAccentColor];
    NSView* recentSpacer = [[NSView alloc] init];
    [recentSpacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
    [recentHeader addArrangedSubview:recentTitle];
    [recentHeader addArrangedSubview:recentSpacer];
    [recentHeader addArrangedSubview:viewAll];
    [_overviewStack addArrangedSubview:recentHeader];
    [recentHeader.widthAnchor constraintEqualToAnchor:_overviewStack.widthAnchor].active = YES;

    SentinelSurfaceView* recentCard = [[SentinelSurfaceView alloc] initWithFrame:NSZeroRect];
    recentCard.cornerRadius = 11;
    recentCard.translatesAutoresizingMaskIntoConstraints = NO;
    _recentStack = [[NSStackView alloc] init];
    _recentStack.orientation = NSUserInterfaceLayoutOrientationVertical;
    _recentStack.alignment = NSLayoutAttributeLeading;
    _recentStack.spacing = 0;
    _recentStack.translatesAutoresizingMaskIntoConstraints = NO;
    [recentCard addSubview:_recentStack];
    [NSLayoutConstraint activateConstraints:@[
        [_recentStack.leadingAnchor constraintEqualToAnchor:recentCard.leadingAnchor constant:5],
        [_recentStack.trailingAnchor constraintEqualToAnchor:recentCard.trailingAnchor constant:-5],
        [_recentStack.topAnchor constraintEqualToAnchor:recentCard.topAnchor constant:5],
        [_recentStack.bottomAnchor constraintEqualToAnchor:recentCard.bottomAnchor constant:-5],
    ]];
    [_overviewStack addArrangedSubview:recentCard];
    [recentCard.widthAnchor constraintEqualToAnchor:_overviewStack.widthAnchor].active = YES;

    // Footer.
    NSStackView* footer = [[NSStackView alloc] init];
    footer.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    footer.alignment = NSLayoutAttributeCenterY;
    footer.spacing = 12;
    _baselineLabel = sentinel::label(@"", [NSFont systemFontOfSize:10.5]);
    _baselineLabel.textColor = [NSColor tertiaryLabelColor];
    _baselineLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    NSButton* reset = [NSButton buttonWithTitle:@"Reset & Re-baseline…"
                                         target:self
                                         action:@selector(rebaselineTapped:)];
    reset.bezelStyle = NSBezelStyleRounded;
    reset.controlSize = NSControlSizeSmall;
    reset.font = [NSFont systemFontOfSize:11];
    reset.image = sentinel::symbol_sized(@"arrow.counterclockwise", 10, NSFontWeightMedium);
    reset.imagePosition = NSImageLeading;
    NSView* footerSpacer = [[NSView alloc] init];
    [footerSpacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
    [footer addArrangedSubview:_baselineLabel];
    [footer addArrangedSubview:footerSpacer];
    [footer addArrangedSubview:reset];
    [_overviewStack addArrangedSubview:footer];
    [footer.widthAnchor constraintEqualToAnchor:_overviewStack.widthAnchor].active = YES;

    // ---- table area -------------------------------------------------------
    _tableArea = [[NSView alloc] init];
    _tableArea.translatesAutoresizingMaskIntoConstraints = NO;

    _chipsBar = [[NSView alloc] init];
    _chipsBar.translatesAutoresizingMaskIntoConstraints = NO;

    _chipRow = [[NSStackView alloc] init];
    _chipRow.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    _chipRow.alignment = NSLayoutAttributeCenterY;
    _chipRow.spacing = 6;
    _chipRow.translatesAutoresizingMaskIntoConstraints = NO;

    _resultCount = sentinel::label(@"", [NSFont monospacedDigitSystemFontOfSize:11
                                                                        weight:NSFontWeightRegular]);
    _resultCount.textColor = [NSColor tertiaryLabelColor];
    _resultCount.alignment = NSTextAlignmentRight;
    _resultCount.translatesAutoresizingMaskIntoConstraints = NO;

    [_chipsBar addSubview:_chipRow];
    [_chipsBar addSubview:_resultCount];

    _tableContainer = [[NSView alloc] init];
    _tableContainer.translatesAutoresizingMaskIntoConstraints = NO;

    _table = [[NSTableView alloc] init];
    _table.style = NSTableViewStyleFullWidth;
    _table.rowHeight = 32;
    _table.intercellSpacing = NSMakeSize(0, 0);
    _table.usesAlternatingRowBackgroundColors = NO;
    _table.backgroundColor = [NSColor clearColor];
    _table.allowsMultipleSelection = NO;
    _table.columnAutoresizingStyle = NSTableViewLastColumnOnlyAutoresizingStyle;
    _table.dataSource = self;
    _table.delegate = self;
    _table.target = self;
    _table.doubleAction = @selector(rowActivated:);

    _tableScroll = [[NSScrollView alloc] init];
    _tableScroll.hasVerticalScroller = YES;
    _tableScroll.hasHorizontalScroller = NO;
    _tableScroll.autohidesScrollers = YES;
    _tableScroll.drawsBackground = NO;
    _tableScroll.borderType = NSNoBorder;
    _tableScroll.documentView = _table;
    _tableScroll.translatesAutoresizingMaskIntoConstraints = NO;

    _emptyOverlay = [[NSView alloc] init];
    _emptyOverlay.translatesAutoresizingMaskIntoConstraints = NO;

    NSImageView* emptyIcon = [[NSImageView alloc] init];
    emptyIcon.image = sentinel::symbol_sized(@"magnifyingglass", 22, NSFontWeightLight);
    emptyIcon.contentTintColor = [NSColor tertiaryLabelColor];
    emptyIcon.translatesAutoresizingMaskIntoConstraints = NO;

    NSTextField* emptyTitle =
        sentinel::label(@"No matching items", [NSFont systemFontOfSize:13 weight:NSFontWeightSemibold]);
    emptyTitle.alignment = NSTextAlignmentCenter;

    NSTextField* emptyBody = sentinel::label(@"Try clearing the filter or the search field.",
                                             [NSFont systemFontOfSize:11.5]);
    emptyBody.textColor = [NSColor secondaryLabelColor];
    emptyBody.alignment = NSTextAlignmentCenter;

    NSStackView* emptyStack = [NSStackView stackViewWithViews:@[ emptyIcon, emptyTitle, emptyBody ]];
    emptyStack.orientation = NSUserInterfaceLayoutOrientationVertical;
    emptyStack.alignment = NSLayoutAttributeCenterX;
    emptyStack.spacing = 7;
    emptyStack.translatesAutoresizingMaskIntoConstraints = NO;
    [_emptyOverlay addSubview:emptyStack];

    [NSLayoutConstraint activateConstraints:@[
        [emptyStack.centerXAnchor constraintEqualToAnchor:_emptyOverlay.centerXAnchor],
        [emptyStack.centerYAnchor constraintEqualToAnchor:_emptyOverlay.centerYAnchor
                                             constant:-16],
    ]];

    [_tableContainer addSubview:_tableScroll];
    [_tableContainer addSubview:_emptyOverlay];
    [NSLayoutConstraint activateConstraints:@[
        [_tableScroll.leadingAnchor constraintEqualToAnchor:_tableContainer.leadingAnchor],
        [_tableScroll.trailingAnchor constraintEqualToAnchor:_tableContainer.trailingAnchor],
        [_tableScroll.topAnchor constraintEqualToAnchor:_tableContainer.topAnchor],
        [_tableScroll.bottomAnchor constraintEqualToAnchor:_tableContainer.bottomAnchor],
        [_emptyOverlay.leadingAnchor constraintEqualToAnchor:_tableContainer.leadingAnchor],
        [_emptyOverlay.trailingAnchor constraintEqualToAnchor:_tableContainer.trailingAnchor],
        [_emptyOverlay.topAnchor constraintEqualToAnchor:_tableContainer.topAnchor],
        [_emptyOverlay.bottomAnchor constraintEqualToAnchor:_tableContainer.bottomAnchor],
    ]];

    [_tableArea addSubview:_chipsBar];
    [_tableArea addSubview:_tableContainer];

    // ---- inspector --------------------------------------------------------
    _inspector = [[SentinelInspectorView alloc] initWithFrame:NSZeroRect];

    _inspectorDivider = [[NSBox alloc] init];
    _inspectorDivider.boxType = NSBoxSeparator;
    _inspectorDivider.translatesAutoresizingMaskIntoConstraints = NO;

    [root addSubview:sidebarBox];
    [root addSubview:_workspace];
    [_workspace addSubview:header];
    [_workspace addSubview:headerHairline];
    [_workspace addSubview:_overviewScroll];
    [_workspace addSubview:_tableArea];
    [_workspace addSubview:_inspectorDivider];
    [_workspace addSubview:_inspector];

    _inspectorWidth = [_inspector.widthAnchor constraintEqualToConstant:316];
    _inspectorWidth.active = YES;

    [NSLayoutConstraint activateConstraints:@[
        // Sidebar.
        [sidebarBox.leadingAnchor constraintEqualToAnchor:root.leadingAnchor],
        [sidebarBox.topAnchor constraintEqualToAnchor:root.topAnchor],
        [sidebarBox.bottomAnchor constraintEqualToAnchor:root.bottomAnchor],
        [sidebarBox.widthAnchor constraintEqualToConstant:218],

        [brandIcon.leadingAnchor constraintEqualToAnchor:sidebarBox.leadingAnchor constant:20],
        [brandIcon.topAnchor constraintEqualToAnchor:sidebarBox.topAnchor constant:52],
        [brandIcon.widthAnchor constraintEqualToConstant:19],
        [brandIcon.heightAnchor constraintEqualToConstant:19],
        [brand.leadingAnchor constraintEqualToAnchor:brandIcon.trailingAnchor constant:8],
        [brand.centerYAnchor constraintEqualToAnchor:brandIcon.centerYAnchor],

        [_sidebar.leadingAnchor constraintEqualToAnchor:sidebarBox.leadingAnchor constant:12],
        [_sidebar.trailingAnchor constraintEqualToAnchor:sidebarBox.trailingAnchor constant:-12],
        [_sidebar.topAnchor constraintEqualToAnchor:brandIcon.bottomAnchor constant:18],

        [sidebarHairline.leadingAnchor constraintEqualToAnchor:sidebarBox.leadingAnchor
                                                      constant:16],
        [sidebarHairline.trailingAnchor constraintEqualToAnchor:sidebarBox.trailingAnchor
                                                       constant:-16],
        [sidebarHairline.bottomAnchor constraintEqualToAnchor:_liveLabel.topAnchor constant:-12],

        [_liveDot.leadingAnchor constraintEqualToAnchor:sidebarBox.leadingAnchor constant:20],
        [_liveDot.centerYAnchor constraintEqualToAnchor:_liveLabel.centerYAnchor],
        [_liveDot.widthAnchor constraintEqualToConstant:7],
        [_liveDot.heightAnchor constraintEqualToConstant:7],
        [_liveLabel.leadingAnchor constraintEqualToAnchor:_liveDot.trailingAnchor constant:7],
        [_liveLabel.trailingAnchor constraintLessThanOrEqualToAnchor:sidebarBox.trailingAnchor
                                                            constant:-12],
        [_canaryLabel.leadingAnchor constraintEqualToAnchor:sidebarBox.leadingAnchor constant:20],
        [_canaryLabel.topAnchor constraintEqualToAnchor:_liveLabel.bottomAnchor constant:2],
        [_canaryLabel.bottomAnchor constraintEqualToAnchor:sidebarBox.bottomAnchor constant:-16],

        // Workspace.
        [_workspace.leadingAnchor constraintEqualToAnchor:sidebarBox.trailingAnchor],
        [_workspace.trailingAnchor constraintEqualToAnchor:root.trailingAnchor],
        [_workspace.topAnchor constraintEqualToAnchor:root.topAnchor],
        [_workspace.bottomAnchor constraintEqualToAnchor:root.bottomAnchor],

        // Header.
        [header.leadingAnchor constraintEqualToAnchor:_workspace.leadingAnchor],
        [header.trailingAnchor constraintEqualToAnchor:_workspace.trailingAnchor],
        [header.topAnchor constraintEqualToAnchor:_workspace.topAnchor],
        [header.heightAnchor constraintEqualToConstant:54],

        [_headerTitle.leadingAnchor constraintEqualToAnchor:header.leadingAnchor constant:22],
        [_headerTitle.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [_headerStatus.leadingAnchor constraintEqualToAnchor:_headerTitle.trailingAnchor
                                                    constant:10],
        [_headerStatus.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],

        [_inspectorToggle.trailingAnchor constraintEqualToAnchor:header.trailingAnchor
                                                        constant:-18],
        [_inspectorToggle.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [_refreshButton.trailingAnchor constraintEqualToAnchor:_inspectorToggle.leadingAnchor
                                                      constant:-6],
        [_refreshButton.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [_search.trailingAnchor constraintEqualToAnchor:_refreshButton.leadingAnchor constant:-10],
        [_search.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [_search.widthAnchor constraintEqualToConstant:240],
        [_headerStatus.trailingAnchor constraintLessThanOrEqualToAnchor:_search.leadingAnchor
                                                               constant:-12],

        [headerHairline.leadingAnchor constraintEqualToAnchor:_workspace.leadingAnchor],
        [headerHairline.trailingAnchor constraintEqualToAnchor:_workspace.trailingAnchor],
        [headerHairline.topAnchor constraintEqualToAnchor:header.bottomAnchor],
        [headerHairline.heightAnchor constraintEqualToConstant:1],

        // Inspector.
        [_inspector.trailingAnchor constraintEqualToAnchor:_workspace.trailingAnchor],
        [_inspector.topAnchor constraintEqualToAnchor:headerHairline.bottomAnchor],
        [_inspector.bottomAnchor constraintEqualToAnchor:_workspace.bottomAnchor],

        [_inspectorDivider.trailingAnchor constraintEqualToAnchor:_inspector.leadingAnchor],
        [_inspectorDivider.topAnchor constraintEqualToAnchor:headerHairline.bottomAnchor],
        [_inspectorDivider.bottomAnchor constraintEqualToAnchor:_workspace.bottomAnchor],
        [_inspectorDivider.widthAnchor constraintEqualToConstant:1],

        // Overview.
        [_overviewScroll.leadingAnchor constraintEqualToAnchor:_workspace.leadingAnchor],
        [_overviewScroll.trailingAnchor constraintEqualToAnchor:_inspectorDivider.leadingAnchor],
        [_overviewScroll.topAnchor constraintEqualToAnchor:headerHairline.bottomAnchor],
        [_overviewScroll.bottomAnchor constraintEqualToAnchor:_workspace.bottomAnchor],

        // Table.
        [_tableArea.leadingAnchor constraintEqualToAnchor:_workspace.leadingAnchor],
        [_tableArea.trailingAnchor constraintEqualToAnchor:_inspectorDivider.leadingAnchor],
        [_tableArea.topAnchor constraintEqualToAnchor:headerHairline.bottomAnchor],
        [_tableArea.bottomAnchor constraintEqualToAnchor:_workspace.bottomAnchor],

        [_chipsBar.leadingAnchor constraintEqualToAnchor:_tableArea.leadingAnchor],
        [_chipsBar.trailingAnchor constraintEqualToAnchor:_tableArea.trailingAnchor],
        [_chipsBar.topAnchor constraintEqualToAnchor:_tableArea.topAnchor],
        [_chipsBar.heightAnchor constraintEqualToConstant:46],

        [_chipRow.leadingAnchor constraintEqualToAnchor:_chipsBar.leadingAnchor constant:20],
        [_chipRow.centerYAnchor constraintEqualToAnchor:_chipsBar.centerYAnchor],
        [_chipRow.trailingAnchor constraintLessThanOrEqualToAnchor:_resultCount.leadingAnchor
                                                          constant:-12],
        [_resultCount.trailingAnchor constraintEqualToAnchor:_chipsBar.trailingAnchor
                                                     constant:-22],
        [_resultCount.centerYAnchor constraintEqualToAnchor:_chipsBar.centerYAnchor],

        [_tableContainer.leadingAnchor constraintEqualToAnchor:_tableArea.leadingAnchor
                                                      constant:12],
        [_tableContainer.trailingAnchor constraintEqualToAnchor:_tableArea.trailingAnchor
                                                       constant:-12],
        [_tableContainer.topAnchor constraintEqualToAnchor:_chipsBar.bottomAnchor],
        [_tableContainer.bottomAnchor constraintEqualToAnchor:_tableArea.bottomAnchor],
    ]];

    [self updateSidebarHighlight:0];
    [_inspector showHint:@"Select a row to inspect it."];
    _overviewScroll.hidden = NO;
    _tableArea.hidden = YES;
}

#pragma mark - actions

- (void)refreshTapped:(id)sender {
    (void)sender;
    if (self.owner) self.owner->request_refresh();
}

- (void)sidebarTapped:(SentinelSidebarRow*)sender {
    if (self.owner) self.owner->select(static_cast<int>(sender.index));
}

- (void)cardTapped:(SentinelMetricCard*)sender {
    if (self.owner) self.owner->select(static_cast<int>(sender.index));
}

- (void)chipTapped:(SentinelChipButton*)sender {
    if (self.owner) self.owner->set_filter(static_cast<int>(sender.index));
}

- (void)ackTapped:(id)sender {
    (void)sender;
    if (self.owner) self.owner->acknowledge();
}

- (void)reviewTimelineTapped:(id)sender {
    (void)sender;
    if (self.owner) self.owner->select(4);
}

- (void)viewAllTapped:(id)sender {
    (void)sender;
    if (self.owner) self.owner->select(4);
}

- (void)toggleInspectorTapped:(id)sender {
    (void)sender;
    if (self.owner) self.owner->toggle_inspector();
}

- (void)rowActivated:(id)sender {
    (void)sender;
    if (self.owner && _table.selectedRow >= 0) {
        self.owner->reveal_row(static_cast<int>(_table.selectedRow));
    }
}

- (void)recentRowTapped:(SentinelActivityRow*)sender {
    if (self.owner) self.owner->focus_event(sender.eventID);
}

- (void)rebaselineTapped:(id)sender {
    (void)sender;
    NSAlert* alert = [[NSAlert alloc] init];
    alert.messageText = @"Re-seed every baseline?";
    alert.informativeText =
        @"Current files, connections, DNS servers and keychain hashes become the new normal. "
        @"Existing alerts are kept.";
    [alert addButtonWithTitle:@"Re-baseline"];
    [alert addButtonWithTitle:@"Cancel"];
    if ([alert runModal] == NSAlertFirstButtonReturn && self.owner) self.owner->rebaseline();
}

- (void)focusSearchField {
    if (self.owner && self.owner->tab == 0) self.owner->select(4);
    [_window makeFirstResponder:_search];
}

- (NSWindow*)window {
    return _window;
}

- (void)toggleInspectorPane {
    _inspectorVisible = !_inspectorVisible;
    _inspectorToggle.enabled = YES;
    if (self.owner) self.owner->rebuild();
}

- (void)selectTableRow:(NSInteger)row {
    if (row < 0 || row >= (NSInteger)_rowCells.count) return;
    [_table selectRowIndexes:[NSIndexSet indexSetWithIndex:(NSUInteger)row]
        byExtendingSelection:NO];
    [_table scrollRowToVisible:row];
    if (self.owner) self.owner->handle_selection(static_cast<int>(row));
}

#pragma mark - search field

- (void)controlTextDidChange:(NSNotification*)notification {
    (void)notification;
    if (self.owner) self.owner->set_query(_search.stringValue);
}

#pragma mark - table data source / delegate

- (NSInteger)numberOfRowsInTableView:(NSTableView*)tableView {
    (void)tableView;
    return (NSInteger)_rowCells.count;
}

- (NSView*)tableView:(NSTableView*)tableView
    viewForTableColumn:(NSTableColumn*)column
                   row:(NSInteger)rowIndex {
    SentinelTableViewCell* cell = [tableView makeViewWithIdentifier:column.identifier owner:self];
    if (!cell) {
        cell = [[SentinelTableViewCell alloc] initWithFrame:NSMakeRect(0, 0, 120, 28)];
        cell.identifier = column.identifier;
    }

    const NSInteger columnIndex = (NSInteger)[tableView.tableColumns indexOfObject:column];
    NSArray<NSString*>* cells = _rowCells[(NSUInteger)rowIndex];
    NSString* text = columnIndex < (NSInteger)cells.count ? cells[(NSUInteger)columnIndex] : @"";

    NSString* kind = columnIndex < (NSInteger)_rowKinds.count ? _rowKinds[(NSUInteger)columnIndex]
                                                             : @"text";
    const NSInteger rowTone = rowIndex < (NSInteger)_rowTones.count
                                  ? _rowTones[(NSUInteger)rowIndex].integerValue
                                  : 0;
    SentinelTone tone = SentinelToneNeutral;
    if ([kind isEqualToString:@"badge"]) {
        tone = [self badgeToneForText:text];
    } else if (rowTone == 2) {
        tone = SentinelToneDanger;
    } else if (rowTone == 1) {
        tone = SentinelToneWarning;
    } else if (rowTone == 3) {
        tone = SentinelToneInfo;
    }

    [cell configureKind:kind text:text tone:tone];
    return cell;
}

- (SentinelTone)badgeToneForText:(NSString*)text {
    if ([text isEqualToString:@"Apple"] || [text isEqualToString:@"Matched"] ||
        [text isEqualToString:@"Trust"]) {
        return SentinelToneSuccess;
    }
    if ([text isEqualToString:@"Signed"] || [text isEqualToString:@"OUT"] ||
        [text isEqualToString:@"Network"] || [text isEqualToString:@"DNS"]) {
        return SentinelToneInfo;
    }
    if ([text isEqualToString:@"LISTEN"] || [text isEqualToString:@"Listener"]) {
        return SentinelTonePurple;
    }
    if ([text isEqualToString:@"Unsigned"] || [text isEqualToString:@"Modified"] ||
        [text isEqualToString:@"Missing target"]) {
        return SentinelToneWarning;
    }
    if ([text isEqualToString:@"Canary"]) return SentinelToneDanger;
    return SentinelToneNeutral;
}

- (void)tableViewSelectionDidChange:(NSNotification*)notification {
    (void)notification;
    if (self.owner && _table.selectedRow >= 0) {
        self.owner->handle_selection(static_cast<int>(_table.selectedRow));
    }
}

#pragma mark - sidebar

- (void)updateSidebarHighlight:(NSInteger)selected {
    _selectedTab = selected;
    for (SentinelSidebarRow* row in _navRows) [row setActive:row.index == selected];
}

#pragma mark - updates

- (void)applyTab:(NSInteger)tab
         sidebar:(NSArray<NSDictionary*>*)sidebar
         filters:(NSArray<NSString*>*)filters
        selected:(NSInteger)selected
         columns:(NSArray<NSDictionary*>*)columns
            rows:(NSArray<NSArray<NSString*>*>*)rows
           tones:(NSArray<NSNumber*>*)tones
            keys:(NSArray<NSString*>*)keys
     resultCount:(NSString*)resultCount
     showOverview:(BOOL)overview
           query:(NSString*)query
           title:(NSString*)title
          status:(NSString*)status
      statusTone:(SentinelTone)statusTone {
    for (NSUInteger i = 0; i < _navRows.count; ++i) {
        NSDictionary* entry = i < sidebar.count ? sidebar[i] : nil;
        NSString* rowTitle = entry[@"title"] ?: @"";
        const NSInteger count = entry[@"count"] ? [entry[@"count"] integerValue] : -1;
        const SentinelTone tone = entry[@"tone"]
                                      ? (SentinelTone)[entry[@"tone"] integerValue]
                                      : SentinelToneNeutral;
        [_navRows[i] configureTitle:rowTitle count:count tone:tone];
    }
    [self updateSidebarHighlight:tab];

    _headerTitle.stringValue = title ?: @"";
    [_headerStatus setTone:statusTone text:status ?: @""];

    // Chips: only rebuild when the titles change so hover states survive ticks.
    if (![_chipTitles isEqualToArray:filters]) {
        _chipTitles = [filters copy];
        for (SentinelChipButton* chip in _chips) [chip removeFromSuperview];
        [_chips removeAllObjects];
        for (NSUInteger i = 0; i < filters.count; ++i) {
            SentinelChipButton* chip = [[SentinelChipButton alloc] initWithFrame:NSZeroRect];
            chip.index = (NSInteger)i;
            chip.target = self;
            chip.action = @selector(chipTapped:);
            chip.titleText = filters[i];
            [chip.heightAnchor constraintEqualToConstant:24].active = YES;
            [_chipRow addArrangedSubview:chip];
            [_chips addObject:chip];
        }
    }
    for (SentinelChipButton* chip in _chips) chip.chosen = chip.index == selected;

    _resultCount.stringValue = resultCount ?: @"";

    // Columns: rebuilding them resets widths and scroll position, so only on tab change.
    if (_builtTableTab != tab) {
        _builtTableTab = tab;
        while (_table.tableColumns.count > 0) {
            [_table removeTableColumn:_table.tableColumns.lastObject];
        }
        NSMutableArray<NSString*>* kinds = [NSMutableArray array];
        for (NSUInteger i = 0; i < columns.count; ++i) {
            NSDictionary* spec = columns[i];
            NSTableColumn* column =
                [[NSTableColumn alloc] initWithIdentifier:[NSString stringWithFormat:@"c%lu",
                                                                                    (unsigned long)i]];
            column.title = spec[@"header"] ?: @"";
            column.width = [spec[@"width"] doubleValue];
            column.minWidth = 36;
            column.resizingMask =
                (i + 1 == columns.count)
                    ? (NSTableColumnAutoresizingMask | NSTableColumnUserResizingMask)
                    : NSTableColumnUserResizingMask;
            [_table addTableColumn:column];
            [kinds addObject:spec[@"kind"] ?: @"text"];
        }
        _rowKinds = kinds;
    }

    NSString* previous = nil;
    if (_table.selectedRow >= 0 && _table.selectedRow < (NSInteger)_rowKeys.count) {
        previous = _rowKeys[(NSUInteger)_table.selectedRow];
    }

    _rowCells = rows;
    _rowTones = tones;
    _rowKeys = keys;
    [_table reloadData];

    if (previous) {
        const NSUInteger index = [keys indexOfObject:previous];
        if (index != NSNotFound && index < (NSUInteger)_table.numberOfRows) {
            [_table selectRowIndexes:[NSIndexSet indexSetWithIndex:index]
                byExtendingSelection:NO];
        }
    }

    _overviewScroll.hidden = !overview;
    _tableArea.hidden = overview;
    _search.hidden = overview;
    // Keep the user's own capitalisation while typing; only sync when the
    // query was changed programmatically (e.g. opening an event clears it).
    if (![[_search.stringValue lowercaseString] isEqualToString:query ?: @""]) {
        _search.stringValue = query ?: @"";
    }

    const BOOL showInspector = !overview && _inspectorVisible;
    _inspector.hidden = !showInspector;
    _inspectorDivider.hidden = !showInspector;
    _inspectorWidth.constant = showInspector ? 316 : 0;
    _inspectorToggle.hidden = overview;

    if (overview) {
        [self clearInspector];
        return;
    }

    _emptyOverlay.hidden = rows.count > 0;

    const NSInteger selectedRow = _table.selectedRow;
    if (selectedRow >= 0 && selectedRow < (NSInteger)rows.count && self.owner) {
        self.owner->handle_selection(static_cast<int>(selectedRow));
    } else {
        [self clearInspector];
    }
}

- (void)applyTelemetryLive:(NSString*)live
                    canary:(NSString*)canary
                      tone:(SentinelTone)tone {
    _liveLabel.stringValue = live ?: @"";
    _canaryLabel.stringValue = canary ?: @"";
    _liveTone = tone;
    [_liveDot setNeedsDisplay:YES];
    [self updateLiveDot];
}

- (void)applyBanner:(NSString*)headline
             detail:(NSString*)detail
               tone:(SentinelTone)tone
          hasUnread:(BOOL)hasUnread {
    [_hero configureHeadline:headline detail:detail tone:tone hasUnread:hasUnread];
}

- (void)applyCards:(NSArray<NSDictionary*>*)cards {
    for (NSUInteger i = 0; i < _metricCards.count; ++i) {
        NSDictionary* card = i < cards.count ? cards[i] : nil;
        SentinelMetricCard* view = _metricCards[i];
        view.valueText = card[@"value"] ?: @"0";
        [view configureLabel:card[@"label"] ?: @""
                      symbol:card[@"symbol"] ?: @"circle"
                      detail:card[@"detail"] ?: @""
                        tone:card[@"tone"] ? (SentinelTone)[card[@"tone"] integerValue]
                                           : SentinelToneNeutral];
    }
}

- (void)applyPosture:(NSArray<NSDictionary*>*)tiles checked:(NSString*)checked {
    _postureChecked.stringValue = checked ?: @"";
    for (NSUInteger i = 0; i < _postureTiles.count; ++i) {
        NSDictionary* tile = i < tiles.count ? tiles[i] : nil;
        [_postureTiles[i] configureTitle:tile[@"title"] ?: @""
                                 detail:tile[@"detail"] ?: @""
                                 symbol:tile[@"symbol"] ?: @"circle"
                                 status:tile[@"status"] ?: @"—"
                                   tone:tile[@"tone"] ? (SentinelTone)[tile[@"tone"] integerValue]
                                                      : SentinelToneNeutral];
    }
}

- (void)applyRecent:(NSArray<NSDictionary*>*)rows {
    for (NSView* view in [_recentStack.arrangedSubviews copy]) [view removeFromSuperview];

    if (rows.count == 0) {
        NSTextField* empty = sentinel::label(@"No events recorded yet.",
                                            [NSFont systemFontOfSize:11.5]);
        empty.textColor = [NSColor secondaryLabelColor];
        empty.translatesAutoresizingMaskIntoConstraints = NO;
        NSView* holder = [[NSView alloc] init];
        holder.translatesAutoresizingMaskIntoConstraints = NO;
        [holder addSubview:empty];
        [NSLayoutConstraint activateConstraints:@[
            [empty.leadingAnchor constraintEqualToAnchor:holder.leadingAnchor constant:14],
            [empty.centerYAnchor constraintEqualToAnchor:holder.centerYAnchor],
            [holder.heightAnchor constraintEqualToConstant:52],
        ]];
        [_recentStack addArrangedSubview:holder];
        [holder.widthAnchor constraintEqualToAnchor:_recentStack.widthAnchor].active = YES;
        return;
    }

    for (NSUInteger i = 0; i < rows.count; ++i) {
        NSDictionary* entry = rows[i];
        SentinelActivityRow* row = [[SentinelActivityRow alloc] initWithFrame:NSZeroRect];
        row.translatesAutoresizingMaskIntoConstraints = NO;
        row.eventID = [entry[@"id"] longLongValue];
        row.target = self;
        row.action = @selector(recentRowTapped:);
        [row configureTitle:entry[@"title"] ?: @""
                    summary:entry[@"summary"] ?: @""
                       time:entry[@"time"] ?: @""
                       tone:entry[@"tone"] ? (SentinelTone)[entry[@"tone"] integerValue]
                                          : SentinelToneNeutral];
        [row.heightAnchor constraintEqualToConstant:46].active = YES;
        [_recentStack addArrangedSubview:row];
        [row.widthAnchor constraintEqualToAnchor:_recentStack.widthAnchor].active = YES;
    }
}

- (void)applyBaseline:(NSString*)text {
    _baselineLabel.stringValue = text ?: @"";
}

- (void)showInspector:(const sentinel::InspectorModel*)model {
    [_inspector showModel:model];
}

- (void)clearInspector {
    [_inspector showHint:@"Select a row to inspect it."];
}

- (NSString*)debugState {
    NSMutableArray<NSString*>* cards = [NSMutableArray array];
    for (SentinelMetricCard* card in _metricCards) [cards addObject:card.valueText ?: @"0"];
    NSMutableArray<NSString*>* sidebar = [NSMutableArray array];
    for (SentinelSidebarRow* row in _navRows) [sidebar addObject:row.titleText ?: @""];
    return [NSString stringWithFormat:@"visible=%d tab=%ld rows=%lu cards=[%@] nav=[%@] banner=%@",
                                      _window.visible, (long)_selectedTab,
                                      (unsigned long)_rowCells.count,
                                      [cards componentsJoinedByString:@","],
                                      [sidebar componentsJoinedByString:@" | "],
                                      _hero.headlineLabel.stringValue ?: @""];
}

#pragma mark - window

- (void)windowWillClose:(NSNotification*)notification {
    (void)notification;
    if (self.owner && self.owner->on_close) self.owner->on_close();
}

- (void)updateLiveDot {
    NSAppearance* appearance = self.window.effectiveAppearance ?: [NSApp effectiveAppearance];
    [appearance performAsCurrentDrawingAppearance:^{
        _liveDot.layer.backgroundColor = sentinel::tone_color(_liveTone).CGColor;
    }];
}

@end

namespace sentinel {

void MainWindow::Impl::select(int index) {
    if (index < 0 || index > 4) return;
    tab = index;
    filter = 0;
    query.clear();
    last_overview_build = 0;
    [ctrl clearInspector];
    rebuild();
}

void MainWindow::Impl::set_filter(int index) {
    filter = index;
    rebuild();
}

void MainWindow::Impl::set_query(NSString* text) {
    query = text.length ? lower(std::string([text UTF8String] ?: "")) : "";
    rebuild();
}

void MainWindow::Impl::toggle_inspector() {
    [ctrl toggleInspectorPane];
}

void MainWindow::Impl::handle_selection(int index) {
    if (index < 0 || index >= static_cast<int>(rows.size())) {
        [ctrl clearInspector];
        return;
    }
    [ctrl showInspector:&rows[static_cast<size_t>(index)].model];
}

void MainWindow::Impl::reveal_row(int index) {
    if (index < 0 || index >= static_cast<int>(rows.size())) return;
    reveal_in_finder(rows[static_cast<size_t>(index)].model.reveal_path);
}

void MainWindow::Impl::focus_event(int64_t event_id) {
    tab = 4;
    filter = 0;
    query.clear();
    last_overview_build = 0;
    rebuild();
    for (size_t i = 0; i < rows.size(); ++i) {
        if (rows[i].event_id == event_id) {
            [ctrl selectTableRow:static_cast<NSInteger>(i)];
            return;
        }
    }
}

void MainWindow::Impl::rebuild() {
    pull_data();
    const int current_tab = tab;
    const size_t filter_index = current_tab >= 1 ? static_cast<size_t>(current_tab - 1) : 0;
    const std::vector<std::string>& tab_filters = kFilters[filter_index];
    if (filter >= static_cast<int>(tab_filters.size())) filter = 0;

    std::vector<Row> all;
    switch (current_tab) {
        case 1: all = build_network(data, filter); break;
        case 2: all = build_processes(data, filter); break;
        case 3: all = build_guarded(data, filter); break;
        case 4: all = build_events(data, filter); break;
        default: break;
    }

    const size_t unfiltered = all.size();
    rows.clear();
    for (Row& row : all) {
        if (matches_query(row, query)) rows.push_back(std::move(row));
    }

    // ---- sidebar --------------------------------------------------------
    int connections = 0;
    int listeners = 0;
    if (data.live) {
        for (const ActiveSocket& socket : data.live->sockets) {
            if (socket.endpoint.listening) {
                ++listeners;
            } else {
                ++connections;
            }
        }
    }
    const int watched = data.guarded ? static_cast<int>(data.guarded->size()) : 0;
    const int unread = unread_count();

    NSMutableArray<NSDictionary*>* sidebar = [NSMutableArray array];
    auto nav = [&](const char* title, int count, SentinelTone tone) {
        [sidebar addObject:@{
            @"title" : ns(title),
            @"count" : @(count),
            @"tone" : @(tone)
        }];
    };
    nav("Overview", -1, SentinelToneNeutral);
    nav("Network", connections + listeners, SentinelToneNeutral);
    nav("Processes", data.live ? static_cast<int>(data.live->processes.size()) : 0,
        SentinelToneNeutral);
    nav("Startup & Files", watched, SentinelToneNeutral);
    nav("Timeline", unread, has_unread_critical() ? SentinelToneDanger
                                                  : unread > 0 ? SentinelToneInfo
                                                               : SentinelToneNeutral);

    NSMutableArray<NSString*>* filters = [NSMutableArray array];
    for (const std::string& name : tab_filters) [filters addObject:ns(name)];

    // ---- columns --------------------------------------------------------
    NSMutableArray<NSDictionary*>* columns = [NSMutableArray array];
    auto column = [&](const char* header, double width, const char* kind) {
        [columns addObject:@{
            @"header" : ns(header),
            @"width" : @(width),
            @"kind" : ns(kind)
        }];
    };
    switch (current_tab) {
        case 1:
            column("Process", 120, "app");
            column("Trust", 78, "badge");
            column("Dir", 62, "badge");
            column("Local", 112, "mono");
            column("Remote", 124, "mono");
            column("Proto", 48, "text");
            column("PID", 58, "mono");
            break;
        case 2:
            column("PID", 58, "mono");
            column("Process", 120, "app");
            column("Trust", 92, "badge");
            column("Parent", 96, "text");
            column("Conn", 48, "mono");
            column("Listen", 52, "mono");
            column("Path", 220, "mono");
            break;
        case 3:
            column("Item", 180, "app");
            column("Kind", 112, "text");
            column("Target", 78, "badge");
            column("Status", 118, "badge");
            column("Path", 240, "mono");
            break;
        case 4:
            column("", 26, "dot");
            column("Time", 104, "mono");
            column("Category", 106, "badge");
            column("Title", 220, "text");
            column("Summary", 260, "text");
            break;
        default:
            break;
    }

    NSMutableArray<NSArray<NSString*>*>* table_rows = [NSMutableArray array];
    NSMutableArray<NSNumber*>* tones = [NSMutableArray array];
    NSMutableArray<NSString*>* keys = [NSMutableArray array];
    for (const Row& row : rows) {
        NSMutableArray<NSString*>* cells = [NSMutableArray array];
        for (const std::string& cell : row.cells) [cells addObject:ns(cell)];
        [table_rows addObject:cells];
        [tones addObject:@(row.tone)];
        [keys addObject:ns(row.key)];
    }

    // ---- header status --------------------------------------------------
    const bool critical_unread = has_unread_critical();
    NSString* status = @"All clear";
    SentinelTone status_tone = SentinelToneSuccess;
    if (critical_unread) {
        status = unread > 1 ? [NSString stringWithFormat:@"⚠ %d unread", unread]
                            : @"⚠ Critical alert";
        status_tone = SentinelToneDanger;
    } else if (unread > 0) {
        status = [NSString stringWithFormat:@"• %d unread", unread];
        status_tone = SentinelToneWarning;
    }

    NSString* result_count = nil;
    if (current_tab >= 1) {
        result_count = query.empty() && unfiltered == rows.size()
                           ? [NSString stringWithFormat:@"%lu items", (unsigned long)rows.size()]
                           : [NSString stringWithFormat:@"%lu of %lu",
                                                        (unsigned long)rows.size(),
                                                        (unsigned long)unfiltered];
    }

    const BOOL overview = current_tab == 0;
    [ctrl applyTab:current_tab
           sidebar:sidebar
           filters:filters
          selected:filter
           columns:columns
              rows:table_rows
             tones:tones
              keys:keys
       resultCount:result_count
       showOverview:overview
             query:ns(query)
             title:ns(kTabTitles[current_tab])
            status:status
        statusTone:status_tone];

    // ---- sidebar telemetry ----------------------------------------------
    std::string live = "Live · 2s sweep";
    if (data.live) live += " · " + relative(data.live->captured_unix, data.now_unix);
    std::string canary = "Canary off";
    SentinelTone live_tone = SentinelToneSuccess;
    if (data.posture) {
        canary = data.posture->canary_active ? "SSH canary armed" : "SSH canary off";
        canary += data.posture->baseline_ready ? " · baseline seeded" : " · unseeded";
    }
    [ctrl applyTelemetryLive:ns(live) canary:ns(canary) tone:live_tone];

    if (!overview) return;
    if (data.now_unix == last_overview_build) return;
    if (last_overview_build != 0 && data.now_unix - last_overview_build < 4) return;
    last_overview_build = data.now_unix;
    apply_overview();
}

void MainWindow::Impl::apply_overview() {
    const bool unread = has_unread();
    const bool critical = has_unread_critical();

    int connections = 0;
    int listeners = 0;
    std::set<int32_t> network_pids;
    int unsigned_processes = 0;
    if (data.live) {
        for (const ActiveSocket& socket : data.live->sockets) {
            if (socket.endpoint.listening) {
                ++listeners;
            } else {
                ++connections;
            }
            network_pids.insert(socket.endpoint.pid);
        }
        for (const RunningProcess& process : data.live->processes) {
            if (!signed_binary(process.identity)) ++unsigned_processes;
        }
    }

    int launch_items = 0;
    int watched = 0;
    if (data.guarded) {
        watched = static_cast<int>(data.guarded->size());
        for (const GuardedItem& item : *data.guarded) {
            if (item.kind == AlertKind::StartupFileChanged) ++launch_items;
        }
    }

    int alerts_24h = 0;
    for (const AlertEvent& event : data.events) {
        if (data.now_unix - event.timestamp_unix <= 86400) ++alerts_24h;
    }

    // ---- hero -----------------------------------------------------------
    const int unread_total = unread_count();
    NSString* headline = @"All Clear";
    NSString* detail = nil;
    SentinelTone tone = SentinelToneSuccess;
    if (critical) {
        headline = @"Unacknowledged Critical Alert";
        detail = [NSString stringWithFormat:
                  @"%d new alert%s. Review the timeline, then acknowledge to clear.",
                  unread_total, unread_total == 1 ? "" : "s"];
        tone = SentinelToneDanger;
    } else if (unread) {
        headline = @"New Activity Since Review";
        detail = [NSString stringWithFormat:@"%d new event%s since you last reviewed.",
                                            unread_total, unread_total == 1 ? "" : "s"];
        tone = SentinelToneWarning;
    } else {
        headline = @"All Clear";
        detail = [NSString stringWithFormat:@"%@ across %@ · %@ monitored.",
                                            sentinel::plural(connections, @"connection",
                                                             @"connections"),
                                            sentinel::plural((long)network_pids.size(), @"app",
                                                             @"apps"),
                                            sentinel::plural(watched, @"guarded item",
                                                             @"guarded items")];
    }
    [ctrl applyBanner:headline detail:detail tone:tone hasUnread:unread];

    // ---- metric cards ---------------------------------------------------
    NSArray<NSDictionary*>* cards = @[
        @{
            @"value" : [@(connections) stringValue],
            @"label" : @"Network",
            @"symbol" : @"network",
            @"detail" : [NSString
                stringWithFormat:@"%@ · %@", sentinel::plural((long)network_pids.size(), @"app",
                                                              @"apps"),
                                 sentinel::plural(listeners, @"listener", @"listeners")],
            @"tone" : @(SentinelToneNeutral),
        },
        @{
            @"value" : [@(unsigned_processes) stringValue],
            @"label" : @"Unsigned",
            @"symbol" : @"signature",
            @"detail" : @"ad-hoc or unsigned",
            @"tone" : @(unsigned_processes > 0 ? SentinelToneWarning : SentinelToneSuccess),
        },
        @{
            @"value" : [@(launch_items) stringValue],
            @"label" : @"Persistence",
            @"symbol" : @"bolt.horizontal.circle",
            @"detail" : [NSString stringWithFormat:@"%@ watched",
                                                   sentinel::plural(watched, @"file", @"files")],
            @"tone" : @(SentinelToneNeutral),
        },
        @{
            @"value" : [@(alerts_24h) stringValue],
            @"label" : @"Alerts · 24h",
            @"symbol" : @"bell.badge",
            @"detail" : unread_total > 0
                           ? [NSString stringWithFormat:@"%d unread", unread_total]
                           : @"all reviewed",
            @"tone" : @(critical ? SentinelToneDanger
                                 : unread_total > 0 ? SentinelToneWarning
                                                    : SentinelToneSuccess),
        },
    ];
    [ctrl applyCards:cards];

    // ---- posture --------------------------------------------------------
    NSMutableArray<NSDictionary*>* tiles = [NSMutableArray array];
    auto tile = [&](NSString* title, NSString* detail, NSString* symbol, TriState state) {
        SentinelTone tile_tone = SentinelToneNeutral;
        if (state == TriState::Enabled) tile_tone = SentinelToneSuccess;
        if (state == TriState::Disabled) tile_tone = SentinelToneWarning;
        [tiles addObject:@{
            @"title" : title,
            @"detail" : detail ?: @"",
            @"symbol" : symbol,
            @"status" : sentinel::ns(tri_state_name(state)),
            @"tone" : @(tile_tone),
        }];
    };

    NSString* checked = @"";
    if (data.posture) {
        const PostureSnapshot& p = *data.posture;
        tile(@"System Integrity", @"SIP protects system files",
             @"lock.shield", p.sip);
        tile(@"Gatekeeper", @"App launch verification", @"checkmark.seal", p.gatekeeper);
        tile(@"FileVault", @"Disk encryption", @"internaldrive", p.filevault);
        tile(@"Firewall", p.firewall_stealth ? @"Stealth mode on" : @"Inbound filtering",
             @"network.badge.shield.half.filled", p.firewall);

        std::string dns;
        for (size_t i = 0; i < p.dns_servers.size(); ++i) {
            if (i) dns += ", ";
            dns += p.dns_servers[i];
        }
        SentinelTone dns_tone = p.dns_servers.empty() ? SentinelToneWarning : SentinelToneSuccess;
        [tiles addObject:@{
            @"title" : @"DNS Resolvers",
            @"detail" : dns.empty() ? @"No resolvers configured" : sentinel::ns(dns),
            @"symbol" : @"globe",
            @"status" : dns.empty() ? @"None" : @"Active",
            @"tone" : @(dns_tone),
        }];

        const bool armed = p.canary_active && p.baseline_ready;
        std::string trip = p.canary_active ? "Canary active" : "Canary off";
        trip += p.baseline_ready ? " · baseline seeded" : " · unseeded";
        [tiles addObject:@{
            @"title" : @"Tripwires",
            @"detail" : sentinel::ns(trip),
            @"symbol" : @"eye",
            @"status" : armed ? @"Armed" : @"Partial",
            @"tone" : @(armed ? SentinelToneSuccess : SentinelToneWarning),
        }];

        checked = [NSString stringWithFormat:@"checked %@",
                                             sentinel::format_relative(p.checked_unix)];
    } else {
        checked = @"gathering…";
    }
    [ctrl applyPosture:tiles checked:checked];

    // ---- recent activity ------------------------------------------------
    NSMutableArray<NSDictionary*>* recent = [NSMutableArray array];
    for (size_t i = 0; i < data.events.size() && i < 6; ++i) {
        const AlertEvent& event = data.events[i];
        const SentinelTone event_tone = is_critical_alert(event)
                                            ? SentinelToneDanger
                                            : event.id > data.last_ack_event_id
                                                  ? SentinelToneInfo
                                                  : SentinelToneNeutral;
        [recent addObject:@{
            @"id" : @(event.id),
            @"title" : sentinel::ns(event.title),
            @"summary" : sentinel::ns(event.summary),
            @"time" : sentinel::format_relative(event.timestamp_unix),
            @"tone" : @(event_tone),
        }];
    }
    [ctrl applyRecent:recent];

    std::string baseline = "Watching " + std::to_string(watched) + " guarded items";
    if (data.live) {
        baseline += " · live sweep " + relative(data.live->captured_unix, data.now_unix);
    }
    [ctrl applyBaseline:ns(baseline)];
}

#pragma mark - wrapper

MainWindow::MainWindow() {
    impl_ = new Impl();
    impl_->ctrl = [[SentinelMainWindowImpl alloc] init];
    impl_->ctrl.owner = impl_;
    impl_->target = [[SentinelMainWindowTarget alloc] init];
    impl_->target.owner = impl_;
}

MainWindow::~MainWindow() {
    impl_->ctrl.owner = nullptr;
    impl_->target.owner = nullptr;
    impl_->ctrl = nil;
    impl_->target = nil;
    delete impl_;
}

void MainWindow::set_data_provider(std::function<DashboardData()> provider) {
    impl_->provider = std::move(provider);
}

void MainWindow::set_on_refresh(std::function<void()> handler) {
    impl_->on_refresh = std::move(handler);
}

void MainWindow::set_on_ack(std::function<void()> handler) {
    impl_->on_ack = std::move(handler);
}

void MainWindow::set_on_rebaseline(std::function<void()> handler) {
    impl_->on_rebaseline = std::move(handler);
}

void MainWindow::set_on_close(std::function<void()> handler) {
    impl_->on_close = std::move(handler);
}

void MainWindow::show() {
    NSWindow* window = impl_->ctrl.window;
    [window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
    refresh();
}

void MainWindow::refresh() {
    // rebuild() pulls fresh data; force the overview (which is time-throttled).
    impl_->last_overview_build = 0;
    impl_->rebuild();
}

void MainWindow::reload_if_visible() {
    if (!visible()) return;
    refresh();
}

bool MainWindow::visible() const {
    NSWindow* window = impl_->ctrl.window;
    return window != nil && window.visible;
}

void MainWindow::select_tab(int index) {
    impl_->select(index);
}

void MainWindow::select_first_row() {
    [impl_->ctrl selectTableRow:0];
}

void MainWindow::show_event(int64_t event_id) {
    impl_->focus_event(event_id);
}

void MainWindow::focus_search() {
    [impl_->ctrl focusSearchField];
}

void MainWindow::acknowledge() {
    impl_->acknowledge();
}

id MainWindow::menu_target() const {
    return impl_->target;
}

std::string MainWindow::debug_state() const {
    NSString* text = [impl_->ctrl debugState];
    return text ? std::string([text UTF8String]) : std::string();
}

}  // namespace sentinel
