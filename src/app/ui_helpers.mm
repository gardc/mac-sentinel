#import "app/ui_helpers.hpp"

#include <ctime>

namespace {

NSColor* make_dynamic(CGFloat dark_r, CGFloat dark_g, CGFloat dark_b, CGFloat dark_a,
                      CGFloat light_r, CGFloat light_g, CGFloat light_b, CGFloat light_a) {
    return [NSColor colorWithName:nil
                dynamicProvider:^NSColor*(NSAppearance* appearance) {
                    NSString* best = [appearance
                        bestMatchFromAppearancesWithNames:@[
                            NSAppearanceNameAqua, NSAppearanceNameDarkAqua
                        ]];
                    const BOOL dark = [best isEqualToString:NSAppearanceNameDarkAqua];
                    return dark
                               ? [NSColor colorWithSRGBRed:dark_r
                                                    green:dark_g
                                                     blue:dark_b
                                                    alpha:dark_a]
                               : [NSColor colorWithSRGBRed:light_r
                                                    green:light_g
                                                     blue:light_b
                                                    alpha:light_a];
                }];
}

NSCache<NSString*, NSImage*>* icon_cache(void) {
    static NSCache<NSString*, NSImage*>* cache = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        cache = [[NSCache alloc] init];
        cache.countLimit = 256;
    });
    return cache;
}

}  // namespace

@implementation SentinelFlippedView

- (BOOL)isFlipped {
    return YES;
}

@end

@interface SentinelSurfaceView () {
    NSView* _accentBar;
    NSTrackingArea* _tracking;
}
@end

@implementation SentinelSurfaceView

- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.wantsLayer = YES;
        _cornerRadius = 10;
        _borderWidth = 1;
        _fillColor = sentinel::surface_card();
        _borderColor = sentinel::surface_border();
    }
    return self;
}

- (instancetype)init {
    return [self initWithFrame:NSZeroRect];
}

- (BOOL)wantsUpdateLayer {
    return YES;
}

- (void)updateLayer {
    [self.effectiveAppearance performAsCurrentDrawingAppearance:^{
        NSColor* fill =
            (self.hovered && self.hoverFillColor) ? self.hoverFillColor : self.fillColor;
        self.layer.backgroundColor = fill ? fill.CGColor : NULL;
        self.layer.cornerRadius = self.cornerRadius;

        // Accent colours are CGColors, so they must be re-resolved here when
        // the effective appearance changes.
        if (_accentBar && _accentBarColor) {
            _accentBar.layer.backgroundColor = _accentBarColor.CGColor;
        }

        NSColor* border =
            (self.hovered && self.hoverBorderColor) ? self.hoverBorderColor : self.borderColor;
        if (border && self.borderWidth > 0) {
            self.layer.borderWidth = self.borderWidth;
            self.layer.borderColor = border.CGColor;
        } else {
            self.layer.borderWidth = 0;
            self.layer.borderColor = NULL;
        }
    }];
}

- (void)viewDidChangeEffectiveAppearance {
    [super viewDidChangeEffectiveAppearance];
    [self setNeedsDisplay:YES];
}

- (void)setHovered:(BOOL)hovered {
    if (_hovered == hovered) return;
    _hovered = hovered;
    [self setNeedsDisplay:YES];
}

- (void)setFillColor:(NSColor*)color {
    _fillColor = color;
    [self setNeedsDisplay:YES];
}

- (void)setHoverFillColor:(NSColor*)color {
    _hoverFillColor = color;
    [self setNeedsDisplay:YES];
}

- (void)setBorderColor:(NSColor*)color {
    _borderColor = color;
    [self setNeedsDisplay:YES];
}

- (void)setAccentBarColor:(NSColor*)color {
    _accentBarColor = color;
    if (color && !_accentBar) {
        _accentBar = [[NSView alloc] initWithFrame:NSZeroRect];
        _accentBar.wantsLayer = YES;
        _accentBar.layer.cornerRadius = 2;
        [self addSubview:_accentBar];
    }
    _accentBar.hidden = color == nil;
    [self setNeedsLayout:YES];
}

- (void)layout {
    [super layout];
    if (_accentBar && _accentBarColor) {
        const CGFloat width = self.accentBarWidth > 0 ? self.accentBarWidth : 3;
        _accentBar.frame = NSMakeRect(0, 10, width, MAX(0, NSHeight(self.bounds) - 20));
        [_accentBar.layer setBackgroundColor:_accentBarColor.CGColor];
    }
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_tracking) [self removeTrackingArea:_tracking];
    _tracking = nil;
    if (!self.interactive) return;
    _tracking = [[NSTrackingArea alloc]
        initWithRect:NSZeroRect
             options:(NSTrackingMouseEnteredAndExited | NSTrackingActiveInKeyWindow |
                      NSTrackingInVisibleRect)
               owner:self
            userInfo:nil];
    [self addTrackingArea:_tracking];
}

- (void)resetCursorRects {
    [super resetCursorRects];
    if (self.interactive) [self addCursorRect:self.bounds cursor:[NSCursor pointingHandCursor]];
}

- (void)mouseEntered:(NSEvent*)event {
    (void)event;
    self.hovered = YES;
}

- (void)mouseExited:(NSEvent*)event {
    (void)event;
    self.hovered = NO;
}

- (void)mouseUp:(NSEvent*)event {
    (void)event;
    if (self.target && self.action) [NSApp sendAction:self.action to:self.target from:self];
}

@end

@implementation SentinelBadgeView {
    NSTextField* _label;
    NSView* _dot;
}

- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.wantsLayer = YES;

        _label = sentinel::label(@"", [NSFont monospacedDigitSystemFontOfSize:10.5
                                                                       weight:NSFontWeightMedium]);
        _label.alignment = NSTextAlignmentCenter;
        [self addSubview:_label];

        _dot = [[NSView alloc] initWithFrame:NSZeroRect];
        _dot.wantsLayer = YES;
        _dot.layer.cornerRadius = 3;
        _dot.hidden = YES;
        [self addSubview:_dot];

        _tone = SentinelToneNeutral;
    }
    return self;
}

- (instancetype)init {
    return [self initWithFrame:NSZeroRect];
}

- (BOOL)wantsUpdateLayer {
    return YES;
}

- (void)updateLayer {
    [self.effectiveAppearance performAsCurrentDrawingAppearance:^{
        NSColor* color = sentinel::tone_color(self.tone);
        self.layer.cornerRadius = 9;
        self.layer.backgroundColor = [color colorWithAlphaComponent:0.14].CGColor;
        self.layer.borderWidth = 0.5;
        self.layer.borderColor = [color colorWithAlphaComponent:0.30].CGColor;
        _label.textColor = color;
        _dot.layer.backgroundColor = color.CGColor;
    }];
}

- (void)setTone:(SentinelTone)tone text:(NSString*)text {
    _tone = tone;
    _label.stringValue = text ?: @"";
    [self invalidateIntrinsicContentSize];
    [self setNeedsDisplay:YES];
}

- (void)setText:(NSString*)text {
    _label.stringValue = text ?: @"";
    [self invalidateIntrinsicContentSize];
}

- (NSString*)text {
    return _label.stringValue;
}

- (void)setTone:(SentinelTone)tone {
    _tone = tone;
    [self setNeedsDisplay:YES];
}

- (void)setShowsDot:(BOOL)showsDot {
    _showsDot = showsDot;
    _dot.hidden = !showsDot;
    [self invalidateIntrinsicContentSize];
    [self setNeedsLayout:YES];
}

- (void)viewDidChangeEffectiveAppearance {
    [super viewDidChangeEffectiveAppearance];
    [self setNeedsDisplay:YES];
}

- (NSSize)intrinsicContentSize {
    NSSize text = [_label sizeThatFits:NSMakeSize(CGFLOAT_MAX, CGFLOAT_MAX)];
    CGFloat width = ceil(text.width) + 15 + (self.showsDot ? 11 : 0);
    return NSMakeSize(MAX(width, 26), 18);
}

- (void)layout {
    [super layout];
    const CGFloat height = NSHeight(self.bounds);
    NSSize text = [_label sizeThatFits:NSMakeSize(CGFLOAT_MAX, CGFLOAT_MAX)];
    CGFloat x = 7.5;
    if (self.showsDot) {
        _dot.frame = NSMakeRect(7.5, (height - 6) / 2, 6, 6);
        x = 18;
    }
    _label.frame = NSMakeRect(x, (height - text.height) / 2, NSWidth(self.bounds) - x - 7.5,
                              text.height);
}

@end

namespace sentinel {

NSString* ns(const std::string& value) {
    NSString* text = [NSString stringWithUTF8String:value.c_str()];
    return text ?: @"";
}

NSImage* symbol(NSString* name) {
    return symbol_sized(name, 14, NSFontWeightRegular);
}

NSImage* symbol_sized(NSString* name, CGFloat size, NSFontWeight weight) {
    NSImage* image = [NSImage imageWithSystemSymbolName:name accessibilityDescription:nil];
    if (!image) {
        // A symbol missing on this OS must not become a nil subview.
        return [[NSImage alloc] initWithSize:NSMakeSize(size, size)];
    }
    NSImageSymbolConfiguration* config =
        [NSImageSymbolConfiguration configurationWithPointSize:size weight:weight];
    return [image imageWithSymbolConfiguration:config];
}

NSTextField* label(NSString* text, NSFont* font) {
    NSTextField* field = [NSTextField labelWithString:text ?: @""];
    field.font = font ?: [NSFont systemFontOfSize:13];
    field.lineBreakMode = NSLineBreakByTruncatingTail;
    field.drawsBackground = NO;
    field.bezeled = NO;
    field.editable = NO;
    field.selectable = NO;
    return field;
}

NSFont* mono_font(CGFloat size, NSFontWeight weight) {
    return [NSFont monospacedSystemFontOfSize:size weight:weight];
}

NSColor* tone_color(SentinelTone tone) {
    switch (tone) {
        case SentinelToneSuccess: return [NSColor systemGreenColor];
        case SentinelToneInfo: return [NSColor systemBlueColor];
        case SentinelTonePurple: return [NSColor systemPurpleColor];
        case SentinelToneWarning: return [NSColor systemOrangeColor];
        case SentinelToneDanger: return [NSColor systemRedColor];
        default: return [NSColor secondaryLabelColor];
    }
}

NSColor* surface_canvas() {
    static NSColor* color;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        color = make_dynamic(0.078, 0.082, 0.094, 1.0, 0.968, 0.968, 0.976, 1.0);
    });
    return color;
}

NSColor* surface_card() {
    static NSColor* color;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        color = make_dynamic(1.0, 1.0, 1.0, 0.05, 1.0, 1.0, 1.0, 1.0);
    });
    return color;
}

NSColor* surface_card_hover() {
    static NSColor* color;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        color = make_dynamic(1.0, 1.0, 1.0, 0.085, 0.0, 0.0, 0.0, 0.035);
    });
    return color;
}

NSColor* surface_border() {
    static NSColor* color;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        color = make_dynamic(1.0, 1.0, 1.0, 0.09, 0.0, 0.0, 0.0, 0.10);
    });
    return color;
}

NSColor* surface_border_hover() {
    static NSColor* color;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        color = make_dynamic(1.0, 1.0, 1.0, 0.18, 0.0, 0.0, 0.0, 0.18);
    });
    return color;
}

NSColor* surface_code() {
    static NSColor* color;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        color = make_dynamic(0.0, 0.0, 0.0, 0.28, 0.0, 0.0, 0.0, 0.045);
    });
    return color;
}

NSImage* app_icon(const std::string& path) {
    // Only bundles have a meaningful icon; libproc paths point inside them.
    const size_t bundle = path.find(".app/");
    if (path.empty() || bundle == std::string::npos) return nil;
    // iconForFile: on .../Foo.app/Contents/MacOS/Foo returns the generic Unix
    // executable icon, so ask for the bundle itself.
    std::string bundle_path = path.substr(0, bundle + 4);
    NSString* key = ns(bundle_path);
    NSImage* cached = [icon_cache() objectForKey:key];
    if (cached) return cached;
    NSImage* image = [[NSWorkspace sharedWorkspace] iconForFile:key];
    if (!image) return nil;
    image.size = NSMakeSize(32, 32);
    [icon_cache() setObject:image forKey:key];
    return image;
}

NSString* plural(long count, NSString* one, NSString* many) {
    return [NSString stringWithFormat:@"%ld %@", count, count == 1 ? one : many];
}

bool trust_is_signed(const BinaryIdentity& identity) {
    return identity.is_validly_signed && !identity.is_adhoc_or_unsigned;
}

NSString* trust_text(const BinaryIdentity& identity) {
    if (identity.exe_path.empty()) return @"Unknown";
    if (!trust_is_signed(identity)) return @"Unsigned";
    if (identity.signing_id.rfind("apple:", 0) == 0) return @"Apple";
    return @"Signed";
}

NSString* format_relative(int64_t unix_seconds) {
    const int64_t delta = static_cast<int64_t>(time(nullptr)) - unix_seconds;
    if (delta < 60) return @"just now";
    if (delta < 3600) return [NSString stringWithFormat:@"%lldm ago", delta / 60];
    if (delta < 86400) return [NSString stringWithFormat:@"%lldh ago", delta / 3600];
    return [NSString stringWithFormat:@"%lldd ago", delta / 86400];
}

void copy_to_pasteboard(NSString* text) {
    NSPasteboard* pasteboard = [NSPasteboard generalPasteboard];
    [pasteboard clearContents];
    [pasteboard setString:text ?: @"" forType:NSPasteboardTypeString];
}

void reveal_in_finder(const std::string& path) {
    if (path.empty()) return;
    NSURL* url = [NSURL fileURLWithPath:ns(path)];
    if (!url) return;
    [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[ url ]];
}

}  // namespace sentinel
