#pragma once

#import <AppKit/AppKit.h>

#include <cstdint>
#include <string>

#include "core/types.hpp"

typedef NS_ENUM(NSInteger, SentinelTone) {
    SentinelToneNeutral = 0,
    SentinelToneSuccess,
    SentinelToneInfo,
    SentinelTonePurple,
    SentinelToneWarning,
    SentinelToneDanger,
};

namespace sentinel {

NSString* ns(const std::string& value);
NSImage* symbol(NSString* name);
NSImage* symbol_sized(NSString* name, CGFloat size, NSFontWeight weight);
NSTextField* label(NSString* text, NSFont* font);
NSFont* mono_font(CGFloat size, NSFontWeight weight);

NSColor* tone_color(SentinelTone tone);

// Adaptive surfaces (dark and light mode resolve per appearance).
NSColor* surface_canvas();
NSColor* surface_card();
NSColor* surface_card_hover();
NSColor* surface_border();
NSColor* surface_border_hover();
NSColor* surface_code();

NSImage* app_icon(const std::string& path);
NSString* plural(long count, NSString* one, NSString* many);

NSString* trust_text(const BinaryIdentity& identity);
bool trust_is_signed(const BinaryIdentity& identity);

NSString* format_relative(int64_t unix_seconds);

void copy_to_pasteboard(NSString* text);
void reveal_in_finder(const std::string& path);

}  // namespace sentinel

// Scroll document helper: pins a stack to the top instead of the bottom.
@interface SentinelFlippedView : NSView
@end

// Layer-backed surface that re-resolves its colours on every appearance change,
// supports hover fill/border and an optional left accent bar.
@interface SentinelSurfaceView : NSView

@property (nonatomic, strong) NSColor* fillColor;
@property (nonatomic, strong) NSColor* hoverFillColor;
@property (nonatomic, strong) NSColor* borderColor;
@property (nonatomic, strong) NSColor* hoverBorderColor;
@property (nonatomic, assign) CGFloat cornerRadius;
@property (nonatomic, assign) CGFloat borderWidth;
@property (nonatomic, assign) CGFloat accentBarWidth;
@property (nonatomic, strong) NSColor* accentBarColor;
@property (nonatomic, assign) BOOL interactive;
@property (nonatomic, assign) BOOL hovered;
@property (nonatomic, weak) id target;
@property (nonatomic, assign) SEL action;

@end

// Compact capsule with a semantic tint, optional status dot.
@interface SentinelBadgeView : NSView

@property (nonatomic, copy) NSString* text;
@property (nonatomic, assign) SentinelTone tone;
@property (nonatomic, assign) BOOL showsDot;

- (void)setTone:(SentinelTone)tone text:(NSString*)text;

@end
