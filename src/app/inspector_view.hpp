#pragma once

#import <AppKit/AppKit.h>

#include <string>
#include <utility>
#include <vector>

#include "core/types.hpp"

namespace sentinel {

// Everything the right-hand inspector needs, derived by the window from a
// socket, a process, a launch item or an alert.
struct InspectorModel {
    std::string title;
    std::string subtitle;
    BinaryIdentity identity;
    std::vector<std::pair<std::string, std::string>> fields;
    std::string details;
    std::string reveal_path;
};

}  // namespace sentinel

// Detail pane. Purely inspect-only: reveal / copy, never signal a process.
@interface SentinelInspectorView : NSView

- (void)showModel:(const sentinel::InspectorModel*)model;
- (void)showHint:(NSString*)hint;

@end
