#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <UserNotifications/UserNotifications.h>

#include "app/notifier.hpp"

namespace sentinel {

namespace {
NSSound* g_alarm = nil;
CFTimeInterval g_last_alarm_played = 0;
}  // namespace

void request_notification_permission() {
    if ([[NSBundle mainBundle] bundleIdentifier] == nil) return;
    @try {
        UNUserNotificationCenter* center = [UNUserNotificationCenter currentNotificationCenter];
        [center requestAuthorizationWithOptions:(UNAuthorizationOptionAlert |
                                                UNAuthorizationOptionSound)
                              completionHandler:^(BOOL granted, NSError* error) {
                                  (void)granted;
                                  (void)error;
                              }];
    } @catch (NSException* exception) {
        (void)exception;
    }
}

void notify(const std::string& title, const std::string& body, bool critical) {
    if ([[NSBundle mainBundle] bundleIdentifier] == nil) return;
    @try {
        UNMutableNotificationContent* content = [[UNMutableNotificationContent alloc] init];
        content.title = [NSString stringWithUTF8String:title.c_str()];
        content.body = [NSString stringWithUTF8String:body.c_str()];
        if (critical) content.sound = [UNNotificationSound defaultSound];
        UNNotificationRequest* request =
            [UNNotificationRequest requestWithIdentifier:[[NSUUID UUID] UUIDString]
                                                 content:content
                                                 trigger:nil];
        [[UNUserNotificationCenter currentNotificationCenter]
            addNotificationRequest:request
                 withCompletionHandler:^(NSError* error) {
                     (void)error;
                 }];
    } @catch (NSException* exception) {
        (void)exception;
    }
}

void play_alarm() {
    @autoreleasepool {
        const CFTimeInterval now = CFAbsoluteTimeGetCurrent();
        if (now - g_last_alarm_played < 2.0) return;
        g_last_alarm_played = now;

        if (g_alarm == nil) {
            g_alarm = [NSSound soundNamed:@"Sosumi"];
            if (g_alarm == nil) g_alarm = [NSSound soundNamed:@"Basso"];
        }
        if (g_alarm == nil) {
            NSBeep();
            return;
        }
        if ([g_alarm isPlaying]) [g_alarm stop];
        [g_alarm play];
    }
}

}  // namespace sentinel
