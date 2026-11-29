#import "app/inspector_view.hpp"

#include "app/ui_helpers.hpp"

@interface SentinelInspectorView () {
    sentinel::InspectorModel _model;
    NSScrollView* _scroll;
    NSView* _emptyView;
    NSStackView* _contentStack;
    NSImageView* _iconView;
    NSTextField* _titleLabel;
    NSTextField* _subtitleLabel;
    SentinelBadgeView* _trustBadge;
    SentinelSurfaceView* _metaCard;
    NSStackView* _fieldStack;
    SentinelSurfaceView* _detailsCard;
    NSTextField* _detailsText;
    NSView* _actionBar;
    NSButton* _revealButton;
    NSButton* _copyShaButton;
    NSButton* _copyDetailsButton;
    std::string _signature;
}
@end

@implementation SentinelInspectorView

- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        [self buildUI];
    }
    return self;
}

- (NSButton*)actionButton:(NSString*)title
                    symbol:(NSString*)symbolName
                    action:(SEL)action {
    NSButton* button = [NSButton buttonWithTitle:title target:self action:action];
    button.bezelStyle = NSBezelStyleRounded;
    button.controlSize = NSControlSizeSmall;
    button.font = [NSFont systemFontOfSize:11];
    button.image = sentinel::symbol_sized(symbolName, 11, NSFontWeightMedium);
    button.imagePosition = NSImageLeading;
    button.translatesAutoresizingMaskIntoConstraints = NO;
    return button;
}

- (void)buildUI {
    self.translatesAutoresizingMaskIntoConstraints = NO;
    self.wantsLayer = YES;

    // ---- populated content ------------------------------------------------
    _iconView = [[NSImageView alloc] init];
    _iconView.imageScaling = NSImageScaleProportionallyUpOrDown;
    _iconView.translatesAutoresizingMaskIntoConstraints = NO;

    _titleLabel = sentinel::label(@"", [NSFont systemFontOfSize:15 weight:NSFontWeightSemibold]);
    _titleLabel.maximumNumberOfLines = 2;
    _titleLabel.lineBreakMode = NSLineBreakByWordWrapping;

    _subtitleLabel = sentinel::label(@"", [NSFont systemFontOfSize:11]);
    _subtitleLabel.textColor = [NSColor secondaryLabelColor];
    _subtitleLabel.maximumNumberOfLines = 3;
    _subtitleLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    _subtitleLabel.selectable = YES;

    _trustBadge = [[SentinelBadgeView alloc] initWithFrame:NSZeroRect];
    _trustBadge.translatesAutoresizingMaskIntoConstraints = NO;

    NSStackView* heading = [NSStackView stackViewWithViews:@[
        _titleLabel, _subtitleLabel, _trustBadge
    ]];
    heading.orientation = NSUserInterfaceLayoutOrientationVertical;
    heading.alignment = NSLayoutAttributeLeading;
    heading.spacing = 4;

    NSStackView* header = [NSStackView stackViewWithViews:@[ _iconView, heading ]];
    header.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    header.alignment = NSLayoutAttributeTop;
    header.spacing = 10;

    _fieldStack = [[NSStackView alloc] init];
    _fieldStack.orientation = NSUserInterfaceLayoutOrientationVertical;
    _fieldStack.alignment = NSLayoutAttributeLeading;
    _fieldStack.spacing = 8;

    _metaCard = [[SentinelSurfaceView alloc] initWithFrame:NSZeroRect];
    _metaCard.cornerRadius = 9;
    _metaCard.translatesAutoresizingMaskIntoConstraints = NO;
    [_metaCard addSubview:_fieldStack];
    _fieldStack.translatesAutoresizingMaskIntoConstraints = NO;
    [NSLayoutConstraint activateConstraints:@[
        [_fieldStack.leadingAnchor constraintEqualToAnchor:_metaCard.leadingAnchor constant:12],
        [_fieldStack.trailingAnchor constraintEqualToAnchor:_metaCard.trailingAnchor constant:-12],
        [_fieldStack.topAnchor constraintEqualToAnchor:_metaCard.topAnchor constant:11],
        [_fieldStack.bottomAnchor constraintEqualToAnchor:_metaCard.bottomAnchor constant:-11],
    ]];

    _detailsCard = [[SentinelSurfaceView alloc] initWithFrame:NSZeroRect];
    _detailsCard.cornerRadius = 9;
    _detailsCard.fillColor = sentinel::surface_code();
    _detailsCard.translatesAutoresizingMaskIntoConstraints = NO;

    _detailsText = [NSTextField wrappingLabelWithString:@""];
    _detailsText.font = sentinel::mono_font(10.5, NSFontWeightRegular);
    _detailsText.textColor = [NSColor secondaryLabelColor];
    _detailsText.selectable = YES;
    _detailsText.maximumNumberOfLines = 0;
    _detailsText.lineBreakMode = NSLineBreakByWordWrapping;
    _detailsText.preferredMaxLayoutWidth = 262;
    _detailsText.translatesAutoresizingMaskIntoConstraints = NO;
    [_detailsCard addSubview:_detailsText];
    [NSLayoutConstraint activateConstraints:@[
        [_detailsText.leadingAnchor constraintEqualToAnchor:_detailsCard.leadingAnchor constant:11],
        [_detailsText.trailingAnchor constraintEqualToAnchor:_detailsCard.trailingAnchor
                                                     constant:-11],
        [_detailsText.topAnchor constraintEqualToAnchor:_detailsCard.topAnchor constant:9],
        [_detailsText.bottomAnchor constraintEqualToAnchor:_detailsCard.bottomAnchor constant:-9],
    ]];

    _contentStack = [NSStackView stackViewWithViews:@[
        header, _metaCard, _detailsCard
    ]];
    _contentStack.orientation = NSUserInterfaceLayoutOrientationVertical;
    _contentStack.alignment = NSLayoutAttributeLeading;
    _contentStack.spacing = 12;
    _contentStack.translatesAutoresizingMaskIntoConstraints = NO;

    // ---- flipped scroll document -----------------------------------------
    _scroll = [[NSScrollView alloc] init];
    _scroll.drawsBackground = NO;
    _scroll.borderType = NSNoBorder;
    _scroll.hasVerticalScroller = YES;
    _scroll.autohidesScrollers = YES;
    _scroll.translatesAutoresizingMaskIntoConstraints = NO;
    [_scroll.contentView setDrawsBackground:NO];

    SentinelFlippedView* document = [[SentinelFlippedView alloc] initWithFrame:NSZeroRect];
    document.translatesAutoresizingMaskIntoConstraints = NO;
    [document addSubview:_contentStack];
    _scroll.documentView = document;

    [NSLayoutConstraint activateConstraints:@[
        [_contentStack.leadingAnchor constraintEqualToAnchor:document.leadingAnchor constant:16],
        [_contentStack.trailingAnchor constraintEqualToAnchor:document.trailingAnchor
                                                     constant:-16],
        [_contentStack.topAnchor constraintEqualToAnchor:document.topAnchor constant:16],
        [_contentStack.bottomAnchor constraintEqualToAnchor:document.bottomAnchor constant:-16],
        [document.widthAnchor constraintEqualToAnchor:_scroll.contentView.widthAnchor],
        [header.widthAnchor constraintEqualToAnchor:_contentStack.widthAnchor],
        [heading.widthAnchor constraintEqualToAnchor:header.widthAnchor constant:-44],
        [_iconView.widthAnchor constraintEqualToConstant:34],
        [_iconView.heightAnchor constraintEqualToConstant:34],
        [_metaCard.widthAnchor constraintEqualToAnchor:_contentStack.widthAnchor],
        [_detailsCard.widthAnchor constraintEqualToAnchor:_contentStack.widthAnchor],
    ]];

    // ---- empty state ------------------------------------------------------
    _emptyView = [[NSView alloc] initWithFrame:NSZeroRect];
    _emptyView.translatesAutoresizingMaskIntoConstraints = NO;

    NSImageView* emptyIcon = [[NSImageView alloc] init];
    emptyIcon.image = sentinel::symbol_sized(@"cursorarrow.click.2", 26, NSFontWeightLight);
    emptyIcon.contentTintColor = [NSColor tertiaryLabelColor];
    emptyIcon.translatesAutoresizingMaskIntoConstraints = NO;

    NSTextField* emptyTitle =
        sentinel::label(@"Nothing Selected", [NSFont systemFontOfSize:13 weight:NSFontWeightSemibold]);
    emptyTitle.alignment = NSTextAlignmentCenter;

    NSTextField* emptyBody = sentinel::label(
        @"Select any row to inspect code signing, hashes and details. Double-click a row to "
        @"reveal it in Finder.",
        [NSFont systemFontOfSize:11.5]);
    emptyBody.textColor = [NSColor secondaryLabelColor];
    emptyBody.alignment = NSTextAlignmentCenter;
    emptyBody.maximumNumberOfLines = 4;
    emptyBody.lineBreakMode = NSLineBreakByWordWrapping;

    NSStackView* emptyStack = [NSStackView stackViewWithViews:@[ emptyIcon, emptyTitle, emptyBody ]];
    emptyStack.orientation = NSUserInterfaceLayoutOrientationVertical;
    emptyStack.alignment = NSLayoutAttributeCenterX;
    emptyStack.spacing = 8;
    emptyStack.translatesAutoresizingMaskIntoConstraints = NO;
    [_emptyView addSubview:emptyStack];

    [NSLayoutConstraint activateConstraints:@[
        [emptyIcon.widthAnchor constraintEqualToConstant:30],
        [emptyIcon.heightAnchor constraintEqualToConstant:30],
        [emptyBody.widthAnchor constraintEqualToConstant:230],
        [emptyStack.centerXAnchor constraintEqualToAnchor:_emptyView.centerXAnchor],
        [emptyStack.centerYAnchor constraintEqualToAnchor:_emptyView.centerYAnchor
                                             constant:-20],
    ]];

    // ---- action bar -------------------------------------------------------
    _actionBar = [[NSView alloc] initWithFrame:NSZeroRect];
    _actionBar.translatesAutoresizingMaskIntoConstraints = NO;

    NSBox* hairline = [[NSBox alloc] init];
    hairline.boxType = NSBoxSeparator;
    hairline.translatesAutoresizingMaskIntoConstraints = NO;

    _revealButton = [self actionButton:@"Reveal" symbol:@"folder" action:@selector(reveal:)];
    _copyShaButton = [self actionButton:@"SHA-256" symbol:@"number" action:@selector(copySha:)];
    _copyDetailsButton = [self actionButton:@"Copy" symbol:@"doc.on.doc" action:@selector(copyDetails:)];

    NSStackView* buttons =
        [NSStackView stackViewWithViews:@[ _revealButton, _copyShaButton, _copyDetailsButton ]];
    buttons.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    buttons.spacing = 6;
    buttons.distribution = NSStackViewDistributionFillEqually;
    buttons.translatesAutoresizingMaskIntoConstraints = NO;

    [_actionBar addSubview:hairline];
    [_actionBar addSubview:buttons];
    [NSLayoutConstraint activateConstraints:@[
        [hairline.leadingAnchor constraintEqualToAnchor:_actionBar.leadingAnchor],
        [hairline.trailingAnchor constraintEqualToAnchor:_actionBar.trailingAnchor],
        [hairline.topAnchor constraintEqualToAnchor:_actionBar.topAnchor],
        [hairline.heightAnchor constraintEqualToConstant:1],
        [buttons.leadingAnchor constraintEqualToAnchor:_actionBar.leadingAnchor constant:12],
        [buttons.trailingAnchor constraintEqualToAnchor:_actionBar.trailingAnchor constant:-12],
        [buttons.topAnchor constraintEqualToAnchor:_actionBar.topAnchor constant:10],
        [buttons.bottomAnchor constraintEqualToAnchor:_actionBar.bottomAnchor constant:-10],
    ]];

    // ---- assemble ---------------------------------------------------------
    [self addSubview:_scroll];
    [self addSubview:_emptyView];
    [self addSubview:_actionBar];

    [NSLayoutConstraint activateConstraints:@[
        [_scroll.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
        [_scroll.trailingAnchor constraintEqualToAnchor:self.trailingAnchor],
        [_scroll.topAnchor constraintEqualToAnchor:self.topAnchor],
        [_scroll.bottomAnchor constraintEqualToAnchor:_actionBar.topAnchor],

        [_emptyView.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
        [_emptyView.trailingAnchor constraintEqualToAnchor:self.trailingAnchor],
        [_emptyView.topAnchor constraintEqualToAnchor:self.topAnchor],
        [_emptyView.bottomAnchor constraintEqualToAnchor:_actionBar.topAnchor],

        [_actionBar.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
        [_actionBar.trailingAnchor constraintEqualToAnchor:self.trailingAnchor],
        [_actionBar.bottomAnchor constraintEqualToAnchor:self.bottomAnchor],
    ]];

    [self showHint:@"Select a row to inspect it."];
}

- (void)showHint:(NSString*)hint {
    (void)hint;
    _model = sentinel::InspectorModel();
    _scroll.hidden = YES;
    _contentStack.hidden = YES;
    _emptyView.hidden = NO;
    _actionBar.hidden = YES;
}

- (void)showModel:(const sentinel::InspectorModel*)model {
    // Rebuilding every two seconds would wipe text selection and scroll state.
    std::string signature = model->title + '\x1f' + model->subtitle + '\x1f' +
                            model->details + '\x1f' + model->reveal_path + '\x1f' +
                            model->identity.exe_path + model->identity.sha256 +
                            std::to_string(model->identity.is_validly_signed) +
                            std::to_string(model->identity.is_adhoc_or_unsigned);
    for (const auto& field : model->fields) {
        signature += '\x1f' + field.first + '=' + field.second;
    }
    if (!_scroll.hidden && signature == _signature) return;
    _signature = std::move(signature);

    _model = *model;
    _scroll.hidden = NO;
    _contentStack.hidden = NO;
    _emptyView.hidden = YES;
    _actionBar.hidden = NO;

    _titleLabel.stringValue = sentinel::ns(_model.title);
    _subtitleLabel.stringValue = sentinel::ns(_model.subtitle);

    NSImage* icon = sentinel::app_icon(_model.reveal_path);
    if (!icon) icon = sentinel::symbol_sized(@"terminal", 26, NSFontWeightRegular);
    _iconView.image = icon;

    if (_model.identity.exe_path.empty()) {
        _trustBadge.hidden = YES;
    } else {
        _trustBadge.hidden = NO;
        const NSString* text = sentinel::trust_text(_model.identity);
        SentinelTone tone = SentinelToneSuccess;
        if ([text isEqualToString:@"Unsigned"]) {
            tone = SentinelToneWarning;
        } else if ([text isEqualToString:@"Signed"]) {
            tone = SentinelToneInfo;
        } else if ([text isEqualToString:@"Unknown"]) {
            tone = SentinelToneNeutral;
        }
        [_trustBadge setTone:tone text:[text copy]];
    }

    [self rebuildFields];
    [self rebuildDetails];

    _revealButton.enabled = !_model.reveal_path.empty();
    _copyShaButton.enabled = !_model.identity.sha256.empty();
    _copyDetailsButton.enabled = YES;
    [self clearCopiedState];
}

- (void)rebuildFields {
    for (NSView* view in [_fieldStack.arrangedSubviews copy]) [view removeFromSuperview];

    for (size_t i = 0; i < _model.fields.size(); ++i) {
        const auto& field = _model.fields[i];
        const std::string& key = field.first;

        NSTextField* keyLabel = sentinel::label(
            [sentinel::ns(key) uppercaseString],
            [NSFont systemFontOfSize:9.5 weight:NSFontWeightSemibold]);
        keyLabel.textColor = [NSColor tertiaryLabelColor];
        keyLabel.selectable = NO;

        const bool mono = key.find("SHA") != std::string::npos || key.find("PID") != std::string::npos ||
                          key == "Local" || key == "Remote" || key == "Target" ||
                          key == "Parent" || key == "Path";
        NSTextField* value = sentinel::label(
            sentinel::ns(field.second),
            mono ? sentinel::mono_font(11, NSFontWeightRegular)
                 : [NSFont systemFontOfSize:11.5]);
        value.textColor = [NSColor labelColor];
        value.selectable = YES;
        value.maximumNumberOfLines = 3;
        value.lineBreakMode = mono ? NSLineBreakByTruncatingMiddle : NSLineBreakByWordWrapping;

        [_fieldStack addArrangedSubview:keyLabel];
        [_fieldStack addArrangedSubview:value];
        [keyLabel.widthAnchor constraintEqualToAnchor:_fieldStack.widthAnchor].active = YES;
        [value.widthAnchor constraintEqualToAnchor:_fieldStack.widthAnchor].active = YES;

        if (i + 1 < _model.fields.size()) {
            NSBox* separator = [[NSBox alloc] init];
            separator.boxType = NSBoxSeparator;
            [_fieldStack addArrangedSubview:separator];
            [separator.widthAnchor constraintEqualToAnchor:_fieldStack.widthAnchor].active = YES;
        }
    }
}

- (void)rebuildDetails {
    const bool hasDetails = !_model.details.empty();
    _detailsCard.hidden = !hasDetails;
    _detailsText.stringValue = hasDetails ? sentinel::ns(_model.details) : @"";
}

- (void)clearCopiedState {
    _copyShaButton.title = @"SHA-256";
    _copyDetailsButton.title = @"Copy";
}

- (void)flashCopied:(NSButton*)button {
    button.title = @"Copied ✓";
    __weak SentinelInspectorView* weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
                       SentinelInspectorView* strongSelf = weakSelf;
                       if (strongSelf) [strongSelf clearCopiedState];
                   });
}

- (void)reveal:(id)sender {
    (void)sender;
    sentinel::reveal_in_finder(_model.reveal_path);
}

- (void)copySha:(id)sender {
    sentinel::copy_to_pasteboard(sentinel::ns(_model.identity.sha256));
    [self flashCopied:_copyShaButton];
}

- (void)copyDetails:(id)sender {
    NSMutableString* text = [NSMutableString string];
    [text appendFormat:@"%@\n%@\n", sentinel::ns(_model.title), sentinel::ns(_model.subtitle)];
    for (const auto& field : _model.fields) {
        [text appendFormat:@"%@: %@\n", sentinel::ns(field.first), sentinel::ns(field.second)];
    }
    if (!_model.details.empty()) [text appendFormat:@"\n%@\n", sentinel::ns(_model.details)];
    sentinel::copy_to_pasteboard(text);
    [self flashCopied:_copyDetailsButton];
}

@end
