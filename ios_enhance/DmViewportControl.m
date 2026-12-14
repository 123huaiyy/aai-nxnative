#import "DmViewportControl.h"
#import <math.h>
#import <string.h>

typedef struct {
    int mode;        // 0 = Fit, 1 = Fill, 2 = Stretch, 3 = Custom
    CGFloat scale;   // 0.50 .. 1.40
    CGFloat scaleX;  // 0.70 .. 1.30
    CGFloat scaleY;  // 0.70 .. 1.30
    CGFloat offsetX; // -0.25 .. 0.25 (fraction of host area width)
    CGFloat offsetY; // -0.25 .. 0.25 (fraction of host area height)
    BOOL locked;
} DmViewportCfg;

static __weak UIView *g_vp_root = nil;
static void (^g_vp_relayout)(void) = nil;
static NSString *g_vp_posture = @"iphone";
static CGRect g_vp_last_host = {0};
static CGRect g_vp_last_game = {0};
static char g_vp_summary_buf[160];

static inline CGRect vp_aspect_fill(CGRect b, CGFloat aspect) {
    CGFloat w = b.size.width, h = b.size.height;
    if (w <= 0 || h <= 0 || aspect <= 0) return CGRectZero;
    if (w / h < aspect) w = h * aspect; else h = w / aspect;
    return CGRectMake(floor(CGRectGetMidX(b) - w / 2), floor(CGRectGetMidY(b) - h / 2), w, h);
}

static CGFloat vp_clamp(CGFloat v, CGFloat lo, CGFloat hi) {
    if (!isfinite(v)) return lo;
    return v < lo ? lo : (v > hi ? hi : v);
}

static DmViewportCfg vp_default_cfg(void) {
    DmViewportCfg c = { 0, 1.0, 1.0, 1.0, 0.0, 0.0, NO };
    return c;
}

static NSString *vp_detect_posture(CGRect b, BOOL separated, BOOL partiallyOpen, BOOL duoPortrait) {
    if (partiallyOpen || duoPortrait || separated) {
        return (partiallyOpen || duoPortrait) ? @"duo_half" : @"portrait";
    }
    if (UIDevice.currentDevice.userInterfaceIdiom == UIUserInterfaceIdiomPad) {
        return @"ipad";
    }
    CGFloat big = MAX(b.size.width, b.size.height);
    CGFloat small = MAX(MIN(b.size.width, b.size.height), 1.0);
    CGFloat ratio = big / small;
    // Unfolded foldable / iPhone Duo has a more square ratio (~1.20 .. 1.65)
    if (ratio >= 1.15 && ratio <= 1.68) {
        return @"duo_open";
    }
    return @"iphone";
}

static NSString *vp_posture_label(NSString *posture) {
    if ([posture isEqualToString:@"ipad"]) return @"iPad";
    if ([posture isEqualToString:@"duo_open"]) return @"iPhone Duo 展开";
    if ([posture isEqualToString:@"duo_half"]) return @"iPhone Duo 半折";
    if ([posture isEqualToString:@"portrait"]) return @"竖屏分屏";
    return @"iPhone";
}

static NSString *vp_defaults_key(NSString *posture) {
    return [NSString stringWithFormat:@"DmViewportConfigV1.%@", posture ?: @"iphone"];
}

static DmViewportCfg vp_load(NSString *posture) {
    DmViewportCfg c = vp_default_cfg();
    NSDictionary *d = [NSUserDefaults.standardUserDefaults dictionaryForKey:vp_defaults_key(posture)];
    if (![d isKindOfClass:NSDictionary.class]) return c;
    if ([d[@"mode"] isKindOfClass:NSNumber.class]) c.mode = (int)[d[@"mode"] integerValue];
    if (c.mode < 0 || c.mode > 3) c.mode = 0;
    if ([d[@"scale"] isKindOfClass:NSNumber.class]) c.scale = vp_clamp([d[@"scale"] doubleValue], 0.50, 1.40);
    if ([d[@"scaleX"] isKindOfClass:NSNumber.class]) c.scaleX = vp_clamp([d[@"scaleX"] doubleValue], 0.70, 1.30);
    if ([d[@"scaleY"] isKindOfClass:NSNumber.class]) c.scaleY = vp_clamp([d[@"scaleY"] doubleValue], 0.70, 1.30);
    if ([d[@"offsetX"] isKindOfClass:NSNumber.class]) c.offsetX = vp_clamp([d[@"offsetX"] doubleValue], -0.25, 0.25);
    if ([d[@"offsetY"] isKindOfClass:NSNumber.class]) c.offsetY = vp_clamp([d[@"offsetY"] doubleValue], -0.25, 0.25);
    if ([d[@"locked"] isKindOfClass:NSNumber.class]) c.locked = [d[@"locked"] boolValue];
    return c;
}

static void vp_save(NSString *posture, DmViewportCfg c) {
    NSDictionary *d = @{
        @"mode": @(c.mode),
        @"scale": @(c.scale),
        @"scaleX": @(c.scaleX),
        @"scaleY": @(c.scaleY),
        @"offsetX": @(c.offsetX),
        @"offsetY": @(c.offsetY),
        @"locked": @(c.locked),
    };
    [NSUserDefaults.standardUserDefaults setObject:d forKey:vp_defaults_key(posture)];
    [NSUserDefaults.standardUserDefaults synchronize];
}

static BOOL vp_is_identity(DmViewportCfg c) {
    return c.mode == 0 &&
           fabs(c.scale - 1.0) < 0.001 &&
           fabs(c.scaleX - 1.0) < 0.001 &&
           fabs(c.scaleY - 1.0) < 0.001 &&
           fabs(c.offsetX) < 0.001 &&
           fabs(c.offsetY) < 0.001;
}

static void vp_trigger_relayout(void) {
    if (g_vp_relayout) {
        g_vp_relayout();
    } else if (g_vp_root) {
        [g_vp_root setNeedsLayout];
        [g_vp_root layoutIfNeeded];
    }
}

// ---------- Interactive Visual Viewport Editor Overlay ----------

@interface DmViewportEditorView : UIView <UIGestureRecognizerDelegate>
@property (nonatomic, copy) NSString *posture;
@property (nonatomic) DmViewportCfg originalCfg;
@property (nonatomic) DmViewportCfg currentCfg;
@property (nonatomic, strong) CAShapeLayer *frameOutline;
@property (nonatomic, strong) UILabel *statusBadge;
@property (nonatomic, strong) UIView *panel;
@property (nonatomic, strong) UIButton *lockBtn;
@property (nonatomic, strong) NSArray<UIButton *> *modeBtns;
@property (nonatomic, strong) NSArray<UIButton *> *adjustBtns;
@property (nonatomic) CGPoint dragStartOffset;
@property (nonatomic) CGFloat pinchStartScale;
@end

static __weak DmViewportEditorView *g_vp_editor = nil;

@implementation DmViewportEditorView

- (instancetype)initWithFrame:(CGRect)frame posture:(NSString *)posture {
    if ((self = [super initWithFrame:frame])) {
        self.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        self.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.18];
        self.posture = posture ?: @"iphone";
        self.originalCfg = vp_load(self.posture);
        self.currentCfg = self.originalCfg;

        // Dashed golden outline showing live game viewport
        self.frameOutline = [CAShapeLayer layer];
        self.frameOutline.fillColor = UIColor.clearColor.CGColor;
        self.frameOutline.strokeColor = [UIColor colorWithRed:1.0 green:0.82 blue:0.35 alpha:0.95].CGColor;
        self.frameOutline.lineWidth = 2.5;
        self.frameOutline.lineDashPattern = @[@8, @5];
        [self.layer addSublayer:self.frameOutline];

        // Top status pill
        self.statusBadge = [UILabel new];
        self.statusBadge.font = [UIFont monospacedDigitSystemFontOfSize:13 weight:UIFontWeightSemibold];
        self.statusBadge.textColor = UIColor.whiteColor;
        self.statusBadge.textAlignment = NSTextAlignmentCenter;
        self.statusBadge.backgroundColor = [UIColor colorWithWhite:0.06 alpha:0.86];
        self.statusBadge.layer.cornerRadius = 12;
        self.statusBadge.layer.masksToBounds = YES;
        self.statusBadge.layer.borderColor = [UIColor colorWithRed:1.0 green:0.82 blue:0.35 alpha:0.5].CGColor;
        self.statusBadge.layer.borderWidth = 1.0;
        [self addSubview:self.statusBadge];

        // Bottom floating frosted control bar
        self.panel = [UIView new];
        self.panel.backgroundColor = [UIColor colorWithRed:0.07 green:0.08 blue:0.13 alpha:0.92];
        self.panel.layer.cornerRadius = 16;
        self.panel.layer.borderWidth = 1.0;
        self.panel.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.18].CGColor;
        [self addSubview:self.panel];

        UIButton *mFit = [self pillButton:@"保持比例" tag:0 action:@selector(tapMode:)];
        UIButton *mFill = [self pillButton:@"铺满裁剪" tag:1 action:@selector(tapMode:)];
        UIButton *mStretch = [self pillButton:@"全屏拉伸" tag:2 action:@selector(tapMode:)];
        UIButton *mPreset = [self pillButton:@"92%护边" tag:10 action:@selector(tapPreset92)];
        UIButton *mReset = [self pillButton:@"重置居中" tag:11 action:@selector(tapReset)];
        self.modeBtns = @[mFit, mFill, mStretch];

        UIStackView *row1 = [self hStack:@[mFit, mFill, mStretch, mPreset, mReset]];

        UIButton *sDown = [self pillButton:@"缩放−" tag:0 action:@selector(tapScaleDown)];
        UIButton *sUp   = [self pillButton:@"缩放+" tag:1 action:@selector(tapScaleUp)];
        UIButton *wDown = [self pillButton:@"宽−" tag:2 action:@selector(tapWidthDown)];
        UIButton *wUp   = [self pillButton:@"宽+" tag:3 action:@selector(tapWidthUp)];
        UIButton *hDown = [self pillButton:@"高−" tag:4 action:@selector(tapHeightDown)];
        UIButton *hUp   = [self pillButton:@"高+" tag:5 action:@selector(tapHeightUp)];
        self.adjustBtns = @[sDown, sUp, wDown, wUp, hDown, hUp];

        UIStackView *row2 = [self hStack:@[sDown, sUp, wDown, wUp, hDown, hUp]];

        self.lockBtn = [self pillButton:@"🔓 未锁定" tag:0 action:@selector(tapToggleLock)];
        UIButton *cancelBtn = [self pillButton:@"取消" tag:0 action:@selector(tapCancel)];
        UIButton *saveBtn = [self pillButton:@"保存并生效" tag:0 action:@selector(tapSave)];
        saveBtn.backgroundColor = [UIColor colorWithRed:0.16 green:0.52 blue:0.95 alpha:0.95];

        UIStackView *row3 = [self hStack:@[self.lockBtn, cancelBtn, saveBtn]];

        UIStackView *vbox = [[UIStackView alloc] initWithArrangedSubviews:@[row1, row2, row3]];
        vbox.axis = UILayoutConstraintAxisVertical;
        vbox.spacing = 6;
        vbox.distribution = UIStackViewDistributionFillEqually;
        vbox.translatesAutoresizingMaskIntoConstraints = NO;
        [self.panel addSubview:vbox];
        [NSLayoutConstraint activateConstraints:@[
            [vbox.topAnchor constraintEqualToAnchor:self.panel.topAnchor constant:8],
            [vbox.bottomAnchor constraintEqualToAnchor:self.panel.bottomAnchor constant:-8],
            [vbox.leadingAnchor constraintEqualToAnchor:self.panel.leadingAnchor constant:10],
            [vbox.trailingAnchor constraintEqualToAnchor:self.panel.trailingAnchor constant:-10],
        ]];

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
        pan.maximumNumberOfTouches = 1;
        pan.delegate = self;
        UIPinchGestureRecognizer *pinch = [[UIPinchGestureRecognizer alloc] initWithTarget:self action:@selector(handlePinch:)];
        pinch.delegate = self;
        [self addGestureRecognizer:pan];
        [self addGestureRecognizer:pinch];

        [self syncUI];
    }
    return self;
}

- (UIStackView *)hStack:(NSArray<UIView *> *)views {
    UIStackView *s = [[UIStackView alloc] initWithArrangedSubviews:views];
    s.axis = UILayoutConstraintAxisHorizontal;
    s.spacing = 6;
    s.distribution = UIStackViewDistributionFillEqually;
    return s;
}

- (UIButton *)pillButton:(NSString *)title tag:(NSInteger)tag action:(SEL)sel {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.tag = tag;
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    [b setTitleColor:[UIColor colorWithWhite:1.0 alpha:0.35] forState:UIControlStateDisabled];
    b.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    b.titleLabel.adjustsFontSizeToFitWidth = YES;
    b.titleLabel.minimumScaleFactor = 0.72;
    b.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.12];
    b.layer.cornerRadius = 8;
    [b.heightAnchor constraintEqualToConstant:34].active = YES;
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (BOOL)gestureRecognizer:(UIGestureRecognizer *)g shouldReceiveTouch:(UITouch *)touch {
    return ![touch.view isDescendantOfView:self.panel];
}

- (void)applyPreview {
    vp_save(self.posture, self.currentCfg);
    vp_trigger_relayout();
    [self syncUI];
}

- (void)syncUI {
    BOOL locked = self.currentCfg.locked;
    NSString *modeName = self.currentCfg.mode == 1 ? @"铺满" : (self.currentCfg.mode == 2 ? @"拉伸" : @"适应");
    NSString *lockTxt = locked ? @"🔒已锁定" : @"拖动移动 / 双指缩放";
    self.statusBadge.text = [NSString stringWithFormat:@"  %@ · %@ · 缩放 %d%% · 宽%d%% 高%d%% · %@  ",
                             vp_posture_label(self.posture), modeName,
                             (int)llround(self.currentCfg.scale * 100.0),
                             (int)llround(self.currentCfg.scaleX * 100.0),
                             (int)llround(self.currentCfg.scaleY * 100.0),
                             lockTxt];
    [self.lockBtn setTitle:(locked ? @"🔒 已锁定 (点此解锁)" : @"🔓 锁定下次启动尺寸") forState:UIControlStateNormal];
    self.lockBtn.backgroundColor = locked
        ? [UIColor colorWithRed:0.85 green:0.55 blue:0.12 alpha:0.92]
        : [UIColor colorWithWhite:1.0 alpha:0.12];
    for (UIButton *b in self.modeBtns) {
        BOOL sel = (self.currentCfg.mode == (int)b.tag) || (self.currentCfg.mode == 3 && b.tag == 0);
        b.backgroundColor = sel
            ? [UIColor colorWithRed:0.25 green:0.55 blue:0.95 alpha:0.85]
            : [UIColor colorWithWhite:1.0 alpha:0.12];
        b.enabled = !locked;
    }
    for (UIButton *b in self.adjustBtns) {
        b.enabled = !locked;
    }
    [self setNeedsLayout];
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGRect b = self.bounds;
    UIEdgeInsets safe = self.safeAreaInsets;
    CGRect game = g_vp_last_game;
    if (!CGRectIsEmpty(game)) {
        self.frameOutline.path = [UIBezierPath bezierPathWithRect:CGRectInset(game, 1.5, 1.5)].CGPath;
    }
    CGSize bs = [self.statusBadge sizeThatFits:CGSizeMake(b.size.width - 24, 30)];
    CGFloat bw = MIN(bs.width + 16, b.size.width - 24);
    self.statusBadge.frame = CGRectMake(floor((b.size.width - bw) * 0.5), MAX(safe.top + 8, 12), bw, 28);

    CGFloat pw = MIN(b.size.width - MAX(safe.left, safe.right) * 2 - 20, 560);
    if (pw < 300) pw = b.size.width - 16;
    CGFloat ph = 132;
    CGFloat py = b.size.height - MAX(safe.bottom, 10) - ph - 6;
    self.panel.frame = CGRectMake(floor((b.size.width - pw) * 0.5), py, pw, ph);
}

- (void)tapMode:(UIButton *)sender {
    if (_currentCfg.locked) return;
    _currentCfg.mode = (int)sender.tag;
    [self applyPreview];
}
- (void)tapPreset92 {
    if (_currentCfg.locked) return;
    _currentCfg.mode = 3;
    _currentCfg.scale = 0.92;
    _currentCfg.scaleX = 1.0;
    _currentCfg.scaleY = 1.0;
    _currentCfg.offsetX = 0.0;
    _currentCfg.offsetY = 0.0;
    [self applyPreview];
}
- (void)tapReset {
    if (_currentCfg.locked) return;
    DmViewportCfg c = vp_default_cfg();
    c.locked = NO;
    _currentCfg = c;
    [self applyPreview];
}
- (void)tapScaleDown { if (_currentCfg.locked) return; _currentCfg.scale = vp_clamp(_currentCfg.scale - 0.04, 0.50, 1.40); if (_currentCfg.mode == 0) _currentCfg.mode = 3; [self applyPreview]; }
- (void)tapScaleUp   { if (_currentCfg.locked) return; _currentCfg.scale = vp_clamp(_currentCfg.scale + 0.04, 0.50, 1.40); if (_currentCfg.mode == 0) _currentCfg.mode = 3; [self applyPreview]; }
- (void)tapWidthDown { if (_currentCfg.locked) return; _currentCfg.scaleX = vp_clamp(_currentCfg.scaleX - 0.04, 0.70, 1.30); if (_currentCfg.mode == 0) _currentCfg.mode = 3; [self applyPreview]; }
- (void)tapWidthUp   { if (_currentCfg.locked) return; _currentCfg.scaleX = vp_clamp(_currentCfg.scaleX + 0.04, 0.70, 1.30); if (_currentCfg.mode == 0) _currentCfg.mode = 3; [self applyPreview]; }
- (void)tapHeightDown{ if (_currentCfg.locked) return; _currentCfg.scaleY = vp_clamp(_currentCfg.scaleY - 0.04, 0.70, 1.30); if (_currentCfg.mode == 0) _currentCfg.mode = 3; [self applyPreview]; }
- (void)tapHeightUp  { if (_currentCfg.locked) return; _currentCfg.scaleY = vp_clamp(_currentCfg.scaleY + 0.04, 0.70, 1.30); if (_currentCfg.mode == 0) _currentCfg.mode = 3; [self applyPreview]; }

- (void)tapToggleLock {
    _currentCfg.locked = !_currentCfg.locked;
    [self applyPreview];
}

- (void)handlePan:(UIPanGestureRecognizer *)pan {
    if (_currentCfg.locked) return;
    if (pan.state == UIGestureRecognizerStateBegan) {
        self.dragStartOffset = CGPointMake(_currentCfg.offsetX, _currentCfg.offsetY);
    }
    CGPoint t = [pan translationInView:self];
    CGFloat hw = MAX(g_vp_last_host.size.width, 1.0);
    CGFloat hh = MAX(g_vp_last_host.size.height, 1.0);
    _currentCfg.offsetX = vp_clamp(self.dragStartOffset.x + t.x / hw, -0.25, 0.25);
    _currentCfg.offsetY = vp_clamp(self.dragStartOffset.y + t.y / hh, -0.25, 0.25);
    if (_currentCfg.mode == 0) _currentCfg.mode = 3;
    [self applyPreview];
}

- (void)handlePinch:(UIPinchGestureRecognizer *)pinch {
    if (_currentCfg.locked) return;
    if (pinch.state == UIGestureRecognizerStateBegan) {
        self.pinchStartScale = _currentCfg.scale;
    }
    _currentCfg.scale = vp_clamp(self.pinchStartScale * pinch.scale, 0.50, 1.40);
    if (_currentCfg.mode == 0) _currentCfg.mode = 3;
    [self applyPreview];
}

- (void)tapCancel {
    vp_save(self.posture, self.originalCfg);
    vp_trigger_relayout();
    [self removeFromSuperview];
    g_vp_editor = nil;
}

- (void)tapSave {
    vp_save(self.posture, self.currentCfg);
    vp_trigger_relayout();
    [self removeFromSuperview];
    g_vp_editor = nil;
}

@end

// ---------- Public C API ----------

void dm_viewport_attach(UIView *rootView, void (^relayoutBlock)(void)) {
    g_vp_root = rootView;
    g_vp_relayout = [relayoutBlock copy];
}

DmLayout dm_viewport_apply(DmLayout base, CGRect containerBounds, UIEdgeInsets safeInsets,
                           BOOL partiallyOpen, BOOL duoPortrait, CGFloat aspect) {
    if (CGRectIsEmpty(containerBounds) || CGRectIsEmpty(base.game)) return base;
    g_vp_posture = vp_detect_posture(containerBounds, base.separated, partiallyOpen, duoPortrait);

    // Host area: in separated mode (portrait / iPhone Duo half-open), stay in the upper region above controls;
    // in overlay mode (iPhone landscape / iPad / iPhone Duo unfolded), use full containerBounds.
    CGRect host = containerBounds;
    if (base.separated) {
        CGRect safe = UIEdgeInsetsInsetRect(containerBounds, safeInsets);
        CGFloat topY = CGRectGetMinY(safe);
        CGFloat botY = CGRectGetMinY(base.controls);
        if (botY > topY + 20) {
            host = CGRectMake(CGRectGetMinX(safe), topY, safe.size.width, botY - topY);
        } else {
            host = base.game;
        }
    }
    g_vp_last_host = host;

    DmViewportCfg cfg = vp_load(g_vp_posture);
    if (vp_is_identity(cfg)) {
        g_vp_last_game = base.game;
        return base;
    }

    CGRect r;
    if (cfg.mode == 1) {
        r = vp_aspect_fill(host, aspect > 0 ? aspect : DM_PICTURE_16_9);
    } else if (cfg.mode == 2) {
        r = host;
    } else {
        r = dm_aspect_fit(host, aspect > 0 ? aspect : DM_PICTURE_16_9);
    }

    CGFloat w = r.size.width * cfg.scale * cfg.scaleX;
    CGFloat h = r.size.height * cfg.scale * cfg.scaleY;
    CGFloat cx = CGRectGetMidX(host) + cfg.offsetX * host.size.width;
    CGFloat cy = CGRectGetMidY(host) + cfg.offsetY * host.size.height;
    base.game = CGRectMake(floor(cx - w * 0.5), floor(cy - h * 0.5), floor(w), floor(h));
    g_vp_last_game = base.game;
    return base;
}

void dm_viewport_editor_open(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!g_vp_root || g_vp_editor) return;
        DmViewportEditorView *ed = [[DmViewportEditorView alloc] initWithFrame:g_vp_root.bounds posture:g_vp_posture];
        [g_vp_root addSubview:ed];
        g_vp_editor = ed;
    });
}

bool dm_viewport_is_locked(void) {
    return vp_load(g_vp_posture).locked ? true : false;
}

void dm_viewport_set_locked(bool locked) {
    DmViewportCfg c = vp_load(g_vp_posture);
    c.locked = locked ? YES : NO;
    vp_save(g_vp_posture, c);
}

int dm_viewport_mode(void) {
    return vp_load(g_vp_posture).mode;
}

void dm_viewport_set_mode(int mode) {
    DmViewportCfg c = vp_load(g_vp_posture);
    if (c.locked) return;
    if (mode < 0 || mode > 3) mode = 0;
    c.mode = mode;
    vp_save(g_vp_posture, c);
    vp_trigger_relayout();
}

void dm_viewport_reset(void) {
    DmViewportCfg c = vp_default_cfg();
    vp_save(g_vp_posture, c);
    vp_trigger_relayout();
}

const char *dm_viewport_summary(void) {
    DmViewportCfg c = vp_load(g_vp_posture);
    const char *modeStr = c.mode == 1 ? "铺满" : (c.mode == 2 ? "拉伸" : (c.mode == 3 ? "自定义" : "适应"));
    NSString *s = [NSString stringWithFormat:@"%@ · %s %d%%%@",
                   vp_posture_label(g_vp_posture),
                   modeStr,
                   (int)llround(c.scale * 100.0),
                   c.locked ? @" · 已锁定" : @""];
    strncpy(g_vp_summary_buf, s.UTF8String ?: "", sizeof(g_vp_summary_buf) - 1);
    g_vp_summary_buf[sizeof(g_vp_summary_buf) - 1] = 0;
    return g_vp_summary_buf;
}
