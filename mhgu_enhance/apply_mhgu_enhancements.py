#!/usr/bin/env python3
"""Idempotent enhancer for WiseManChris/MHGURecomp-iOS (Adaptive & OldChip variants).

Adds:
1. Toggleable per-cheat & master-switch support in runtime/cheats.c (default OFF on launch,
   restores original ARM code words when disabled, auto-copies bundled cheats into Documents/cheats/).
2. iPad / iPhone / iPhone Duo posture-aware viewport adaptation + interactive visual resize & lock
   editor persisted per posture in NSUserDefaults.
3. In-game gear menu entries for "画面适配与锁定" and "金手指" (with native UIKit toggle sheet).
4. Stylized Simplified Chinese launch / Play overlay using bundled launcher_bg.jpg.
5. Info.plist updates (UIRequiresFullScreen=false, portrait+landscape support for iPad/iPhone Duo).
"""
import plistlib
import sys
from pathlib import Path


CHEATS_HEADER_DECLS = """
// ---- Toggleable iOS cheat control API (MHGU Enhance)
int mhgu_cheats_count(void);
const char *mhgu_cheats_name(int index);
int mhgu_cheats_master(void);
void mhgu_cheats_set_master(int on);
int mhgu_cheats_enabled(int index);
void mhgu_cheats_set_enabled(int index, int on);
"""

CHEATS_PATCH_MARKER = "/* MHGU_TOGGLE_CHEATS_V1 */"

CHEATS_EXTRA_STATE = """/* MHGU_TOGGLE_CHEATS_V1 */
#include <pthread.h>
static pthread_mutex_t g_cheats_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_cheats_master = false;
typedef struct { uint32_t addr; uint32_t orig; int cheat_idx; } OrigCodeWord;
static OrigCodeWord g_orig_words[512];
static int g_norig_words = 0;
static int g_cur_idx = -1;

static void record_orig_code_word(uint32_t addr) {
    if (g_cur_idx < 0 || !kernel_mapped(addr, 4)) return;
    for (int i = 0; i < g_norig_words; i++) {
        if (g_orig_words[i].addr == addr) return;
    }
    if (g_norig_words < (int)(sizeof(g_orig_words) / sizeof(g_orig_words[0]))) {
        uint32_t orig = 0;
        memcpy(&orig, G2H(addr), 4);
        g_orig_words[g_norig_words++] = (OrigCodeWord){ addr, orig, g_cur_idx };
    }
}

static void restore_code_for_cheat(int idx) {
    for (int i = 0; i < g_norig_words; i++) {
        if (idx < 0 || g_orig_words[i].cheat_idx == idx) {
            uint32_t a = g_orig_words[i].addr;
            if (kernel_mapped(a, 4)) {
                memcpy(G2H(a), &g_orig_words[i].orig, 4);
            }
        }
    }
}

int mhgu_cheats_count(void) {
    pthread_mutex_lock(&g_cheats_mu);
    int n = ncheats;
    pthread_mutex_unlock(&g_cheats_mu);
    return n;
}

const char *mhgu_cheats_name(int index) {
    pthread_mutex_lock(&g_cheats_mu);
    const char *res = (index >= 0 && index < ncheats) ? cheats[index].name : "";
    pthread_mutex_unlock(&g_cheats_mu);
    return res;
}

int mhgu_cheats_master(void) {
    pthread_mutex_lock(&g_cheats_mu);
    int v = g_cheats_master ? 1 : 0;
    pthread_mutex_unlock(&g_cheats_mu);
    return v;
}

void mhgu_cheats_set_master(int on) {
    pthread_mutex_lock(&g_cheats_mu);
    bool want = on != 0;
    if (g_cheats_master && !want) {
        restore_code_for_cheat(-1);
    }
    g_cheats_master = want;
    pthread_mutex_unlock(&g_cheats_mu);
}

int mhgu_cheats_enabled(int index) {
    pthread_mutex_lock(&g_cheats_mu);
    int v = (index >= 0 && index < ncheats && cheats[index].enabled) ? 1 : 0;
    pthread_mutex_unlock(&g_cheats_mu);
    return v;
}

void mhgu_cheats_set_enabled(int index, int on) {
    pthread_mutex_lock(&g_cheats_mu);
    if (index >= 0 && index < ncheats) {
        bool want = on != 0;
        if (cheats[index].enabled && !want) {
            restore_code_for_cheat(index);
        }
        cheats[index].enabled = want;
    }
    pthread_mutex_unlock(&g_cheats_mu);
}
"""

TOUCH_HUNTER_ENHANCE_OBJC = r"""
/* MHGU_ENHANCE_UI_V1 */
#import <QuartzCore/QuartzCore.h>
#include "rt.h"

// ---- Copy bundled cheats/*.txt into Documents/cheats/ once if missing
static void mhgu_install_bundled_cheats_if_needed(void) {
    NSString *bundleCheats = [[[NSBundle mainBundle] resourcePath] stringByAppendingPathComponent:@"cheats"];
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:bundleCheats isDirectory:&isDir] || !isDir) return;
    NSArray<NSString *> *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (!docs.count) return;
    NSString *dstDir = [docs.firstObject stringByAppendingPathComponent:@"cheats"];
    [fm createDirectoryAtPath:dstDir withIntermediateDirectories:YES attributes:nil error:nil];
    NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:bundleCheats error:nil];
    for (NSString *name in items) {
        if (![name.lowercaseString hasSuffix:@".txt"]) continue;
        NSString *src = [bundleCheats stringByAppendingPathComponent:name];
        NSString *dst = [dstDir stringByAppendingPathComponent:name];
        if (![fm fileExistsAtPath:dst]) {
            [fm copyItemAtPath:src toPath:dst error:nil];
        }
    }
}

// ---- Posture-aware iPad / iPhone / iPhone Duo Viewport Manager & Interactive Editor
static NSString *mhguViewportPosture(CGSize size) {
    CGFloat w = MAX(size.width, 1.0), h = MAX(size.height, 1.0);
    CGFloat aspect = MAX(w, h) / MIN(w, h);
    BOOL isPad = (UIDevice.currentDevice.userInterfaceIdiom == UIUserInterfaceIdiomPad);
    if (isPad) return (w >= h) ? @"ipad_land" : @"ipad_port";
    if (aspect < 1.48) return (w >= h) ? @"duo_open" : @"duo_half";
    return (w >= h) ? @"iphone_land" : @"iphone_port";
}

static NSString *mhguPostureLabel(NSString *posture) {
    if ([posture isEqualToString:@"ipad_land"]) return @"iPad 横屏";
    if ([posture isEqualToString:@"ipad_port"]) return @"iPad 竖屏";
    if ([posture isEqualToString:@"duo_open"])  return @"iPhone Duo 展开态";
    if ([posture isEqualToString:@"duo_half"])  return @"iPhone Duo 折叠/分屏";
    if ([posture isEqualToString:@"iphone_port"]) return @"iPhone 竖屏";
    return @"iPhone 横屏";
}

@interface MHGUViewportController : NSObject
@property(nonatomic, weak) UIWindow *window;
@property(nonatomic, copy) void (^onDone)(void);
+ (instancetype)shared;
- (void)applyToWindow:(UIWindow *)window;
- (void)presentEditorInWindow:(UIWindow *)window onDone:(void (^)(void))onDone;
- (NSString *)currentPostureDescription;
@end

@implementation MHGUViewportController {
    UIView *_overlay;
    CAShapeLayer *_frameLayer;
    UILabel *_infoLabel;
    UISlider *_scaleSlider;
    UISlider *_aspectXSlider;
    UISlider *_aspectYSlider;
    UIButton *_lockBtn;
    CGFloat _scale, _aspectX, _aspectY, _offsetX, _offsetY;
    NSInteger _mode; // 0=auto-fit, 1=fill, 2=stretch, 3=custom
    BOOL _locked;
    NSString *_activePosture;
}

+ (instancetype)shared {
    static MHGUViewportController *inst;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ inst = [MHGUViewportController new]; });
    return inst;
}

- (NSString *)keyForPosture:(NSString *)p {
    return [@"MHGUViewportConfigV1." stringByAppendingString:p ?: @"default"];
}

- (void)loadForSize:(CGSize)size {
    _activePosture = mhguViewportPosture(size);
    NSDictionary *d = [NSUserDefaults.standardUserDefaults dictionaryForKey:[self keyForPosture:_activePosture]];
    _scale   = d[@"scale"]   ? [d[@"scale"] doubleValue]   : 1.0;
    _aspectX = d[@"aspectX"] ? [d[@"aspectX"] doubleValue] : 1.0;
    _aspectY = d[@"aspectY"] ? [d[@"aspectY"] doubleValue] : 1.0;
    _offsetX = d[@"offsetX"] ? [d[@"offsetX"] doubleValue] : 0.0;
    _offsetY = d[@"offsetY"] ? [d[@"offsetY"] doubleValue] : 0.0;
    _mode    = d[@"mode"]    ? [d[@"mode"] integerValue]   : 0;
    _locked  = d[@"locked"]  ? [d[@"locked"] boolValue]    : NO;
    _scale   = MIN(MAX(_scale, 0.45), 1.45);
    _aspectX = MIN(MAX(_aspectX, 0.55), 1.45);
    _aspectY = MIN(MAX(_aspectY, 0.55), 1.45);
    _offsetX = MIN(MAX(_offsetX, -0.45), 0.45);
    _offsetY = MIN(MAX(_offsetY, -0.45), 0.45);
}

- (void)saveCurrent {
    if (!_activePosture) return;
    NSDictionary *d = @{
        @"scale": @(_scale),
        @"aspectX": @(_aspectX),
        @"aspectY": @(_aspectY),
        @"offsetX": @(_offsetX),
        @"offsetY": @(_offsetY),
        @"mode": @(_mode),
        @"locked": @(_locked),
    };
    [NSUserDefaults.standardUserDefaults setObject:d forKey:[self keyForPosture:_activePosture]];
}

- (CGRect)computedFrameForBounds:(CGRect)bounds {
    CGFloat W = MAX(bounds.size.width, 1.0);
    CGFloat H = MAX(bounds.size.height, 1.0);
    CGFloat targetW = W, targetH = H;
    CGFloat gameAspect = 16.0 / 9.0;
    if (_mode == 0) {
        // Fit 16:9 cleanly inside container (ideal for iPad 4:3 & iPhone Duo!)
        if (W / H > gameAspect) {
            targetH = H;
            targetW = H * gameAspect;
        } else {
            targetW = W;
            targetH = W / gameAspect;
        }
    } else if (_mode == 1) {
        // Fill screen keeping 16:9
        if (W / H > gameAspect) {
            targetW = W;
            targetH = W / gameAspect;
        } else {
            targetH = H;
            targetW = H * gameAspect;
        }
    } else if (_mode == 2) {
        // Full stretch to screen
        targetW = W;
        targetH = H;
    } else {
        // Custom: start from 16:9 fit and apply scale/aspect multipliers
        if (W / H > gameAspect) {
            targetH = H;
            targetW = H * gameAspect;
        } else {
            targetW = W;
            targetH = W / gameAspect;
        }
    }
    targetW *= _scale * _aspectX;
    targetH *= _scale * _aspectY;
    CGFloat cx = W * 0.5 + _offsetX * W;
    CGFloat cy = H * 0.5 + _offsetY * H;
    return CGRectMake(round(cx - targetW * 0.5), round(cy - targetH * 0.5),
                      MAX(120, round(targetW)), MAX(80, round(targetH)));
}

- (void)applyToWindow:(UIWindow *)window {
    if (!window) return;
    _window = window;
    window.backgroundColor = UIColor.blackColor;
    [self loadForSize:window.bounds.size];
    UIView *gameView = window.rootViewController.view;
    if (!gameView) return;
    CGRect target = [self computedFrameForBounds:window.bounds];
    if (!CGRectEqualToRect(gameView.frame, target)) {
        gameView.frame = target;
        [gameView setNeedsLayout];
    }
    [self refreshEditorOverlay];
}

- (NSString *)currentPostureDescription {
    CGSize sz = _window ? _window.bounds.size : UIScreen.mainScreen.bounds.size;
    [self loadForSize:sz];
    NSString *p = mhguPostureLabel(_activePosture);
    return [NSString stringWithFormat:@"%@ · %@", p, _locked ? @"已锁定" : @"自适应"];
}

- (void)refreshEditorOverlay {
    if (!_overlay || !_window) return;
    CGRect target = [self computedFrameForBounds:_window.bounds];
    _frameLayer.path = [UIBezierPath bezierPathWithRect:target].CGPath;
    _infoLabel.text = [NSString stringWithFormat:@"%@ | 缩放 %.0f%% · 宽 %.0f%% · 高 %.0f%% · 偏移 (%.0f, %.0f) | %@",
                       mhguPostureLabel(_activePosture),
                       _scale * 100.0, _aspectX * 100.0, _aspectY * 100.0,
                       _offsetX * 100.0, _offsetY * 100.0,
                       _locked ? @"已锁定（下次启动自动恢复）" : @"未锁定"];
    _scaleSlider.value = (float)_scale;
    _aspectXSlider.value = (float)_aspectX;
    _aspectYSlider.value = (float)_aspectY;
    [_lockBtn setTitle:(_locked ? @"🔒 已锁定（点击解锁）" : @"🔓 锁定当前画面") forState:UIControlStateNormal];
    _lockBtn.backgroundColor = _locked
        ? [UIColor colorWithRed:0.80 green:0.58 blue:0.16 alpha:0.95]
        : [UIColor colorWithWhite:0.22 alpha:0.92];
}

- (void)applyLiveAndUpdate {
    if (!_window) return;
    UIView *gameView = _window.rootViewController.view;
    if (gameView) {
        gameView.frame = [self computedFrameForBounds:_window.bounds];
        [gameView setNeedsLayout];
    }
    [self saveCurrent];
    [self refreshEditorOverlay];
}

- (UIButton *)pillButton:(NSString *)title action:(SEL)sel {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
    b.backgroundColor = [UIColor colorWithWhite:0.18 alpha:0.92];
    b.layer.cornerRadius = 9;
    b.contentEdgeInsets = UIEdgeInsetsMake(7, 11, 7, 11);
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (UIStackView *)sliderRow:(NSString *)label min:(float)mn max:(float)mx outSlider:(UISlider **)outS action:(SEL)sel {
    UILabel *l = [UILabel new];
    l.text = label;
    l.textColor = [UIColor colorWithWhite:0.92 alpha:1];
    l.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    [l.widthAnchor constraintEqualToConstant:48].active = YES;
    UISlider *s = [UISlider new];
    s.minimumValue = mn; s.maximumValue = mx;
    s.tintColor = [UIColor colorWithRed:0.92 green:0.72 blue:0.28 alpha:1];
    [s addTarget:self action:sel forControlEvents:UIControlEventValueChanged];
    *outS = s;
    UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:@[l, s]];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.spacing = 8;
    return row;
}

- (void)presentEditorInWindow:(UIWindow *)window onDone:(void (^)(void))onDone {
    if (!window || _overlay) return;
    _window = window;
    self.onDone = onDone;
    [self loadForSize:window.bounds.size];

    _overlay = [[UIView alloc] initWithFrame:window.bounds];
    _overlay.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _overlay.backgroundColor = [UIColor colorWithWhite:0 alpha:0.22];

    _frameLayer = [CAShapeLayer layer];
    _frameLayer.fillColor = UIColor.clearColor.CGColor;
    _frameLayer.strokeColor = [UIColor colorWithRed:0.95 green:0.77 blue:0.32 alpha:0.95].CGColor;
    _frameLayer.lineWidth = 2.5;
    _frameLayer.lineDashPattern = @[@8, @5];
    [_overlay.layer addSublayer:_frameLayer];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
    pan.maximumNumberOfTouches = 1;
    UIPinchGestureRecognizer *pinch = [[UIPinchGestureRecognizer alloc] initWithTarget:self action:@selector(handlePinch:)];
    [_overlay addGestureRecognizer:pan];
    [_overlay addGestureRecognizer:pinch];

    UIView *panel = [UIView new];
    panel.translatesAutoresizingMaskIntoConstraints = NO;
    panel.backgroundColor = [UIColor colorWithRed:0.08 green:0.08 blue:0.10 alpha:0.94];
    panel.layer.cornerRadius = 16;
    panel.layer.borderWidth = 1;
    panel.layer.borderColor = [UIColor colorWithRed:0.92 green:0.72 blue:0.28 alpha:0.45].CGColor;
    [_overlay addSubview:panel];

    UILabel *title = [UILabel new];
    title.text = @"画面适配与锁定（单指拖动位置 · 双指捏合缩放）";
    title.textColor = [UIColor colorWithRed:0.96 green:0.82 blue:0.46 alpha:1];
    title.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    title.textAlignment = NSTextAlignmentCenter;

    _infoLabel = [UILabel new];
    _infoLabel.textColor = [UIColor colorWithWhite:0.82 alpha:1];
    _infoLabel.font = [UIFont systemFontOfSize:11];
    _infoLabel.textAlignment = NSTextAlignmentCenter;
    _infoLabel.numberOfLines = 2;

    UIStackView *presets = [[UIStackView alloc] initWithArrangedSubviews:@[
        [self pillButton:@"16:9 适配" action:@selector(presetFit)],
        [self pillButton:@"满屏填充" action:@selector(presetFill)],
        [self pillButton:@"全屏拉伸" action:@selector(presetStretch)],
        [self pillButton:@"92% 留边" action:@selector(presetSafe92)],
        [self pillButton:@"重置居中" action:@selector(presetReset)],
    ]];
    presets.axis = UILayoutConstraintAxisHorizontal;
    presets.spacing = 6;
    presets.distribution = UIStackViewDistributionFillProportionally;

    UISlider *s1 = nil, *s2 = nil, *s3 = nil;
    UIStackView *r1 = [self sliderRow:@"整体" min:0.45f max:1.45f outSlider:&s1 action:@selector(sliderChanged:)];
    UIStackView *r2 = [self sliderRow:@"宽比" min:0.55f max:1.45f outSlider:&s2 action:@selector(sliderChanged:)];
    UIStackView *r3 = [self sliderRow:@"高比" min:0.55f max:1.45f outSlider:&s3 action:@selector(sliderChanged:)];
    _scaleSlider = s1; _aspectXSlider = s2; _aspectYSlider = s3;

    _lockBtn = [self pillButton:@"🔓 锁定当前画面" action:@selector(toggleLock)];
    UIButton *doneBtn = [self pillButton:@"完成并保存" action:@selector(closeEditor)];
    doneBtn.backgroundColor = [UIColor colorWithRed:0.18 green:0.55 blue:0.32 alpha:0.95];

    UIStackView *bottomRow = [[UIStackView alloc] initWithArrangedSubviews:@[_lockBtn, doneBtn]];
    bottomRow.axis = UILayoutConstraintAxisHorizontal;
    bottomRow.spacing = 10;
    bottomRow.distribution = UIStackViewDistributionFillEqually;

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[title, _infoLabel, presets, r1, r2, r3, bottomRow]];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 8;
    [panel addSubview:stack];

    [NSLayoutConstraint activateConstraints:@[
        [panel.centerXAnchor constraintEqualToAnchor:_overlay.centerXAnchor],
        [panel.bottomAnchor constraintEqualToAnchor:_overlay.safeAreaLayoutGuide.bottomAnchor constant:-10],
        [panel.widthAnchor constraintLessThanOrEqualToAnchor:_overlay.widthAnchor constant:-20],
        [panel.widthAnchor constraintLessThanOrEqualToConstant:520],
        [stack.topAnchor constraintEqualToAnchor:panel.topAnchor constant:12],
        [stack.bottomAnchor constraintEqualToAnchor:panel.bottomAnchor constant:-12],
        [stack.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:14],
        [stack.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-14],
    ]];

    [window addSubview:_overlay];
    [self refreshEditorOverlay];
}

- (void)handlePan:(UIPanGestureRecognizer *)pan {
    if (_locked || !_window) return;
    CGPoint t = [pan translationInView:_overlay];
    [pan setTranslation:CGPointZero inView:_overlay];
    _offsetX = MIN(MAX(_offsetX + t.x / MAX(_window.bounds.size.width, 1), -0.45), 0.45);
    _offsetY = MIN(MAX(_offsetY + t.y / MAX(_window.bounds.size.height, 1), -0.45), 0.45);
    [self applyLiveAndUpdate];
}

- (void)handlePinch:(UIPinchGestureRecognizer *)pinch {
    if (_locked) return;
    _scale = MIN(MAX(_scale * pinch.scale, 0.45), 1.45);
    pinch.scale = 1.0;
    _mode = 3;
    [self applyLiveAndUpdate];
}

- (void)sliderChanged:(UISlider *)sender {
    if (_locked) { [self refreshEditorOverlay]; return; }
    _scale = _scaleSlider.value;
    _aspectX = _aspectXSlider.value;
    _aspectY = _aspectYSlider.value;
    if (sender != _scaleSlider) _mode = 3;
    [self applyLiveAndUpdate];
}

- (void)presetFit     { _locked = NO; _mode = 0; _scale = 1.0; _aspectX = 1.0; _aspectY = 1.0; _offsetX = 0; _offsetY = 0; [self applyLiveAndUpdate]; }
- (void)presetFill    { _locked = NO; _mode = 1; _scale = 1.0; _aspectX = 1.0; _aspectY = 1.0; _offsetX = 0; _offsetY = 0; [self applyLiveAndUpdate]; }
- (void)presetStretch { _locked = NO; _mode = 2; _scale = 1.0; _aspectX = 1.0; _aspectY = 1.0; _offsetX = 0; _offsetY = 0; [self applyLiveAndUpdate]; }
- (void)presetSafe92  { _locked = NO; _mode = 0; _scale = 0.92; _aspectX = 1.0; _aspectY = 1.0; _offsetX = 0; _offsetY = 0; [self applyLiveAndUpdate]; }
- (void)presetReset   { [self presetFit]; }

- (void)toggleLock {
    _locked = !_locked;
    [self applyLiveAndUpdate];
}

- (void)closeEditor {
    [self saveCurrent];
    [_overlay removeFromSuperview];
    _overlay = nil;
    _frameLayer = nil;
    void (^cb)(void) = self.onDone;
    self.onDone = nil;
    if (cb) cb();
}
@end

// ---- Native UIKit Toggleable Cheats Sheet for MHGU
@interface MHGUCheatsSheet : UIViewController <UITableViewDataSource, UITableViewDelegate>
@end

@implementation MHGUCheatsSheet {
    UITableView *_table;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.07 green:0.07 blue:0.09 alpha:1];
    self.title = @"单机金手指 · 怪物猎人GU";
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"完成" style:UIBarButtonItemStyleDone target:self action:@selector(dismissSelf)];
    _table = [[UITableView alloc] initWithFrame:self.view.bounds style:UITableViewStyleInsetGrouped];
    _table.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _table.backgroundColor = self.view.backgroundColor;
    _table.dataSource = self;
    _table.delegate = self;
    [self.view addSubview:_table];
}

- (void)dismissSelf { [self dismissViewControllerAnimated:YES completion:nil]; }

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return 2; }

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return section == 0 ? 1 : MAX(mhgu_cheats_count(), 1);
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    return section == 0 ? @"总开关（每次启动默认关闭）" : @"可选金手指（可逐项随时开关）";
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == 1) return @"支持在「文件」App → MHGURecomp → cheats 目录放入更多 Switch 大气层格式 .txt 金手指。";
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"c"];
    if (!cell) cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"c"];
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    cell.backgroundColor = [UIColor colorWithRed:0.13 green:0.13 blue:0.16 alpha:1];
    cell.textLabel.textColor = UIColor.whiteColor;
    cell.detailTextLabel.textColor = [UIColor colorWithWhite:0.65 alpha:1];

    if (indexPath.section == 0) {
        cell.textLabel.text = @"启用单机金手指";
        cell.detailTextLabel.text = mhgu_cheats_master() ? @"已开启 · 下方勾选项实时生效" : @"已关闭 · 关闭总开关会自动还原代码";
        UISwitch *sw = [UISwitch new];
        sw.onTintColor = [UIColor colorWithRed:0.90 green:0.68 blue:0.22 alpha:1];
        sw.on = mhgu_cheats_master() != 0;
        [sw addTarget:self action:@selector(masterToggled:) forControlEvents:UIControlEventValueChanged];
        cell.accessoryView = sw;
    } else if (mhgu_cheats_count() == 0) {
        cell.textLabel.text = @"未检测到金手指文件";
        cell.detailTextLabel.text = @"请确认 Documents/cheats/ 存在 .txt 文件";
        cell.accessoryView = nil;
    } else {
        int idx = (int)indexPath.row;
        const char *nm = mhgu_cheats_name(idx);
        cell.textLabel.text = nm ? [NSString stringWithUTF8String:nm] : @"";
        cell.detailTextLabel.text = nil;
        UISwitch *sw = [UISwitch new];
        sw.tag = idx;
        sw.onTintColor = [UIColor colorWithRed:0.90 green:0.68 blue:0.22 alpha:1];
        sw.enabled = mhgu_cheats_master() != 0;
        sw.on = mhgu_cheats_enabled(idx) != 0;
        [sw addTarget:self action:@selector(itemToggled:) forControlEvents:UIControlEventValueChanged];
        cell.accessoryView = sw;
    }
    return cell;
}

- (void)masterToggled:(UISwitch *)sw {
    mhgu_cheats_set_master(sw.isOn ? 1 : 0);
    [_table reloadData];
}

- (void)itemToggled:(UISwitch *)sw {
    mhgu_cheats_set_enabled((int)sw.tag, sw.isOn ? 1 : 0);
}
@end

// ---- Stylized Simplified Chinese AAA Title-Screen Launch Overlay (Left clear art, Right Play, Top-Right Settings)
@interface MHGULaunchOverlay : UIView
@property(nonatomic, weak) UIWindow *hostWindow;
@property(nonatomic, copy) void (^onOpenCheats)(void);
@end

@implementation MHGULaunchOverlay {
    CAGradientLayer *_scrimLayer;
    UILabel *_postureBadge;
    UIView *_settingsModal;
}

- (instancetype)initWithWindow:(UIWindow *)window onOpenCheats:(void (^)(void))onOpenCheats {
    if ((self = [super initWithFrame:window.bounds])) {
        _hostWindow = window;
        _onOpenCheats = [onOpenCheats copy];
        self.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        self.backgroundColor = [UIColor colorWithRed:0.04 green:0.04 blue:0.06 alpha:1];

        NSString *bgPath = [[NSBundle mainBundle] pathForResource:@"launcher_bg" ofType:@"jpg"];
        if (bgPath) {
            UIImageView *bg = [[UIImageView alloc] initWithFrame:self.bounds];
            bg.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
            bg.contentMode = UIViewContentModeScaleAspectFill;
            bg.clipsToBounds = YES;
            bg.image = [UIImage imageWithContentsOfFile:bgPath];
            [self addSubview:bg];
        }

        _scrimLayer = [CAGradientLayer layer];
        _scrimLayer.frame = self.bounds;
        _scrimLayer.colors = @[
            (id)[UIColor colorWithWhite:0 alpha:0.03].CGColor,
            (id)[UIColor colorWithWhite:0 alpha:0.10].CGColor,
            (id)[UIColor colorWithWhite:0 alpha:0.62].CGColor,
            (id)[UIColor colorWithWhite:0 alpha:0.86].CGColor,
        ];
        _scrimLayer.locations = @[@0.0, @0.46, @0.72, @1.0];
        _scrimLayer.startPoint = CGPointMake(0.0, 0.5);
        _scrimLayer.endPoint = CGPointMake(1.0, 0.5);
        [self.layer addSublayer:_scrimLayer];

        // Top-right floating glass "设置汇总" button
        UIButton *settingsBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        settingsBtn.translatesAutoresizingMaskIntoConstraints = NO;
        [settingsBtn setTitle:@"  设置汇总" forState:UIControlStateNormal];
        [settingsBtn setImage:[UIImage systemImageNamed:@"gearshape.fill"] forState:UIControlStateNormal];
        settingsBtn.tintColor = UIColor.whiteColor;
        [settingsBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        settingsBtn.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
        settingsBtn.backgroundColor = [UIColor colorWithWhite:0.08 alpha:0.72];
        settingsBtn.layer.cornerRadius = 18;
        settingsBtn.layer.borderWidth = 1.0;
        settingsBtn.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.24].CGColor;
        settingsBtn.contentEdgeInsets = UIEdgeInsetsMake(8, 14, 8, 16);
        [settingsBtn addTarget:self action:@selector(openSettingsSummary) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:settingsBtn];

        // Right-aligned hero title + Play column (keeps left side 100% unobstructed for art!)
        UIView *rightPanel = [UIView new];
        rightPanel.translatesAutoresizingMaskIntoConstraints = NO;
        [self addSubview:rightPanel];

        UILabel *badge = [UILabel new];
        badge.text = @"  经典狩猎 · 1.4.0 增强版  ";
        badge.textColor = [UIColor colorWithRed:0.98 green:0.84 blue:0.46 alpha:1];
        badge.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBold];
        badge.backgroundColor = [UIColor colorWithRed:0.88 green:0.65 blue:0.18 alpha:0.28];
        badge.layer.cornerRadius = 10;
        badge.layer.borderWidth = 1.0;
        badge.layer.borderColor = [UIColor colorWithRed:0.95 green:0.78 blue:0.35 alpha:0.75].CGColor;
        badge.clipsToBounds = YES;
        badge.textAlignment = NSTextAlignmentCenter;

        UILabel *title = [UILabel new];
        title.text = @"怪物猎人 XX / GU";
        title.textColor = UIColor.whiteColor;
        title.font = [UIFont systemFontOfSize:30 weight:UIFontWeightHeavy];
        title.textAlignment = NSTextAlignmentRight;
        title.layer.shadowColor = UIColor.blackColor.CGColor;
        title.layer.shadowOpacity = 0.85;
        title.layer.shadowRadius = 8;
        title.layer.shadowOffset = CGSizeMake(0, 2);

        UILabel *sub = [UILabel new];
        sub.text = @"iPad & iPhone Duo 适配 · 画面锁定 · 内置金手指";
        sub.textColor = [UIColor colorWithWhite:0.86 alpha:1];
        sub.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
        sub.textAlignment = NSTextAlignmentRight;
        sub.numberOfLines = 2;

        _postureBadge = [UILabel new];
        _postureBadge.text = [NSString stringWithFormat:@"当前屏幕：%@", [[MHGUViewportController shared] currentPostureDescription]];
        _postureBadge.textColor = [UIColor colorWithRed:0.76 green:0.92 blue:0.82 alpha:1];
        _postureBadge.font = [UIFont systemFontOfSize:12 weight:UIFontWeightSemibold];
        _postureBadge.textAlignment = NSTextAlignmentRight;

        UIButton *playBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        [playBtn setTitle:@"  开始狩猎" forState:UIControlStateNormal];
        [playBtn setImage:[UIImage systemImageNamed:@"play.fill"] forState:UIControlStateNormal];
        playBtn.tintColor = [UIColor colorWithRed:0.08 green:0.06 blue:0.02 alpha:1];
        [playBtn setTitleColor:[UIColor colorWithRed:0.08 green:0.06 blue:0.02 alpha:1] forState:UIControlStateNormal];
        playBtn.titleLabel.font = [UIFont systemFontOfSize:19 weight:UIFontWeightHeavy];
        playBtn.backgroundColor = [UIColor colorWithRed:0.95 green:0.76 blue:0.30 alpha:1];
        playBtn.layer.cornerRadius = 16;
        playBtn.layer.borderWidth = 1.2;
        playBtn.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.38].CGColor;
        [playBtn.heightAnchor constraintEqualToConstant:54].active = YES;
        [playBtn.widthAnchor constraintEqualToConstant:230].active = YES;
        [playBtn addTarget:self action:@selector(startGame) forControlEvents:UIControlEventTouchUpInside];

        UILabel *hint = [UILabel new];
        hint.text = @"右上角打开设置汇总 · 游戏内顶部齿轮可随时开关金手指";
        hint.textColor = [UIColor colorWithWhite:0.70 alpha:1];
        hint.font = [UIFont systemFontOfSize:11];
        hint.textAlignment = NSTextAlignmentRight;

        UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[badge, title, sub, _postureBadge, playBtn, hint]];
        stack.translatesAutoresizingMaskIntoConstraints = NO;
        stack.axis = UILayoutConstraintAxisVertical;
        stack.alignment = UIStackViewAlignmentTrailing;
        stack.spacing = 11;
        [rightPanel addSubview:stack];

        [NSLayoutConstraint activateConstraints:@[
            [settingsBtn.topAnchor constraintEqualToAnchor:self.safeAreaLayoutGuide.topAnchor constant:14],
            [settingsBtn.trailingAnchor constraintEqualToAnchor:self.safeAreaLayoutGuide.trailingAnchor constant:-18],
            [rightPanel.trailingAnchor constraintEqualToAnchor:self.safeAreaLayoutGuide.trailingAnchor constant:-26],
            [rightPanel.centerYAnchor constraintEqualToAnchor:self.centerYAnchor constant:12],
            [rightPanel.widthAnchor constraintLessThanOrEqualToConstant:380],
            [stack.topAnchor constraintEqualToAnchor:rightPanel.topAnchor],
            [stack.bottomAnchor constraintEqualToAnchor:rightPanel.bottomAnchor],
            [stack.leadingAnchor constraintEqualToAnchor:rightPanel.leadingAnchor],
            [stack.trailingAnchor constraintEqualToAnchor:rightPanel.trailingAnchor],
        ]];
    }
    return self;
}

- (void)layoutSubviews {
    [super layoutSubviews];
    _scrimLayer.frame = self.bounds;
    BOOL wide = self.bounds.size.width >= self.bounds.size.height;
    _scrimLayer.startPoint = wide ? CGPointMake(0.0, 0.5) : CGPointMake(0.5, 0.0);
    _scrimLayer.endPoint   = wide ? CGPointMake(1.0, 0.5) : CGPointMake(0.5, 1.0);
}

- (void)startGame {
    [[MHGUViewportController shared] applyToWindow:_hostWindow];
    [UIView animateWithDuration:0.28 animations:^{ self.alpha = 0; } completion:^(__unused BOOL f) {
        [self removeFromSuperview];
    }];
}

- (void)openSettingsSummary {
    if (_settingsModal) return;
    UIView *backdrop = [[UIView alloc] initWithFrame:self.bounds];
    backdrop.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    backdrop.backgroundColor = [UIColor colorWithWhite:0 alpha:0.65];

    UIView *card = [UIView new];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.10 green:0.10 blue:0.12 alpha:0.96];
    card.layer.cornerRadius = 20;
    card.layer.borderWidth = 1;
    card.layer.borderColor = [UIColor colorWithRed:0.95 green:0.76 blue:0.30 alpha:0.45].CGColor;
    [backdrop addSubview:card];

    UILabel *hdr = [UILabel new];
    hdr.text = @"设置汇总 · 怪物猎人GU";
    hdr.textColor = UIColor.whiteColor;
    hdr.font = [UIFont systemFontOfSize:18 weight:UIFontWeightBold];
    hdr.textAlignment = NSTextAlignmentCenter;

    UIButton *vpBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [vpBtn setTitle:@"  画面适配与锁定（iPad / iPhone Duo）" forState:UIControlStateNormal];
    [vpBtn setImage:[UIImage systemImageNamed:@"aspectratio"] forState:UIControlStateNormal];
    vpBtn.tintColor = UIColor.whiteColor;
    [vpBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    vpBtn.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    vpBtn.backgroundColor = [UIColor colorWithWhite:0.20 alpha:0.95];
    vpBtn.layer.cornerRadius = 12;
    [vpBtn.heightAnchor constraintEqualToConstant:48].active = YES;
    [vpBtn addTarget:self action:@selector(openViewportFromModal) forControlEvents:UIControlEventTouchUpInside];

    UIButton *chBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [chBtn setTitle:@"  单机金手指（18 项可自由开关）" forState:UIControlStateNormal];
    [chBtn setImage:[UIImage systemImageNamed:@"wand.and.stars"] forState:UIControlStateNormal];
    chBtn.tintColor = UIColor.whiteColor;
    [chBtn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    chBtn.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    chBtn.backgroundColor = [UIColor colorWithWhite:0.20 alpha:0.95];
    chBtn.layer.cornerRadius = 12;
    [chBtn.heightAnchor constraintEqualToConstant:48].active = YES;
    [chBtn addTarget:self action:@selector(openCheatsFromModal) forControlEvents:UIControlEventTouchUpInside];

    UIButton *backBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [backBtn setTitle:@"返回主界面" forState:UIControlStateNormal];
    [backBtn setTitleColor:[UIColor colorWithRed:0.08 green:0.06 blue:0.02 alpha:1] forState:UIControlStateNormal];
    backBtn.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
    backBtn.backgroundColor = [UIColor colorWithRed:0.95 green:0.76 blue:0.30 alpha:1];
    backBtn.layer.cornerRadius = 12;
    [backBtn.heightAnchor constraintEqualToConstant:44].active = YES;
    [backBtn addTarget:self action:@selector(closeSettingsSummary) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *st = [[UIStackView alloc] initWithArrangedSubviews:@[hdr, vpBtn, chBtn, backBtn]];
    st.translatesAutoresizingMaskIntoConstraints = NO;
    st.axis = UILayoutConstraintAxisVertical;
    st.spacing = 12;
    [card addSubview:st];

    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:backdrop.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:backdrop.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:360],
        [st.topAnchor constraintEqualToAnchor:card.topAnchor constant:20],
        [st.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-20],
        [st.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
        [st.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],
    ]];
    [self addSubview:backdrop];
    _settingsModal = backdrop;
}

- (void)closeSettingsSummary {
    [_settingsModal removeFromSuperview];
    _settingsModal = nil;
}

- (void)openViewportFromModal {
    [self closeSettingsSummary];
    self.hidden = YES;
    __weak MHGULaunchOverlay *ws = self;
    [[MHGUViewportController shared] presentEditorInWindow:_hostWindow onDone:^{
        MHGULaunchOverlay *s = ws;
        if (!s) return;
        s->_postureBadge.text = [NSString stringWithFormat:@"当前屏幕：%@", [[MHGUViewportController shared] currentPostureDescription]];
        s.hidden = NO;
    }];
}

- (void)openCheatsFromModal {
    [self closeSettingsSummary];
    if (_onOpenCheats) _onOpenCheats();
}
@end
"""


def patch_rt_h(repo: Path):
    p = repo / "runtime/rt.h"
    s = p.read_text(encoding="utf-8")
    if "mhgu_cheats_count" in s:
        return
    s = s.rstrip() + "\n" + CHEATS_HEADER_DECLS
    p.write_text(s, encoding="utf-8")


def patch_cheats_c(repo: Path):
    p = repo / "runtime/cheats.c"
    s = p.read_text(encoding="utf-8")
    if CHEATS_PATCH_MARKER in s:
        return

    # 1. Add enabled field to Cheat struct
    old_struct = "    bool master;\n    Op *ops;\n    int nops;\n} Cheat;"
    new_struct = "    bool master;\n    bool enabled;\n    Op *ops;\n    int nops;\n} Cheat;"
    assert old_struct in s, "Cheat struct anchor not found in cheats.c"
    s = s.replace(old_struct, new_struct, 1)

    # 2. Insert toggle state & API right after `static const Cheat *cur;`
    anchor = "static const Cheat *cur;  // the one running (for the log)"
    assert anchor in s, "cur anchor not found in cheats.c"
    s = s.replace(anchor, anchor + "\n" + CHEATS_EXTRA_STATE, 1)

    # 3. Record original code words in wr() before overwriting code
    old_wr = "    if (code && !memcmp(p, &v, t)) return;\n    memcpy(p, &v, t);"
    new_wr = (
        "    if (code && !memcmp(p, &v, t)) return;\n"
        "    if (code)\n"
        "        for (uint32_t w = (uint32_t)a & ~3u; w < a + t; w += 4) record_orig_code_word(w);\n"
        "    memcpy(p, &v, t);"
    )
    assert old_wr in s, "wr() anchor not found in cheats.c"
    s = s.replace(old_wr, new_wr, 1)

    # 4. Only run enabled cheats when g_cheats_master is true!
    old_run_all = (
        "static void run_all(void) {\n"
        "    for (int pass = 0; pass < 2; pass++)  // master codes first\n"
        "        for (int i = 0; i < ncheats; i++)\n"
        "            if (cheats[i].master == !pass) run(&cheats[i]);\n"
        "}"
    )
    new_run_all = (
        "static void run_all(void) {\n"
        "    pthread_mutex_lock(&g_cheats_mu);\n"
        "    if (!g_cheats_master) { pthread_mutex_unlock(&g_cheats_mu); return; }\n"
        "    for (int pass = 0; pass < 2; pass++)  // master codes first\n"
        "        for (int i = 0; i < ncheats; i++)\n"
        "            if (cheats[i].master == !pass && (cheats[i].master || cheats[i].enabled)) {\n"
        "                g_cur_idx = i;\n"
        "                run(&cheats[i]);\n"
        "                g_cur_idx = -1;\n"
        "            }\n"
        "    pthread_mutex_unlock(&g_cheats_mu);\n"
        "}"
    )
    assert old_run_all in s, "run_all anchor not found in cheats.c"
    s = s.replace(old_run_all, new_run_all, 1)

    # 5. Do NOT auto-run cheats at startup in cheats_init() (all cheats start OFF)
    old_init_run = "    if (ncheats) run_all();  // (before the game starts: changes to its code are in place from the start)"
    new_init_run = "    // Cheats start OFF by default; player toggles them from the gear menu -> 金手指"
    assert old_init_run in s, "cheats_init run_all anchor not found"
    s = s.replace(old_init_run, new_init_run, 1)

    p.write_text(s, encoding="utf-8")


def patch_touch_hunter_m(repo: Path):
    p = repo / "runtime/touch_hunter.m"
    s = p.read_text(encoding="utf-8")
    if "MHGU_ENHANCE_UI_V1" in s:
        return

    # 1. Insert our Obj-C viewport / cheats sheet / launch overlay right before `@interface HunterPad`
    iface_anchor = "@interface HunterPad : UIView <UIGestureRecognizerDelegate>"
    assert iface_anchor in s, "HunterPad interface anchor not found"
    s = s.replace(iface_anchor, TOUCH_HUNTER_ENHANCE_OBJC + "\n" + iface_anchor, 1)

    # 2. Add viewport & cheats actions to updateSettingsMenu
    old_menu = "    gearButton.menu = [UIMenu menuWithChildren:@[layout,hide,mods]];"
    new_menu = (
        "    UIAction *viewport = [UIAction actionWithTitle:@\"画面适配与锁定\" image:[UIImage systemImageNamed:@\"aspectratio\"]\n"
        "        identifier:nil handler:^(__unused UIAction *action) {\n"
        "            HunterPad *pad = weakPad;\n"
        "            if (pad && pad.window) [[MHGUViewportController shared] presentEditorInWindow:pad.window onDone:nil];\n"
        "        }];\n"
        "    UIAction *cheatsAct = [UIAction actionWithTitle:@\"金手指\" image:[UIImage systemImageNamed:@\"wand.and.stars\"]\n"
        "        identifier:nil handler:^(__unused UIAction *action) {\n"
        "            HunterPad *pad = weakPad;\n"
        "            UIViewController *vc = pad.window.rootViewController;\n"
        "            if (vc) {\n"
        "                while (vc.presentedViewController) vc = vc.presentedViewController;\n"
        "                UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:[MHGUCheatsSheet new]];\n"
        "                nav.modalPresentationStyle = UIModalPresentationPageSheet;\n"
        "                [vc presentViewController:nav animated:YES completion:nil];\n"
        "            }\n"
        "        }];\n"
        "    gearButton.menu = [UIMenu menuWithChildren:@[layout,viewport,cheatsAct,hide,mods]];"
    )
    assert old_menu in s, "gearButton.menu anchor not found"
    s = s.replace(old_menu, new_menu, 1)

    # 3. Re-apply locked viewport whenever HunterPad's layoutSubviews fires (rotation / Duo fold / iPad Split View!)
    old_layout = "    [self buildKeys];\n    if (editor) [self layoutEditor];"
    new_layout = "    if (self.window) [[MHGUViewportController shared] applyToWindow:self.window];\n    [self buildKeys];\n    if (editor) [self layoutEditor];"
    assert old_layout in s, "layoutSubviews anchor not found"
    s = s.replace(old_layout, new_layout, 1)

    # 4. In hunter_touch_attach: install bundled cheats, apply locked viewport, and show stylized Chinese launch overlay!
    old_attach = (
        "            HunterPad *v=[[HunterPad alloc] initWithFrame:w.bounds]; [w addSubview:v]; activePad = v;\n"
        "            [v attachSettingsToWindow:w];\n"
        "            [v setPhysicalControllerConnected:atomic_load(&controllerConnected) != 0];"
    )
    new_attach = (
        "            mhgu_install_bundled_cheats_if_needed();\n"
        "            [[MHGUViewportController shared] applyToWindow:w];\n"
        "            HunterPad *v=[[HunterPad alloc] initWithFrame:w.bounds]; [w addSubview:v]; activePad = v;\n"
        "            [v attachSettingsToWindow:w];\n"
        "            [v setPhysicalControllerConnected:atomic_load(&controllerConnected) != 0];\n"
        "            MHGULaunchOverlay *splash = [[MHGULaunchOverlay alloc] initWithWindow:w onOpenCheats:^{\n"
        "                UIViewController *rvc = w.rootViewController;\n"
        "                if (rvc) {\n"
        "                    while (rvc.presentedViewController) rvc = rvc.presentedViewController;\n"
        "                    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:[MHGUCheatsSheet new]];\n"
        "                    nav.modalPresentationStyle = UIModalPresentationPageSheet;\n"
        "                    [rvc presentViewController:nav animated:YES completion:nil];\n"
        "                }\n"
        "            }];\n"
        "            [w addSubview:splash];"
    )
    assert old_attach in s, "hunter_touch_attach anchor not found"
    s = s.replace(old_attach, new_attach, 1)

    p.write_text(s, encoding="utf-8")


def patch_main_c(repo: Path):
    """Ensure bundled cheats are copied into Documents/cheats BEFORE cheats_init() runs in boot()."""
    p = repo / "runtime/main.c"
    s = p.read_text(encoding="utf-8")
    if "mhgu_install_bundled_cheats_sync" in s:
        return
    # Add tiny POSIX/Apple early copy helper right before `int main(`? Even simpler:
    # `touch_hunter.m` runs during `ui_init()` which is BEFORE `boot(g_game_dir)` (line 147 vs 148 of main.c)!
    # Wait: `hunter_touch_attach` uses `dispatch_async(dispatch_get_main_queue(), ...)` which might run AFTER `boot()`!
    # So let's call a synchronous C function `mhgu_install_bundled_cheats_sync()` right before `cheats_init()`!
    helper_decl = "#if defined(__APPLE__)\nvoid mhgu_install_bundled_cheats_sync(void);\n#endif\n"
    anchor = "    cheats_init();  // (cheat codes from cheats/: runtime/cheats.c)"
    assert anchor in s, "cheats_init anchor not found in main.c"
    s = helper_decl + s.replace(
        anchor,
        "#if defined(__APPLE__)\n    mhgu_install_bundled_cheats_sync();\n#endif\n    " + anchor.strip(),
        1,
    )
    p.write_text(s, encoding="utf-8")

    # Export `mhgu_install_bundled_cheats_sync` from touch_hunter.m
    tm = repo / "runtime/touch_hunter.m"
    ts = tm.read_text(encoding="utf-8")
    if "void mhgu_install_bundled_cheats_sync(void)" not in ts:
        ts += "\nvoid mhgu_install_bundled_cheats_sync(void) { @autoreleasepool { mhgu_install_bundled_cheats_if_needed(); } }\n"
        tm.write_text(ts, encoding="utf-8")


def patch_info_plist(repo: Path):
    p = repo / "ios/Info.plist"
    pl = plistlib.loads(p.read_bytes())
    pl["UIRequiresFullScreen"] = False
    all_orients = [
        "UIInterfaceOrientationLandscapeLeft",
        "UIInterfaceOrientationLandscapeRight",
        "UIInterfaceOrientationPortrait",
        "UIInterfaceOrientationPortraitUpsideDown",
    ]
    pl["UISupportedInterfaceOrientations"] = all_orients
    pl["UISupportedInterfaceOrientations~ipad"] = all_orients
    pl["CFBundleDisplayName"] = "怪物猎人GU"
    p.write_bytes(plistlib.dumps(pl, fmt=plistlib.FMT_XML))


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: apply_mhgu_enhancements.py <mhgu-repo-dir>")
    repo = Path(sys.argv[1])
    patch_rt_h(repo)
    patch_cheats_c(repo)
    patch_touch_hunter_m(repo)
    patch_main_c(repo)
    patch_info_plist(repo)
    print(f"[OK] MHGU enhancements applied to {repo}")


if __name__ == "__main__":
    main()
