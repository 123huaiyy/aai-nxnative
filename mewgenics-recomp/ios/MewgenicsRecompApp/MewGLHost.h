#pragma once
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface MewIOSCanvasView : UIView
@property (nonatomic, readonly) NSInteger backingWidth;
@property (nonatomic, readonly) NSInteger backingHeight;
@property (nonatomic, readonly) BOOL isRunning;
@property (nonatomic, readonly) uint64_t frameCount;
@property (nonatomic, readonly) uint64_t drawCallCount;
@property (nonatomic, readonly) uint64_t instructionCount;
@property (nonatomic, readonly) double currentFps;
@property (nonatomic, readonly) double aotPercent;
@property (nonatomic, readonly) uint32_t aotLoadedCount;
@property (nonatomic, readonly) uint32_t ramUsageMB;
@property (nonatomic, readonly) uint32_t loadedDataMods;
@property (nonatomic, readonly) uint32_t loadedDllMods;
@property (nonatomic, readonly) uint32_t liveHookCount;
@property (nonatomic, readonly, copy) NSString *aotErrorText;
@property (nonatomic, readonly, copy) NSString *statusText;
@property (nonatomic, readonly, copy) NSString *recentLogs;
@property (nonatomic, assign) NSInteger resolutionPreset; /* 0=720p(1280), 1=540p(960), 2=900p(1600), 3=Native 2x */
@property (nonatomic, assign) NSInteger targetFps;        /* 60 or 30 (CADisplayLink VBlank lock) */

+ (BOOL)isNativeAotBuild;
+ (BOOL)applyLowRamSettingsToPrefDir:(NSString *)prefDir forceOverwrite:(BOOL)force;
- (void)startGameWithGameDir:(NSString *)gameDir
                     prefDir:(NSString *)prefDir
                     modsDir:(NSString *)modsDir
                  dllModsDir:(NSString *)dllModsDir;
- (void)stopGame;
- (void)sendKeyScancode:(uint32_t)scancode keycode:(uint32_t)keycode down:(BOOL)down;
- (void)sendVirtualRightClick;
- (void)sendVirtualWheelDelta:(float)dy;
@end

NS_ASSUME_NONNULL_END
