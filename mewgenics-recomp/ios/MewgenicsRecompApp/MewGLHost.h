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
@property (nonatomic, readonly, copy) NSString *statusText;
@property (nonatomic, readonly, copy) NSString *recentLogs;

+ (BOOL)isNativeAotBuild;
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
