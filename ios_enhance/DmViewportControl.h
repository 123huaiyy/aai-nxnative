// iPad / iPhone / iPhone Duo viewport adaptation, manual size/position editor, and persistent lock.
#pragma once
#import <UIKit/UIKit.h>
#import "DmLayout.h"

NS_ASSUME_NONNULL_BEGIN

#ifdef __cplusplus
extern "C" {
#endif

// Applies the user's saved/locked viewport settings (per device posture: iPhone / iPad / Duo open / Duo split)
// onto the computed DmLayout. Updates layout.game so both the Metal view and dm_game_touch_point stay aligned.
DmLayout dm_viewport_apply(DmLayout base, CGRect containerBounds, UIEdgeInsets safeInsets,
                           BOOL partiallyOpen, BOOL duoPortrait, CGFloat aspect);

// Called by front_ios.m to register the active root view and layout trigger callback.
void dm_viewport_attach(UIView *rootView, void (^relayoutBlock)(void));

// In-game gear menu C hooks (bridged via DmGameMenu.h to GameMenu.swift).
void dm_viewport_editor_open(void);
bool dm_viewport_is_locked(void);
void dm_viewport_set_locked(bool locked);
int dm_viewport_mode(void);            // 0 = Fit, 1 = Fill, 2 = Stretch, 3 = Custom
void dm_viewport_set_mode(int mode);
void dm_viewport_reset(void);
const char *dm_viewport_summary(void); // Short UTF-8 status string for gear menu subtitle

#ifdef __cplusplus
}
#endif

NS_ASSUME_NONNULL_END
