#!/usr/bin/env python3
"""Surgically applies the unified iOS enhancement layer onto any nxnative checkout
(after that game's own existing patches have been applied):
  1. iPad & iPhone Duo viewport adaptation + interactive visual viewport editor + persistent lock
  2. 100% Chinese, game-stylized Launcher (Play screen) with dm/launcher_bg.jpg + dm/launcher_theme.json
  3. Universal iOS Cheats engine (both Atmosphere .txt cheats in Documents/cheats and data-driven
     dm/builtin_cheats.json signed-trampoline / pointer-action cheats) in the in-game gear menu.
"""
import argparse
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def replace_once(text: str, old: str, new: str, label: str) -> str:
    n = text.count(old)
    if n != 1:
        raise RuntimeError(f"[{label}] expected 1 match, got {n} for:\n{old[:160]}")
    return text.replace(old, new, 1)


def patch_dm_h(path: Path) -> None:
    s = path.read_text(encoding="utf-8")
    if "dm_builtin_cheats_count" in s:
        return
    decl = (
        "int dm_builtin_cheats_count(void);\n"
        "const char *dm_builtin_cheat_name(int i);\n"
        "const char *dm_builtin_cheat_section(int i);\n"
        "const char *dm_builtin_cheat_note(int i);\n"
        "int dm_builtin_cheat_kind(int i);\n"
        "int dm_builtin_cheat_on(int i);\n"
        "int dm_builtin_cheat_trigger(int i);\n"
    )
    anchor = "void dm_cheats_reload(void);"
    s = replace_once(s, anchor, decl + anchor, "dm.h")
    path.write_text(s, encoding="utf-8", newline="\n")


def patch_hle_cheats(path: Path) -> None:
    s = path.read_text(encoding="utf-8")
    if "DmBuiltinCheats.inc" in s:
        return
    # 1. Include DmBuiltinCheats.inc right after peek()
    anchor_peek = "static int peek(uint64_t addr, uint64_t len, uint64_t *out) { return mem_read(addr, len, out); }"
    s = replace_once(s, anchor_peek, anchor_peek + '\n#include "DmBuiltinCheats.inc"\n', "hle_cheats:include")

    # 2. Respect DM_CHEATS_START_OFF if not already patched by MHRise patch
    if "DM_CHEATS_START_OFF" not in s:
        old_master = "    atomic_store(&g_master, access(p, F_OK) != 0);"
        new_master = (
            '    const char *start_off = getenv("DM_CHEATS_START_OFF");\n'
            '    atomic_store(&g_master, !(start_off && atoi(start_off)) && access(p, F_OK) != 0);'
        )
        s = replace_once(s, old_master, new_master, "hle_cheats:start_off")

    # 3. Call bi_cheats_init() inside dm_cheats_init()
    old_init = "        folder_flags();"
    s = replace_once(s, old_init, "        bi_cheats_init();\n        folder_flags();", "hle_cheats:init")

    # 4. Clear built-in trampoline bits when master switch is turned off
    old_set = "    atomic_store(&g_master, !!on);"
    s = replace_once(s, old_set, "    atomic_store(&g_master, !!on);\n    if (!on) bi_cheats_clear_all();", "hle_cheats:master_off")

    path.write_text(s, encoding="utf-8", newline="\n")


def patch_game_menu_h(path: Path) -> None:
    s = path.read_text(encoding="utf-8")
    additions = []
    if "dm_viewport_editor_open" not in s:
        additions.append(
            "void dm_viewport_editor_open(void);\n"
            "bool dm_viewport_is_locked(void);\n"
            "void dm_viewport_set_locked(bool locked);\n"
            "int dm_viewport_mode(void);\n"
            "void dm_viewport_set_mode(int mode);\n"
            "void dm_viewport_reset(void);\n"
            "const char *dm_viewport_summary(void);\n"
        )
    if "dm_cheats_found" not in s:
        additions.append(
            "int dm_cheats_found(void);\n"
            "int dm_cheats_ncheats(void);\n"
            "const char *dm_cheats_build(void);\n"
            "const char *dm_cheats_dir_path(void);\n"
            "const char *dm_cheat_name_at(int i);\n"
            "const char *dm_cheat_why_at(int i);\n"
            "int dm_cheat_kind_at(int i);\n"
            "int dm_cheat_on_at(int i);\n"
            "void dm_cheat_toggle(int i);\n"
            "void dm_cheats_reload(void);\n"
            "int dm_cheats_master(void);\n"
            "void dm_cheats_master_set(int on);\n"
            "bool dm_ios_cheat_visible(int i);\n"
        )
    if "dm_builtin_cheats_count" not in s:
        additions.append(
            "int dm_builtin_cheats_count(void);\n"
            "const char *dm_builtin_cheat_name(int i);\n"
            "const char *dm_builtin_cheat_section(int i);\n"
            "const char *dm_builtin_cheat_note(int i);\n"
            "int dm_builtin_cheat_kind(int i);\n"
            "int dm_builtin_cheat_on(int i);\n"
            "int dm_builtin_cheat_trigger(int i);\n"
        )
    if additions:
        anchor = "bool dm_setting_live(const char *env, const char *value);"
        s = replace_once(s, anchor, "".join(additions) + anchor, "DmGameMenu.h")
        path.write_text(s, encoding="utf-8", newline="\n")


def patch_front_ios_m(path: Path) -> None:
    s = path.read_text(encoding="utf-8")
    if "DmViewportControl.h" not in s:
        s = replace_once(s, '#import "DmGameMenu.h"', '#import "DmGameMenu.h"\n#import "DmViewportControl.h"', "front_ios:import")
    if "dm_ios_cheat_visible" not in s:
        helper = (
            "\nbool dm_ios_cheat_visible(int i) {\n"
            "    return !(dm_cheat_flags_at(i) & (DM_CHEAT_PAIR_OFF | DM_CHEAT_SECTION_START | DM_CHEAT_SECTION_END));\n"
            "}\n"
        )
        s = replace_once(s, '#import "DmViewportControl.h"', '#import "DmViewportControl.h"' + helper, "front_ios:cheat_vis")
    if "dm_viewport_attach" not in s:
        old_start = "    [self.view setNeedsLayout]; [self.view layoutIfNeeded];"
        new_start = (
            "    __weak DmRootVC *vpWeak = self;\n"
            "    dm_viewport_attach(self.view, ^{\n"
            "        DmRootVC *vc = vpWeak;\n"
            "        if (!vc) return;\n"
            "        [vc.view setNeedsLayout];\n"
            "        [vc.view layoutIfNeeded];\n"
            "    });\n"
            "    [self.view setNeedsLayout]; [self.view layoutIfNeeded];"
        )
        s = replace_once(s, old_start, new_start, "front_ios:attach")
    if "dm_viewport_apply(" not in s:
        # Hook right after `DmLayout layout = onTV ? ...;`
        pat = re.compile(r"(DmLayout layout = onTV \? [^\n]+;\n)")
        m = pat.search(s)
        if not m:
            raise RuntimeError("[front_ios:layout] could not find DmLayout assignment")
        hook = (
            m.group(1)
            + "    if (!onTV) layout = dm_viewport_apply(layout, b, gameInsets, self.partiallyOpen, duoPortrait, g_picture_aspect);\n"
        )
        s = s[:m.start()] + hook + s[m.end():]
    # Also ensure the launcher/boot hint strings are readable in Chinese
    s = s.replace(
        '@"Game files not found.\\nPut the RomFS folder into this App\'s Documents as \\"romfs\\" (Files app), then restart."',
        '@"未找到游戏数据文件。\\n请将对应的 RomFS.img 放入本 App 的「文件 → Documents」目录后重新启动。"'
    )
    path.write_text(s, encoding="utf-8", newline="\n")


def patch_main_m(path: Path) -> None:
    s = path.read_text(encoding="utf-8")
    # Ensure -DDM_EXPERIMENT_BC_SOFT=1 automatically enables software BC1-BC7 texture decoding
    # on A15/A16 iPhones (iOS 26 / Metal 4) out-of-the-box without requiring Documents/env.txt.
    bc_anchor = "    if (gpu.supportsBCTextureCompression) return NULL;"
    if bc_anchor in s and "DM_EXPERIMENT_BC_SOFT_AUTO" not in s:
        auto_before = (
            "    /* DM_EXPERIMENT_BC_SOFT_AUTO */\n"
            "#ifdef DM_EXPERIMENT_BC_SOFT\n"
            '    if (!getenv("DM_EXPERIMENT_BC_SOFT")) setenv("DM_EXPERIMENT_BC_SOFT", "1", 0);\n'
            "#endif\n"
        )
        auto_after = ""
        if "const char *experimental_bc = getenv(\"DM_EXPERIMENT_BC_SOFT\");" not in s:
            auto_after = (
                "\n#ifdef DM_EXPERIMENT_BC_SOFT\n"
                "    {\n"
                '        const char *experimental_bc = getenv("DM_EXPERIMENT_BC_SOFT");\n'
                "        if (gpu && experimental_bc && atoi(experimental_bc) && [gpu supportsFamily:MTLGPUFamilyMetal4]) {\n"
                '            fprintf(stderr, "[RED] boot: experimental BC software decode enabled on %s\\n", gpu.name.UTF8String);\n'
                "            return NULL;\n"
                "        }\n"
                "    }\n"
                "#endif"
            )
        s = replace_once(s, bc_anchor, auto_before + bc_anchor + auto_after, "main.m:bc_soft_auto")

    if "DM_BUILTIN_CHEATS_JSON" in s:
        path.write_text(s, encoding="utf-8", newline="\n")
        return
    # Remove MHRise-only conditional if present (brace-balanced so inner if { ... } doesn't truncate!)
    marker = "    if (DM_GAME_PROGRAM_ID == 0x0100559011740000ULL) {"
    pos = s.find(marker)
    if pos != -1:
        depth = 0
        i = pos + len(marker) - 1
        while i < len(s):
            if s[i] == "{":
                depth += 1
            elif s[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    if end < len(s) and s[end] == "\n":
                        end += 1
                    s = s[:pos] + s[end:]
                    break
            i += 1

    universal = '''    {
        NSString *cheats = [doc stringByAppendingPathComponent:@"cheats"];
        [fm createDirectoryAtPath:cheats withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *bundledCheats = [res stringByAppendingPathComponent:@"dm/cheats"];
        NSArray<NSString *> *entries = [fm contentsOfDirectoryAtPath:bundledCheats error:nil];
        for (NSString *fname in entries) {
            if (![fname hasSuffix:@".txt"] && ![fname hasSuffix:@".meta.tsv"]) continue;
            NSString *srcFile = [bundledCheats stringByAppendingPathComponent:fname];
            NSString *dstFile = [cheats stringByAppendingPathComponent:fname];
            if (![fm fileExistsAtPath:dstFile]) {
                [fm copyItemAtPath:srcFile toPath:dstFile error:nil];
            }
        }
        NSString *builtinJson = [res stringByAppendingPathComponent:@"dm/builtin_cheats.json"];
        if ([fm fileExistsAtPath:builtinJson]) {
            setenv("DM_BUILTIN_CHEATS_JSON", builtinJson.fileSystemRepresentation, 1);
        }
        if (!getenv("DM_CHEATS")) setenv("DM_CHEATS", cheats.fileSystemRepresentation, 1);
        if (!getenv("DM_CHEATS_ANY_BUILD")) setenv("DM_CHEATS_ANY_BUILD", "0", 1);
        if (!getenv("DM_CHEATS_START_OFF")) setenv("DM_CHEATS_START_OFF", "1", 1);
#ifdef DM_EXPERIMENT_BC_SOFT
        if (!getenv("DM_EXPERIMENT_BC_SOFT")) setenv("DM_EXPERIMENT_BC_SOFT", "1", 0);
#endif
    }
    front_hud_env();'''
    s = replace_once(
        s,
        '    setenv("DM_ENV_LAUNCH_KEYS", [from_launch componentsJoinedByString:@" "].UTF8String, 1);',
        '    setenv("DM_ENV_LAUNCH_KEYS", [from_launch componentsJoinedByString:@" "].UTF8String, 1);\n' + universal.replace('\n    front_hud_env();', ''),
        "main.m:cheats",
    )
    path.write_text(s, encoding="utf-8", newline="\n")


def patch_game_menu_swift(path: Path) -> None:
    s = path.read_text(encoding="utf-8")
    # 1. Localize menu header and standard English labels
    s = s.replace('"More settings on the start screen"', '"更多设置请前往「开始游戏」启动界面"')
    s = s.replace('"Controller layout"', '"按键布局"')
    s = s.replace('"Set in env.txt"', '"已由 env.txt 锁定"')
    s = s.replace('\\(current), set in env.txt', '\\(current)（已由 env.txt 锁定）')
    # Translate Setting labels/options via LauncherI18n in gameMenuRow
    s = s.replace("UIAction(title: s.label,", "UIAction(title: LauncherI18n.label(s.label),")
    s = s.replace("UIMenu(title: s.label,", "UIMenu(title: LauncherI18n.label(s.label),")
    s = s.replace("UIAction(title: o[1],", "UIAction(title: LauncherI18n.option(o[1]),")
    s = s.replace("?[1] ?? now", ".map { LauncherI18n.option($0[1]) } ?? now")

    # 2. Inject viewport menu + universal cheats menu cleanly before `return items`
    if "dmViewportMenu()" not in s:
        # If there is already a gameCheatsMenu() call (e.g. MHRise), replace its call block and helper cleanly
        s = re.sub(r"\nprivate var zennyResult: String\?[\s\S]*?\nprivate func gameMenuRow", "\nprivate func gameMenuRow", s)
        s = s.replace("    if let cheats = gameCheatsMenu() { items.append(cheats) }\n", "")

        hook = (
            "    items.append(dmViewportMenu())\n"
            "    if let cheats = dmUniversalCheatsMenu() { items.append(cheats) }\n"
            "    return items"
        )
        s = replace_once(s, "    return items", hook, "GameMenu.swift:return_items")

        has_rise = "dm_rise_cheats_available" in (path.parent / "DmGameMenu.h").read_text(encoding="utf-8")
        rise_block = ""
        if has_rise:
            rise_block = """
private var dmRiseZennyMsg: String?
private func dmLegacyRiseItems(master: Bool) -> [UIMenuElement] {
    guard dm_rise_cheats_available() != 0 else { return [] }
    let names = ["怪物一击必杀", "猎人锁血", "无限耐力", "锋利度不减", "翔虫无冷却"]
    let flags = dm_rise_cheats_flags()
    let attrs: UIMenuElement.Attributes = master ? [] : .disabled
    let combat = names.enumerated().map { i, name in
        let mask: UInt32 = 1 << i
        return UIAction(title: name, attributes: attrs, state: master && flags & mask != 0 ? .on : .off) { _ in
            dm_rise_cheats_toggle(mask)
        }
    }
    let zenny = UIAction(title: "金钱设为 9,999,999", subtitle: dmRiseZennyMsg ?? "读档进村后使用", attributes: attrs) { _ in
        dmRiseZennyMsg = dm_rise_cheats_set_zenny() == 0 ? "已设置，打开状态菜单查看" : "请先读档进入村庄后再试"
    }
    return [UIMenu(title: "单机战斗（内置）", children: combat), zenny]
}
"""
        else:
            rise_block = """
private func dmLegacyRiseItems(master: Bool) -> [UIMenuElement] { return [] }
"""

        helpers = f"""
private var dmBuiltinActionMsg: [Int32: String] = [:]

private func dmViewportMenu() -> UIMenu {{
    let locked = dm_viewport_is_locked()
    let mode = dm_viewport_mode()
    let summary = String(cString: dm_viewport_summary())
    let edit = UIAction(title: "手动调整画面尺寸与位置", image: UIImage(systemName: "arrow.up.left.and.arrow.down.right")) {{ _ in
        dm_viewport_editor_open()
    }}
    let lock = UIAction(title: locked ? "已锁定当前画面尺寸（点此解锁）" : "锁定当前画面尺寸（下次沿用）",
                        image: UIImage(systemName: locked ? "lock.fill" : "lock.open"),
                        state: locked ? .on : .off) {{ _ in
        dm_viewport_set_locked(!locked)
    }}
    let mAttrs: UIMenuElement.Attributes = locked ? .disabled : []
    let modeItems = [
        (Int32(0), "保持比例适应屏幕"),
        (Int32(1), "铺满裁剪（无黑边）"),
        (Int32(2), "全屏拉伸（适配 iPad / Duo）"),
    ].map {{ code, label in
        UIAction(title: label, attributes: mAttrs, state: mode == code ? .on : .off) {{ _ in
            dm_viewport_set_mode(code)
        }}
    }}
    let modes = UIMenu(title: "显示模式", options: .singleSelection, children: modeItems)
    let reset = UIAction(title: "恢复默认画面比例", image: UIImage(systemName: "arrow.counterclockwise"), attributes: mAttrs) {{ _ in
        dm_viewport_reset()
    }}
    return UIMenu(title: "画面适配与锁定", subtitle: summary.isEmpty ? nil : summary, image: UIImage(systemName: "aspectratio"), children: [edit, lock, modes, reset])
}}
{rise_block}
private func dmUniversalCheatsMenu() -> UIMenu? {{
    guard !String(cString: dm_cheats_dir_path()).isEmpty else {{ return nil }}
    let build = String(cString: dm_cheats_build())
    let nBuiltin = dm_builtin_cheats_count()
    let legacyRise = dmLegacyRiseItems(master: dm_cheats_master() != 0)
    let hasBuiltIn = nBuiltin > 0 || !legacyRise.isEmpty
    let loaded = dm_cheats_found() != 0
    let master = dm_cheats_master() != 0

    let toggle = UIAction(title: "启用单机金手指（总开关）",
                          image: UIImage(systemName: master ? "bolt.fill" : "bolt.slash"),
                          attributes: (loaded || hasBuiltIn) ? [] : .disabled,
                          state: master ? .on : .off) {{ _ in
        dm_cheats_master_set(dm_cheats_master() == 0 ? 1 : 0)
    }}
    let reload = UIAction(title: "重新读取作弊码", image: UIImage(systemName: "arrow.clockwise")) {{ _ in
        dm_cheats_master_set(0)
        dm_cheats_reload()
    }}

    var rows: [UIMenuElement] = [toggle]
    if nBuiltin > 0 {{
        // Group data-driven built-in cheats by section
        var secOrder: [String] = []
        var secMap: [String: [UIMenuElement]] = [:]
        let attrs: UIMenuElement.Attributes = master ? [] : .disabled
        for idx in 0..<nBuiltin {{
            let name = String(cString: dm_builtin_cheat_name(idx))
            if name.isEmpty {{ continue }}
            let sec = String(cString: dm_builtin_cheat_section(idx))
            let note = String(cString: dm_builtin_cheat_note(idx))
            let kind = dm_builtin_cheat_kind(idx)
            let act: UIAction
            if kind == 1 {{
                let sub = dmBuiltinActionMsg[idx] ?? (note.isEmpty ? "进入游戏存档后点击生效" : note)
                act = UIAction(title: name, subtitle: sub, attributes: attrs) {{ _ in
                    let rc = dm_builtin_cheat_trigger(idx)
                    dmBuiltinActionMsg[idx] = rc == 0 ? "已生效" : "未就绪，请读档进入游戏后再试"
                }}
            }} else {{
                let on = master && dm_builtin_cheat_on(idx) != 0
                act = UIAction(title: name, subtitle: note.isEmpty ? nil : note, attributes: attrs, state: on ? .on : .off) {{ _ in
                    _ = dm_builtin_cheat_trigger(idx)
                }}
            }}
            let key = sec.isEmpty ? "内置功能" : sec
            if secMap[key] == nil {{ secOrder.append(key); secMap[key] = [] }}
            secMap[key]?.append(act)
        }}
        for sec in secOrder {{
            if let children = secMap[sec], !children.isEmpty {{
                rows.append(UIMenu(title: sec, children: children))
            }}
        }}
    }} else if !legacyRise.isEmpty {{
        rows.append(contentsOf: legacyRise)
    }}

    if !loaded && !hasBuiltIn {{
        let file = build.isEmpty ? "当前版本的 .txt 代码文件" : "\\(build).txt"
        rows.append(UIAction(title: "可自行放入 Documents/cheats", subtitle: file, attributes: .disabled) {{ _ in }})
    }}

    for i in 0..<dm_cheats_ncheats() where dm_ios_cheat_visible(i) {{
        let name = String(cString: dm_cheat_name_at(i))
        let title = name.hasSuffix(" - on") ? String(name.dropLast(5)) : name
        if title.isEmpty {{ continue }}
        let kind = dm_cheat_kind_at(i)
        let pending = String(cString: dm_cheat_why_at(i)).trimmingCharacters(in: .whitespacesAndNewlines)
        let detail = pending.isEmpty ? (kind == 1 ? "主代码，随总开关运行" : nil) : pending
        let attrs: UIMenuElement.Attributes = kind == 0 && master ? [] : .disabled
        let selected = master && kind < 2 && (dm_cheat_on_at(i) != 0 || kind == 1)
        rows.append(UIAction(title: title, subtitle: detail, attributes: attrs, state: selected ? .on : .off) {{ _ in
            if dm_cheats_master() != 0 {{ dm_cheat_toggle(i) }}
        }})
    }}
    rows.append(reload)
    return UIMenu(title: "金手指", subtitle: build.isEmpty ? nil : build, image: UIImage(systemName: "wand.and.stars"), children: rows)
}}
"""
        s = s.rstrip() + "\n" + helpers
        path.write_text(s, encoding="utf-8", newline="\n")


def patch_project_yml(path: Path) -> None:
    s = path.read_text(encoding="utf-8")
    # Ensure iPhone also supports portrait (for iPhone Duo / split screen) and iPad supports all orientations
    old_ori = (
        "        UISupportedInterfaceOrientations:\n"
        "          - UIInterfaceOrientationLandscapeRight\n"
        "          - UIInterfaceOrientationLandscapeLeft\n"
    )
    new_ori = (
        "        UISupportedInterfaceOrientations:\n"
        "          - UIInterfaceOrientationLandscapeRight\n"
        "          - UIInterfaceOrientationLandscapeLeft\n"
        "          - UIInterfaceOrientationPortrait\n"
        "        UIRequiresFullScreen: false\n"
    )
    if old_ori in s and "UIRequiresFullScreen" not in s:
        s = s.replace(old_ori, new_ori, 1)
        path.write_text(s, encoding="utf-8", newline="\n")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", type=Path, help="Path to nxnative checkout")
    args = ap.parse_args()
    repo = args.repo.resolve()
    ios_src = repo / "dm/ios/Sources"
    host_dir = repo / "dm/host"

    # Copy drop-in files
    shutil.copyfile(HERE / "DmViewportControl.h", ios_src / "DmViewportControl.h")
    shutil.copyfile(HERE / "DmViewportControl.m", ios_src / "DmViewportControl.m")
    shutil.copyfile(HERE / "Launcher.swift", ios_src / "Launcher.swift")
    shutil.copyfile(HERE / "LauncherRow.swift", ios_src / "LauncherRow.swift")
    shutil.copyfile(HERE / "DmBuiltinCheats.inc", host_dir / "DmBuiltinCheats.inc")

    # Apply surgical hooks
    patch_dm_h(host_dir / "dm.h")
    patch_hle_cheats(host_dir / "hle_cheats.c")
    patch_game_menu_h(ios_src / "DmGameMenu.h")
    patch_front_ios_m(ios_src / "front_ios.m")
    patch_main_m(ios_src / "main.m")
    patch_game_menu_swift(ios_src / "GameMenu.swift")
    patch_project_yml(repo / "dm/ios/project.yml")

    print(f"[OK] Unified iOS enhancements applied cleanly to {repo}")


if __name__ == "__main__":
    main()
