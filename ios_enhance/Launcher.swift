// Stylized Chinese Launcher (Play entry screen) with responsive iPhone / iPad / iPhone Duo layout
// and per-game background art (dm/launcher_bg.jpg) + theme metadata (dm/launcher_theme.json).
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import os

private func info(_ key: String) -> Any? { Bundle.main.object(forInfoDictionaryKey: key) }

private struct LauncherThemeMeta: Decodable {
    let title: String?
    let subtitle: String?
    let badge: String?
    let accent: String?
    let accent2: String?
    let cardTint: String?
}

enum LauncherI18n {
    static let sections: [String: String] = [
        "Game": "游戏与画面",
        "Controls": "操控与触控",
        "Performance": "性能与监控",
        "Graphics": "图像设置",
        "Display": "显示设置",
        "Audio": "音频设置",
        "System": "系统设置",
        "Cheats": "金手指",
    ]
    static let labels: [String: String] = [
        "Console mode": "主机运行模式",
        "Upscaling": "画面超分缩放",
        "Game language": "游戏内语言",
        "Picture": "画面适配方式",
        "Picture shape": "画面纵横比",
        "Frame-rate counter": "显示帧率计数",
        "Frame rate": "目标帧率",
        "Resolution": "渲染分辨率",
        "Render scale": "渲染倍率",
        "Touch feedback": "触控震动反馈",
        "Game rumble": "手柄震动",
        "Rumble strength": "震动强度",
        "Rumble cutoff": "震动触发阈值",
        "Press a button to join": "按键接入外部手柄",
        "Performance HUD": "Metal 性能监控浮窗",
        "Controller layout": "虚拟按键布局",
        "Sharpness": "画面锐化",
        "MetalFX detail": "MetalFX 细节强度",
        "V-Sync": "垂直同步",
    ]
    static let options: [String: String] = [
        "Docked": "底座模式（高画质）",
        "Handheld": "掌机模式（低功耗）",
        "Standard": "标准渲染",
        "MetalFX": "MetalFX 超分",
        "Fit": "保持比例适应屏幕",
        "Fill": "铺满裁剪（无黑边）",
        "Auto": "自动适配（含 iPad / Duo）",
        "Match screen": "自动匹配屏幕比例",
        "16:9": "标准 16:9",
        "Simplified Chinese": "简体中文",
        "Traditional Chinese": "繁体中文",
        "Japanese": "日语",
        "English": "英语",
        "American English": "美式英语",
        "British English": "英式英语",
        "Korean": "韩语",
        "French": "法语",
        "German": "德语",
        "Spanish": "西班牙语",
        "Italian": "意大利语",
        "Russian": "俄语",
        "Portuguese": "葡萄牙语",
        "Off": "关闭",
        "On": "开启",
    ]
    static let notes: [String: String] = [
        "Uses more GPU time and can increase heat.": "会增加 GPU 负载与机身发热，高帧率模式下按需开启。",
        "Fill crops the game's 16:9 picture to cover the screen. Health bars, subtitles or maps near the edges can be cut off. A full-screen picture without cropping needs a patch for each game.": "铺满模式会裁切边缘以消除黑边；进入游戏后也可在顶部齿轮「画面尺寸与锁定」中手动微调并锁定大小。",
    ]

    static func section(_ raw: String) -> String { sections[raw] ?? raw }
    static func label(_ raw: String) -> String { labels[raw] ?? raw }
    static func option(_ raw: String) -> String { options[raw] ?? raw }
    static func note(_ raw: String) -> String {
        if raw.isEmpty { return "" }
        if let mapped = notes[raw] { return mapped }
        if raw.contains("Fill crops the game") { return notes.values.first { $0.contains("铺满模式") } ?? raw }
        return raw
    }
}

private func hexColor(_ hex: String?, fallback: Color) -> Color {
    guard var s = hex?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else { return fallback }
    if s.hasPrefix("#") { s.removeFirst() }
    guard s.count == 6, let val = UInt64(s, radix: 16) else { return fallback }
    return Color(red: Double((val >> 16) & 0xff) / 255.0,
                 green: Double((val >> 8) & 0xff) / 255.0,
                 blue: Double(val & 0xff) / 255.0)
}

private func dmResourceDir() -> URL? {
    if let env = getenv("DM_APP_DM") { return URL(fileURLWithPath: String(cString: env)) }
    return Bundle.main.resourceURL?.appendingPathComponent("dm")
}

private func loadLauncherTheme() -> LauncherThemeMeta? {
    guard let url = dmResourceDir()?.appendingPathComponent("launcher_theme.json"),
          let data = try? Data(contentsOf: url) else { return nil }
    return try? JSONDecoder().decode(LauncherThemeMeta.self, from: data)
}

private func loadLauncherBackground() -> UIImage? {
    guard let dir = dmResourceDir() else { return nil }
    for name in ["launcher_bg.jpg", "launcher_bg.png", "launcher_bg.webp"] {
        let p = dir.appendingPathComponent(name).path
        if let img = UIImage(contentsOfFile: p) { return img }
    }
    return nil
}

private struct CloudSavesSection: View {
    @State private var folder: String = ""
    @State private var note: String = ""
    @State private var picking = false

    var body: some View {
        Section {
            HStack {
                Text("iCloud 云存档")
                Spacer()
                Text(folder.isEmpty ? "未开启" : (folder as NSString).lastPathComponent)
                    .foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Button(folder.isEmpty ? "选择 iCloud 云盘存档文件夹…" : "更换云存档文件夹…") { picking = true }
                .sheet(isPresented: $picking) {
                    DocumentPicker(types: [.folder]) { url in
                        picking = false
                        if dm_store_cloud_saves(url) {
                            note = "已保存。点击「开始游戏」后将使用该云盘目录同步存档。"
                            refresh()
                        } else {
                            note = "无法记住该目录权限，请更换其他 iCloud 文件夹重试。"
                        }
                    } onCancel: { picking = false }
                }
            if !folder.isEmpty {
                Button("关闭云存档同步", role: .destructive) {
                    dm_clear_cloud_saves(); refresh(); note = ""
                }
            }
        } header: {
            Text("存档与云同步")
        } footer: {
            Text(note.isEmpty
                 ? "可在 iCloud 云盘中指定跨设备共享存档文件夹；启动时拉取、存档后自动回写，旧档会保留在 save-backups。"
                 : note)
        }
        .onAppear(perform: refresh)
    }

    private func refresh() {
        var stale: ObjCBool = false
        folder = dm_cloud_saves_path(&stale) ?? ""
        if stale.boolValue && folder.isEmpty {
            note = "之前选择的目录因重新签名已失效，请重新选择。"
        }
    }
}

private struct DocumentPicker: UIViewControllerRepresentable {
    var types: [UTType] = [.folder]
    let onPick: (URL) -> Void
    let onCancel: () -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: types, asCopy: false)
        picker.allowsMultipleSelection = false
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ vc: UIDocumentPickerViewController, context: Context) {}
    func makeCoordinator() -> Coordinator { Coordinator(onPick: onPick, onCancel: onCancel) }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPick: (URL) -> Void
        let onCancel: () -> Void
        init(onPick: @escaping (URL) -> Void, onCancel: @escaping () -> Void) {
            self.onPick = onPick; self.onCancel = onCancel
        }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            if let url = urls.first { onPick(url) } else { onCancel() }
        }
        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) { onCancel() }
    }
}

private struct LauncherView: View {
    @ObservedObject var m: LauncherModel
    let play: () -> Void
    let theme: LauncherThemeMeta?
    let bgImage: UIImage?
    @State private var memory = os_proc_available_memory()

    private var accent: Color { hexColor(theme?.accent, fallback: Color(red: 0.35, green: 0.56, blue: 0.98)) }
    private var accent2: Color { hexColor(theme?.accent2, fallback: Color(red: 0.62, green: 0.42, blue: 0.96)) }
    private var titleText: String { theme?.title ?? (info("CFBundleDisplayName") as? String) ?? "Switch 移植游戏" }
    private var versionText: String {
        let v = (info("CFBundleShortVersionString") as? String) ?? ""
        return v.isEmpty ? "iOS 移植版" : "版本 \(v)"
    }

    var body: some View {
        GeometryReader { geometry in
            let w = geometry.size.width
            let h = geometry.size.height
            let wide = w >= h * 1.1 && w >= 580

            ZStack {
                // Full-bleed game-stylized backdrop
                if let bg = bgImage {
                    Image(uiImage: bg)
                        .resizable()
                        .scaledToFill()
                        .frame(width: w, height: h)
                        .clipped()
                } else {
                    LinearGradient(colors: [accent.opacity(0.32), Color(red: 0.06, green: 0.07, blue: 0.12), Color.black],
                                   startPoint: .topLeading, endPoint: .bottomTrailing)
                }

                // Atmospheric readability scrim
                LinearGradient(
                    colors: wide
                        ? [Color.black.opacity(0.32), Color.black.opacity(0.62), Color.black.opacity(0.84)]
                        : [Color.black.opacity(0.28), Color.black.opacity(0.72), Color.black.opacity(0.90)],
                    startPoint: wide ? .leading : .top,
                    endPoint: wide ? .trailing : .bottom
                )

                if wide {
                    HStack(spacing: 0) {
                        heroColumn(compact: false)
                            .frame(width: max(260, min(w * 0.40, 420)), height: h)
                        settingsList
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                } else {
                    VStack(spacing: 0) {
                        heroColumn(compact: true)
                            .frame(maxWidth: .infinity)
                        settingsList
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                }
            }
            .ignoresSafeArea()
        }
        .preferredColorScheme(.dark)
        .tint(accent)
        .task {
            while !Task.isCancelled {
                memory = os_proc_available_memory()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    @ViewBuilder
    private func heroColumn(compact: Bool) -> some View {
        VStack(spacing: compact ? 10 : 16) {
            if !compact { Spacer(minLength: 16) }

            if let badge = theme?.badge, !badge.isEmpty {
                Text(badge)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.92))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 5)
                    .background(Capsule().fill(accent.opacity(0.30)).overlay(Capsule().stroke(accent.opacity(0.75), lineWidth: 1)))
            }

            if let icon = appIcon() {
                let sz: CGFloat = compact ? 74 : 104
                Image(uiImage: icon)
                    .resizable()
                    .frame(width: sz, height: sz)
                    .clipShape(RoundedRectangle(cornerRadius: compact ? 18 : 24, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: compact ? 18 : 24, style: .continuous)
                            .stroke(LinearGradient(colors: [accent, accent2], startPoint: .topLeading, endPoint: .bottomTrailing), lineWidth: 2)
                    )
                    .shadow(color: accent.opacity(0.45), radius: 14, y: 6)
                    .accessibilityHidden(true)
            }

            Text(titleText)
                .font(compact ? .title2.weight(.bold) : .title.weight(.bold))
                .foregroundStyle(.white)
                .multilineTextAlignment(.center)
                .shadow(color: .black.opacity(0.75), radius: 6, y: 2)

            if let sub = theme?.subtitle, !sub.isEmpty {
                Text(sub)
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(.white.opacity(0.80))
                    .multilineTextAlignment(.center)
            }

            Text(versionText)
                .font(.caption)
                .foregroundStyle(.white.opacity(0.65))

            playButton
                .padding(.top, compact ? 4 : 8)

            Text("游戏内点顶部齿轮可调整按键、画面尺寸锁定与金手指")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.62))
                .multilineTextAlignment(.center)

            if !compact { Spacer(minLength: 16) }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, compact ? 18 : 24)
    }

    @ViewBuilder
    private var settingsList: some View {
        List {
            ForEach(m.sections, id: \.self) { section in
                let rows = m.rows(in: section)
                if !rows.isEmpty {
                    Section(LauncherI18n.section(section)) {
                        ForEach(rows) { SettingRow(s: $0, m: m) }
                    }
                    .listRowBackground(Color(white: 0.10, opacity: 0.72))
                }
            }
            Section {
                Button("恢复默认推荐设置") { m.reset() }
                    .disabled(!m.changed)
            } footer: {
                Text("将以上全部选项恢复为此移植版实测推荐的默认值。")
            }
            .listRowBackground(Color(white: 0.10, opacity: 0.72))

            CloudSavesSection()
                .listRowBackground(Color(white: 0.10, opacity: 0.72))

            Section {
                HStack {
                    Text("当前可用内存")
                    Spacer()
                    Text(ByteCountFormatter.string(fromByteCount: Int64(memory), countStyle: .memory))
                        .monospacedDigit().foregroundStyle(.secondary)
                }
            }
            .listRowBackground(Color(white: 0.10, opacity: 0.72))
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .contentMargins(.horizontal, 14, for: .scrollContent)
        .padding(.top, 10)
    }

    @ViewBuilder var playButton: some View {
        Button(action: play) {
            HStack(spacing: 8) {
                Image(systemName: "play.fill")
                Text("开始游戏")
            }
            .font(.title3.weight(.bold))
            .foregroundStyle(.white)
            .frame(maxWidth: 240)
            .padding(.vertical, 13)
            .background(
                LinearGradient(colors: [accent, accent2], startPoint: .leading, endPoint: .trailing)
            )
            .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .stroke(.white.opacity(0.28), lineWidth: 1)
            )
            .shadow(color: accent.opacity(0.50), radius: 12, y: 5)
        }
        .buttonStyle(.plain)
    }

    private func appIcon() -> UIImage? {
        if let i = UIImage(named: "AppIcon") { return i }
        guard let icons = info("CFBundleIcons") as? [String: Any],
              let primary = icons["CFBundlePrimaryIcon"] as? [String: Any],
              let files = primary["CFBundleIconFiles"] as? [String],
              let last = files.last else { return nil }
        return UIImage(named: last)
    }
}

@_cdecl("dm_show_launcher")
public func dmShowLauncher(_ viewController: UnsafeMutableRawPointer, _ done: @convention(c) () -> Void) -> Bool {
    let dir = dmResourceDir()
    guard let url = dir?.appendingPathComponent("launcher.json"), let data = try? Data(contentsOf: url) else { return false }
    guard let file = try? JSONDecoder().decode(SettingsFile.self, from: data), !file.settings.isEmpty else {
        fputs("[RED] launcher: dm/launcher.json cannot be read; starting the game\n", stderr); return false
    }
    let model = LauncherModel(file.settings)
    gameMenuModel = model
    if ProcessInfo.processInfo.environment["DM_LAUNCHER"] == "0" {
        fputs("launcher: off (DM_LAUNCHER=0)\n", stderr); model.applySaved(); return false
    }
    let parent = Unmanaged<UIViewController>.fromOpaque(viewController).takeUnretainedValue()
    var host: UIViewController?
    let view = LauncherView(m: model, play: {
        guard let h = host else { return }
        host = nil
        model.apply()
        h.dismiss(animated: false) { done() }
    }, theme: loadLauncherTheme(), bgImage: loadLauncherBackground())
    let h = DmHostingController(rootView: view)
    h.modalPresentationStyle = .fullScreen
    host = h
    parent.present(h, animated: false)
    fputs("launcher: \(file.settings.count) settings shown (stylized zh-CN)\n", stderr)
    return true
}
