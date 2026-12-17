// Stylized Chinese AAA Title-Screen Launcher:
// - Full-bleed ChatGPT key-art backdrop with unobstructed left side for character/monster art
// - Right-aligned hero panel (theme badge, Chinese title, subtitle, glowing "开始游戏" Play button)
// - Top-right glass "设置" button opening a full "设置汇总" modal sheet with "返回主界面"
// - Responsive for iPhone, iPad, and iPhone Duo (landscape & portrait)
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
        "Menu language": "启动菜单语言",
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
        "Texture saver": "纹理省内存优化",
        "Low memory mode": "低内存兼容模式",
        "Frame generation": "帧生成补帧",
        "V-Sync": "垂直同步",
        "3D resolution": "3D 内部渲染分辨率",
        "Reduce scene textures": "场景贴图轻量化（保留人物高清）",
        "Scene texture level": "场景贴图档位",
        "Frame generation GPU budget": "插帧 GPU 预算保护",
        "Generated frame size": "插帧渲染尺寸",
        "SDF queue groups": "SDF 计算队列工作组",
        "Draw barriers": "渲染 Pass 屏障模式",
        "Compute barrier mode": "计算着色器屏障优化",
        "Metal 4 pipelines": "Metal 4 管线归档与替身",
        "Pipeline prebuild": "启动预编译着色器管线",
        "Encode thread": "异步 Metal 编码线程",
        "Hold frames when late": "掉帧时平滑保持帧间隔",
        "Frame buffering": "帧缓冲快照",
        "Free unused render targets": "闲置渲染目标回收",
        "Free idle upload memory": "闲置上传显存回收",
        "Switch 2 graphics scale": "Switch 2 原生负载档位",
        "Performance recording": "性能采样记录（TSV）",
        "Low-latency pacing": "低延迟 60Hz 呈现时钟（实验）",
        "Outdoor optimization patch": "室外场景画质减负补丁",
        "Submit cut threshold": "命令缓冲分段阈值",
        "GPU clock keeper": "GPU 稳频保活（防锁低频）",
        "Separate present queue": "独立呈现队列（防阻塞渲染）",
        "Command submission merging": "命令缓冲分段合并",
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
        "System": "跟随系统",
        "Original (dynamic)": "原生动态（100%）",
        "Medium (87.5%)": "中档超分（560×316→720p，推荐）",
        "Low (75%)": "流畅超分（480×270→720p）",
        "Standard (720p)": "标准档（720p，推荐）",
        "Lower (performance)": "流畅档（6287 项场景降级）",
        "Automatic": "自动降档",
        "Three quarters": "75% 尺寸",
        "Half": "50% 半尺寸（低功耗推荐）",
        "Full": "100% 全尺寸",
        "Game barriers (faster)": "按游戏屏障（推荐·大幅减停顿）",
        "Full barriers (safe)": "全管线屏障（最稳妥）",
        "Smart (faster)": "智能释放（推荐·消 300+ Compute 停顿）",
        "Strict (safe)": "严格全屏障（排障用）",
        "Balanced (recommended)": "均衡减负（推荐·近无损降室外卡顿）",
        "Fast (60 fps focus)": "流畅优先（2 级阴影+关 SSAO 冲 60 帧）",
        "Original (off)": "关闭（原版画质）",
        "After 60 s": "60 秒后回收",
        "After 20 s": "20 秒后回收",
        "Only when reused": "仅复用时回收",
        "Tier 0 (Full)": "0 档（原版满血）",
        "Tier 1 (Light)": "1 档（轻度降载）",
        "Tier 2 (Heavy)": "2 档（重度降载）",
    ]
    static let notes: [String: String] = [
        "Uses more GPU time and can increase heat.": "会增加 GPU 负载与机身发热，高帧率模式下按需开启。",
        "Fill crops the game's 16:9 picture to cover the screen. Health bars, subtitles or maps near the edges can be cut off. A full-screen picture without cropping needs a patch for each game.": "铺满模式会裁切边缘以消除黑边；进入游戏后也可在顶部齿轮「画面适配与锁定」中手动微调并锁定大小。",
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

private struct SettingsSummarySheet: View {
    @ObservedObject var m: LauncherModel
    let memory: Int
    let accent: Color
    let onClose: () -> Void

    var body: some View {
        NavigationStack {
            List {
                ForEach(m.sections, id: \.self) { section in
                    let rows = m.rows(in: section)
                    if !rows.isEmpty {
                        Section(LauncherI18n.section(section)) {
                            ForEach(rows) { SettingRow(s: $0, m: m) }
                        }
                    }
                }
                Section {
                    Button("恢复默认推荐设置") { m.reset() }
                        .disabled(!m.changed)
                } footer: {
                    Text("将以上全部选项恢复为此移植版实测推荐的默认值。")
                }

                CloudSavesSection()

                Section("设备状态") {
                    HStack {
                        Text("当前可用内存")
                        Spacer()
                        Text(ByteCountFormatter.string(fromByteCount: Int64(memory), countStyle: .memory))
                            .monospacedDigit().foregroundStyle(.secondary)
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("设置汇总")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("返回主界面", action: onClose)
                        .fontWeight(.semibold)
                }
            }
        }
        .preferredColorScheme(.dark)
        .tint(accent)
    }
}

private struct LauncherView: View {
    @ObservedObject var m: LauncherModel
    let play: () -> Void
    let theme: LauncherThemeMeta?
    let bgImage: UIImage?
    @State private var memory = os_proc_available_memory()
    @State private var showSettings = false

    private var accent: Color { hexColor(theme?.accent, fallback: Color(red: 0.35, green: 0.56, blue: 0.98)) }
    private var accent2: Color { hexColor(theme?.accent2, fallback: Color(red: 0.62, green: 0.42, blue: 0.96)) }
    private var titleText: String { theme?.title ?? (info("CFBundleDisplayName") as? String) ?? "Switch 移植游戏" }
    private var versionText: String {
        let v = (info("CFBundleShortVersionString") as? String) ?? ""
        return v.isEmpty ? "iOS 移植增强版" : "版本 \(v)"
    }

    var body: some View {
        ZStack {
            // 1. True 100% edge-to-edge full-screen backdrop (ignores ALL safe areas: Dynamic Island, edges, Home Bar)
            GeometryReader { fullGeo in
                let fw = fullGeo.size.width
                let fh = fullGeo.size.height
                let wide = fw >= fh
                ZStack {
                    Color.black
                    if let bg = bgImage {
                        Image(uiImage: bg)
                            .resizable()
                            .scaledToFill()
                            .frame(width: fw, height: fh)
                            .clipped()
                    } else {
                        LinearGradient(colors: [accent.opacity(0.32), Color(red: 0.06, green: 0.07, blue: 0.12), Color.black],
                                       startPoint: .topLeading, endPoint: .bottomTrailing)
                    }

                    // Subtle directional scrim: keeps left artwork crisp & vivid, darkens right/bottom for Play panel
                    if wide {
                        LinearGradient(
                            stops: [
                                .init(color: Color.black.opacity(0.02), location: 0.00),
                                .init(color: Color.black.opacity(0.08), location: 0.46),
                                .init(color: Color.black.opacity(0.58), location: 0.72),
                                .init(color: Color.black.opacity(0.84), location: 1.00),
                            ],
                            startPoint: .leading,
                            endPoint: .trailing
                        )
                    } else {
                        LinearGradient(
                            stops: [
                                .init(color: Color.black.opacity(0.18), location: 0.00),
                                .init(color: Color.black.opacity(0.05), location: 0.32),
                                .init(color: Color.black.opacity(0.62), location: 0.68),
                                .init(color: Color.black.opacity(0.90), location: 1.00),
                            ],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    }
                }
                .frame(width: fw, height: fh)
            }
            .ignoresSafeArea()

            // 2. Interactive HUD constrained neatly inside Safe Area so buttons never collide with Dynamic Island / Home Bar
            GeometryReader { safeGeo in
                let w = safeGeo.size.width
                let h = safeGeo.size.height
                let wide = w >= h

                ZStack {
                    if wide {
                        HStack(spacing: 0) {
                            Spacer(minLength: w * 0.48)
                            rightPlayPanel(compact: false)
                                .frame(width: min(max(w * 0.42, 290), 420))
                                .padding(.trailing, 18)
                        }
                        .frame(width: w, height: h)
                    } else {
                        VStack(spacing: 0) {
                            Spacer()
                            rightPlayPanel(compact: true)
                                .frame(maxWidth: 460)
                                .padding(.horizontal, 20)
                                .padding(.bottom, 18)
                        }
                        .frame(width: w, height: h)
                    }

                    // Top-Right Floating Glass "设置汇总" Button
                    VStack {
                        HStack {
                            Spacer()
                            Button {
                                showSettings = true
                            } label: {
                                HStack(spacing: 7) {
                                    Image(systemName: "gearshape.fill")
                                        .font(.system(size: 14, weight: .semibold))
                                    Text("设置汇总")
                                        .font(.system(size: 14, weight: .semibold))
                                    if m.changed {
                                        Circle()
                                            .fill(accent)
                                            .frame(width: 7, height: 7)
                                    }
                                }
                                .foregroundStyle(.white)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 9)
                                .background(.ultraThinMaterial.opacity(0.88))
                                .background(Color.black.opacity(0.36))
                                .clipShape(Capsule())
                                .overlay(
                                    Capsule().stroke(Color.white.opacity(0.24), lineWidth: 1)
                                )
                                .shadow(color: .black.opacity(0.45), radius: 10, y: 4)
                            }
                            .buttonStyle(.plain)
                            .padding(.top, 10)
                            .padding(.trailing, 16)
                        }
                        Spacer()
                    }
                }
                .frame(width: w, height: h)
            }
        }
        .background(Color.black.ignoresSafeArea())
        .preferredColorScheme(.dark)
        .tint(accent)
        .sheet(isPresented: $showSettings) {
            SettingsSummarySheet(m: m, memory: memory, accent: accent) {
                showSettings = false
            }
        }
        .task {
            while !Task.isCancelled {
                memory = os_proc_available_memory()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    @ViewBuilder
    private func rightPlayPanel(compact: Bool) -> some View {
        VStack(alignment: compact ? .center : .trailing, spacing: compact ? 10 : 14) {
            if let badge = theme?.badge, !badge.isEmpty {
                Text(badge)
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.white.opacity(0.95))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 5)
                    .background(
                        Capsule()
                            .fill(accent.opacity(0.34))
                            .overlay(Capsule().stroke(accent.opacity(0.82), lineWidth: 1))
                    )
            }

            HStack(spacing: 12) {
                if !compact, let icon = appIcon() {
                    Image(uiImage: icon)
                        .resizable()
                        .frame(width: 56, height: 56)
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .stroke(LinearGradient(colors: [accent, accent2], startPoint: .topLeading, endPoint: .bottomTrailing), lineWidth: 1.5)
                        )
                        .shadow(color: accent.opacity(0.45), radius: 10, y: 4)
                }
                VStack(alignment: compact ? .center : .trailing, spacing: 4) {
                    Text(titleText)
                        .font(compact ? .title2.weight(.heavy) : .system(size: 30, weight: .heavy))
                        .foregroundStyle(.white)
                        .multilineTextAlignment(compact ? .center : .trailing)
                        .shadow(color: .black.opacity(0.85), radius: 10, y: 3)
                    Text(versionText)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.white.opacity(0.75))
                }
            }

            if let sub = theme?.subtitle, !sub.isEmpty {
                Text(sub)
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(.white.opacity(0.86))
                    .multilineTextAlignment(compact ? .center : .trailing)
                    .shadow(color: .black.opacity(0.80), radius: 6, y: 2)
            }

            playButton
                .padding(.top, compact ? 4 : 10)

            Text("右上角可展开全部设置 · 游戏内齿轮可调画面锁定与金手指")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.68))
                .multilineTextAlignment(compact ? .center : .trailing)
                .shadow(color: .black.opacity(0.8), radius: 4, y: 1)
        }
        .padding(.vertical, compact ? 16 : 24)
        .padding(.horizontal, compact ? 18 : 12)
        .background(
            compact
                ? AnyView(
                    RoundedRectangle(cornerRadius: 22, style: .continuous)
                        .fill(Color.black.opacity(0.55))
                        .overlay(RoundedRectangle(cornerRadius: 22, style: .continuous).stroke(Color.white.opacity(0.16), lineWidth: 1))
                )
                : AnyView(Color.clear)
        )
    }

    @ViewBuilder var playButton: some View {
        Button(action: play) {
            HStack(spacing: 10) {
                Image(systemName: "play.fill")
                    .font(.system(size: 17, weight: .bold))
                Text("开始游戏")
                    .font(.title3.weight(.heavy))
            }
            .foregroundStyle(.white)
            .frame(minWidth: 210, maxWidth: 260)
            .padding(.vertical, 15)
            .padding(.horizontal, 22)
            .background(
                LinearGradient(colors: [accent, accent2], startPoint: .leading, endPoint: .trailing)
            )
            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .stroke(.white.opacity(0.36), lineWidth: 1.2)
            )
            .shadow(color: accent.opacity(0.55), radius: 16, y: 6)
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
    h.view.backgroundColor = .black
    h.modalPresentationStyle = .fullScreen
    h.modalPresentationCapturesStatusBarAppearance = true
    host = h
    parent.present(h, animated: false)
    fputs("launcher: \(file.settings.count) settings shown (AAA title layout zh-CN)\n", stderr)
    return true
}
