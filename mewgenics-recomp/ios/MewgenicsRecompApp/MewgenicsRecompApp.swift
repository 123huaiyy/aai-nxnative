import SwiftUI
import UIKit
import Combine

@main
struct MewgenicsRecompApp: App {
    var body: some Scene {
        WindowGroup {
            MewRecompRootView()
                .preferredColorScheme(.dark)
        }
    }
}

enum MewRecompFolders {
    static var documents: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }
    static var root: URL { documents.appendingPathComponent("MewgenicsRecomp", isDirectory: true) }
    static var game: URL { root.appendingPathComponent("game", isDirectory: true) }
    static var mods: URL { root.appendingPathComponent("mods", isDirectory: true) }
    static var dllMods: URL { root.appendingPathComponent("dll_mods", isDirectory: true) }
    static var saves: URL { root.appendingPathComponent("saves", isDirectory: true) }
    static var repairedOut: URL { root.appendingPathComponent("repaired_cache", isDirectory: true) }

    static func ensure() {
        let fm = FileManager.default
        for d in [root, game, mods, dllMods, saves, repairedOut] {
            try? fm.createDirectory(at: d, withIntermediateDirectories: true)
        }
    }
}

struct MewManagedModItem: Identifiable, Equatable {
    let id: String
    var enabled: Bool
    let badge: String
}

struct MewRecompDllReport: Identifiable {
    let id: String
    let sizeKB: Int64
    let status: String
    let ok: Bool
}

@MainActor
final class MewRecompModel: ObservableObject {
    @Published var selftestLog: String = "点击下方按钮在当前 iPhone/iPad ARM64 CPU 上运行无 JIT 静态重编译 + MewAutoFix + x86_64 Mod 自检。"
    @Published var selftestPassed: Bool? = nil
    @Published var gpakStats: MewGpakStats? = nil
    @Published var gpakStatus: String = "等待导入 MewgenicsRecomp/game/resources.gpak"
    @Published var exePresent: Bool = false
    @Published var dataMods: [MewManagedModItem] = []
    @Published var dllMods: [MewManagedModItem] = []
    @Published var autofixSummary: String = "尚未执行设备端自动修复扫描。"
    @Published var lowRamNotice: String = ""
    @Published var dllReports: [MewRecompDllReport] = []

    var enabledDataModCount: Int { dataMods.filter(\.enabled).count }
    var enabledDllModCount: Int { dllMods.filter(\.enabled).count }

    func refreshAll() {
        MewRecompFolders.ensure()
        let fm = FileManager.default
        let exeURL = MewRecompFolders.game.appendingPathComponent("Mewgenics.exe")
        exePresent = fm.fileExists(atPath: exeURL.path)

        let gpakURL = MewRecompFolders.game.appendingPathComponent("resources.gpak")
        if fm.fileExists(atPath: gpakURL.path) {
            var st = MewGpakStats()
            let ok = gpakURL.path.withCString { mew_gpak_inspect_file($0, &st) }
            if ok {
                gpakStats = st
                let gb = Double(st.total_bytes) / (1024.0 * 1024.0 * 1024.0)
                gpakStatus = String(format: "已零解压挂载 resources.gpak（%u 项，%.2f GB）", st.total_entries, gb)
            } else {
                gpakStats = nil
                gpakStatus = "检测到 resources.gpak 但读取索引失败"
            }
        } else {
            gpakStats = nil
            gpakStatus = "请将 PC 游戏文件放到「文件 → 我的 iPhone → 喵喵的结合-重编译 → MewgenicsRecomp → game」"
        }

        refreshModsLists()
    }

    private func detectModBadge(at url: URL) -> String {
        let fm = FileManager.default
        var tags: [String] = []
        let check: [(String, String)] = [("data", "数据"), ("swfs", "美术/SWF"), ("shaders", "着色器"), ("audio", "音频")]
        for (sub, label) in check {
            if fm.fileExists(atPath: url.appendingPathComponent(sub).path) {
                tags.append(label)
            }
        }
        if tags.isEmpty {
            if let children = try? fm.contentsOfDirectory(atPath: url.path) {
                if children.contains(where: { $0.lowercased().hasSuffix(".gpak") || $0.lowercased().hasSuffix(".rawpak") }) {
                    tags.append("GPAK包")
                } else if children.contains(where: { $0.lowercased().hasSuffix(".gon") }) {
                    tags.append("GON配置")
                }
            }
        }
        return tags.isEmpty ? "文件夹Mod" : tags.joined(separator: "·")
    }

    func refreshModsLists() {
        let fm = FileManager.default
        let orderURL = MewRecompFolders.mods.appendingPathComponent("mod_order.txt")
        let hasOrder = fm.fileExists(atPath: orderURL.path)
        let savedOrder: [String] = (try? String(contentsOf: orderURL, encoding: .utf8))?
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") } ?? []

        let rawDirs = ((try? fm.contentsOfDirectory(at: MewRecompFolders.mods, includingPropertiesForKeys: [.isDirectoryKey], options: [.skipsHiddenFiles])) ?? [])
            .filter { url in
                let name = url.lastPathComponent
                if name == "__MACOSX" || name == "mod_order.txt" { return false }
                let isDir = (try? url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) ?? false
                return isDir
            }
            .sorted { $0.lastPathComponent.localizedCaseInsensitiveCompare($1.lastPathComponent) == .orderedAscending }

        let dirNames = Set(rawDirs.map(\.lastPathComponent))
        var ordered: [MewManagedModItem] = []
        var seen = Set<String>()
        for name in savedOrder where dirNames.contains(name) && !seen.contains(name) {
            seen.insert(name)
            let url = MewRecompFolders.mods.appendingPathComponent(name)
            ordered.append(MewManagedModItem(id: name, enabled: true, badge: detectModBadge(at: url)))
        }
        for url in rawDirs {
            let name = url.lastPathComponent
            if seen.contains(name) { continue }
            seen.insert(name)
            ordered.append(MewManagedModItem(id: name, enabled: !hasOrder, badge: detectModBadge(at: url)))
        }
        dataMods = ordered

        let dllOrderURL = MewRecompFolders.dllMods.appendingPathComponent("dll_order.txt")
        let hasDllOrder = fm.fileExists(atPath: dllOrderURL.path)
        let savedDllOrder: [String] = (try? String(contentsOf: dllOrderURL, encoding: .utf8))?
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") } ?? []

        let rawDlls = ((try? fm.contentsOfDirectory(at: MewRecompFolders.dllMods, includingPropertiesForKeys: [.fileSizeKey], options: [.skipsHiddenFiles])) ?? [])
            .filter { $0.pathExtension.lowercased() == "dll" }
            .sorted { $0.lastPathComponent.localizedCaseInsensitiveCompare($1.lastPathComponent) == .orderedAscending }

        let dllNames = Set(rawDlls.map(\.lastPathComponent))
        var orderedDlls: [MewManagedModItem] = []
        var seenDll = Set<String>()
        for name in savedDllOrder where dllNames.contains(name) && !seenDll.contains(name) {
            seenDll.insert(name)
            let sz = Int64((try? MewRecompFolders.dllMods.appendingPathComponent(name).resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
            orderedDlls.append(MewManagedModItem(id: name, enabled: true, badge: "x64 DLL · \(max(1, sz / 1024))KB"))
        }
        for url in rawDlls {
            let name = url.lastPathComponent
            if seenDll.contains(name) { continue }
            seenDll.insert(name)
            let sz = Int64((try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
            orderedDlls.append(MewManagedModItem(id: name, enabled: !hasDllOrder, badge: "x64 DLL · \(max(1, sz / 1024))KB"))
        }
        dllMods = orderedDlls
    }

    func saveDataModOrder() {
        let lines = ["# Mewgenics-iOS-Recomp enabled data/workshop mods (load order)"] + dataMods.filter(\.enabled).map(\.id)
        let txt = lines.joined(separator: "\n") + "\n"
        try? txt.write(to: MewRecompFolders.mods.appendingPathComponent("mod_order.txt"), atomically: true, encoding: .utf8)
    }

    func saveDllModOrder() {
        let lines = ["# Mewgenics-iOS-Recomp enabled x86_64 DLL mods (Zero-JIT + Crash Sentinel)"] + dllMods.filter(\.enabled).map(\.id)
        let txt = lines.joined(separator: "\n") + "\n"
        try? txt.write(to: MewRecompFolders.dllMods.appendingPathComponent("dll_order.txt"), atomically: true, encoding: .utf8)
    }

    func toggleDataMod(_ id: String) {
        if let idx = dataMods.firstIndex(where: { $0.id == id }) {
            dataMods[idx].enabled.toggle()
            saveDataModOrder()
        }
    }

    func moveDataMod(_ id: String, delta: Int) {
        guard let idx = dataMods.firstIndex(where: { $0.id == id }) else { return }
        let dst = idx + delta
        guard dst >= 0 && dst < dataMods.count else { return }
        dataMods.swapAt(idx, dst)
        saveDataModOrder()
    }

    func toggleDllMod(_ id: String) {
        if let idx = dllMods.firstIndex(where: { $0.id == id }) {
            dllMods[idx].enabled.toggle()
            saveDllModOrder()
        }
    }

    func moveDllMod(_ id: String, delta: Int) {
        guard let idx = dllMods.firstIndex(where: { $0.id == id }) else { return }
        let dst = idx + delta
        guard dst >= 0 && dst < dllMods.count else { return }
        dllMods.swapAt(idx, dst)
        saveDllModOrder()
    }

    func applyLowRamPreset() {
        MewRecompFolders.ensure()
        let ok = MewIOSCanvasView.applyLowRamSettings(toPrefDir: MewRecompFolders.saves.path, forceOverwrite: true)
        lowRamNotice = ok
            ? "已写入极致省内存配置（2048 安全图集 / 曲线 1.5 / 音效缓存 4MB / 关粒子噪点 / 零 CPU 重采样），存档完好无损！"
            : "写入 settings.txt 失败，请检查权限。"
    }

    func runSelftest() {
        var buf = [CChar](repeating: 0, count: 8192)
        let rc = mew_run_builtin_selftest(&buf, buf.count)
        selftestLog = String(cString: buf)
        selftestPassed = (rc == 0)
    }

    func runAutoFixPass() {
        MewRecompFolders.ensure()
        let fm = FileManager.default
        var gonFixedFiles = 0
        var gonTotalFixes = 0
        var shadersFixed = 0
        var pathsFixed = 0

        // 1. Scan Data Mods in MewgenicsRecomp/mods/ (also applied transparently live on open!)
        if let en = fm.enumerator(at: MewRecompFolders.mods, includingPropertiesForKeys: [.isRegularFileKey], options: [.skipsHiddenFiles]) {
            for case let fileURL as URL in en {
                guard (try? fileURL.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true else { continue }
                let ext = fileURL.pathExtension.lowercased()
                if ext == "gon", let txt = try? String(contentsOf: fileURL, encoding: .utf8) {
                    var fixes: Int32 = 0
                    let cap = txt.utf8.count + 1024
                    var out = [CChar](repeating: 0, count: cap)
                    _ = txt.withCString { mew_autofix_repair_gon_text($0, &out, cap, &fixes) }
                    if fixes > 0 {
                        gonFixedFiles += 1
                        gonTotalFixes += Int(fixes)
                    }
                } else if ext == "shader", let txt = try? String(contentsOf: fileURL, encoding: .utf8) {
                    var ok = false
                    let cap = txt.utf8.count + 2048
                    var out = [CChar](repeating: 0, count: cap)
                    _ = txt.withCString { mew_autofix_transpile_shader_es300($0, "", false, &out, cap, &ok) }
                    if ok { shadersFixed += 1 }
                }
                if fileURL.path.contains("\\") { pathsFixed += 1 }
            }
        }

        // 2. Only load PE mirror for DLL pre-check when .dll files actually exist (keeps idle RAM near 0!)
        var rep = MewAutoFixReport()
        var reports: [MewRecompDllReport] = []
        let dllFiles = ((try? fm.contentsOfDirectory(at: MewRecompFolders.dllMods, includingPropertiesForKeys: [.fileSizeKey], options: [.skipsHiddenFiles])) ?? [])
            .filter { $0.pathExtension.lowercased() == "dll" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }

        if !dllFiles.isEmpty {
            var mem = MewGuestMem()
            var hb = MewHookBridge()
            mew_mem_init(&mem)
            mew_hooks_init(&hb, nil, nil)
            mew_register_generated_lifted_functions(&hb)

            let exeURL = MewRecompFolders.game.appendingPathComponent("Mewgenics.exe")
            if let exeData = try? Data(contentsOf: exeURL) {
                exeData.withUnsafeBytes { ptr in
                    if let base = ptr.baseAddress?.assumingMemoryBound(to: UInt8.self) {
                        _ = mew_mem_load_game_pe_mirror(&mem, base, exeData.count)
                    }
                }
            }

            for dllURL in dllFiles {
                let sz = Int64((try? dllURL.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
                if let data = try? Data(contentsOf: dllURL) {
                    let rc: Int32 = data.withUnsafeBytes { ptr in
                        guard let base = ptr.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return -1 }
                        return dllURL.lastPathComponent.withCString { namePtr in
                            mew_autofix_load_dll_mod(&mem, &hb, namePtr, base, data.count, &rep)
                        }
                    }
                    let status: String
                    switch rc {
                    case 0: status = "无 JIT 预检通过（启动游戏时将自动实机挂载）"
                    case -3: status = "架构非 x86_64，已跳过"
                    case -4: status = "检测到加壳 RWX 节，MewAutoFix 已安全拦截"
                    case -7: status = "DllMain 触发异常，崩溃哨兵已安全隔离"
                    default: status = "PE64 预检未通过 (rc=\(rc))"
                    }
                    reports.append(MewRecompDllReport(id: dllURL.lastPathComponent, sizeKB: sz / 1024, status: status, ok: rc == 0))
                }
            }
            mew_mem_destroy(&mem)
        }

        dllReports = reports
        refreshModsLists()
        autofixSummary = "数据 Mod 扫描：GON 待修 \(gonFixedFiles) 份（\(gonTotalFixes) 处，进入游戏时自动实时修补）、Shader ES300 \(shadersFixed) 份、路径归一 \(pathsFixed) 处；DLL Mod：扫描 \(rep.dll_mods_scanned) 个，通过 \(rep.dll_mods_loaded) 个，模糊 AOB \(rep.aob_fuzzy_relocated) 处，RWX 拦截 \(rep.dll_rwx_blocked) 个，异常隔离 \(rep.crashes_trapped) 次。"
    }
}

struct MewCanvasRepresentable: UIViewRepresentable {
    let canvasView: MewIOSCanvasView
    func makeUIView(context: Context) -> MewIOSCanvasView { canvasView }
    func updateUIView(_ uiView: MewIOSCanvasView, context: Context) {}
}

struct MewPlayOverlayView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var canvas = MewIOSCanvasView(frame: UIScreen.main.bounds)
    @State private var showHud = true
    @State private var showLogs = false
    @State private var statusLine = "正在初始化无 JIT ARM64 引擎与全 Mod 运行时..."
    @State private var frames: UInt64 = 0
    @State private var fps: Double = 0
    @State private var aotPct: Double = 0
    @State private var aotCount: UInt32 = 0
    @State private var ramMB: UInt32 = 0
    @State private var activeMods: UInt32 = 0
    @State private var aotError = ""
    @State private var resPreset: Int = 0
    @State private var targetFps: Int = 60
    @State private var logsText = ""
    let timer = Timer.publish(every: 0.5, on: .main, in: .common).autoconnect()

    private var resLabel: String {
        switch resPreset {
        case 0: return "720p"
        case 1: return "540p极省"
        case 2: return "900p"
        default: return "2x高清"
        }
    }

    var body: some View {
        ZStack {
            MewCanvasRepresentable(canvasView: canvas)
                .ignoresSafeArea()

            VStack {
                HStack(spacing: 6) {
                    Button {
                        canvas.stopGame()
                        dismiss()
                    } label: {
                        Label("退出", systemImage: "xmark.circle.fill")
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 10).padding(.vertical, 6)
                            .background(.ultraThinMaterial, in: Capsule())
                    }
                    if showHud {
                        let modTag = activeMods > 0 ? " · \(activeMods)Mod" : ""
                        let ramTag = ramMB > 0 ? " · \(ramMB)MB" : ""
                        Text(aotCount > 0
                             ? String(format: "AOT · %.0f FPS · %.0f%%%@%@", fps, aotPct, ramTag, modTag)
                             : String(format: "解释器 · %.0f FPS%@%@", fps, ramTag, modTag))
                            .font(.system(.caption2, design: .monospaced))
                            .padding(.horizontal, 9).padding(.vertical, 6)
                            .background(.black.opacity(0.65), in: Capsule())
                            .foregroundStyle(aotCount > 0 ? .green : .orange)
                    }
                    Spacer()
                    Button {
                        targetFps = (targetFps == 60) ? 30 : 60
                        canvas.targetFps = targetFps
                    } label: {
                        Text(targetFps == 60 ? "60帧" : "30稳帧")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 8).padding(.vertical, 6)
                            .background(.ultraThinMaterial, in: Capsule())
                    }
                    Button {
                        resPreset = (resPreset + 1) % 4
                        canvas.resolutionPreset = resPreset
                    } label: {
                        Text(resLabel)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 8).padding(.vertical, 6)
                            .background(.ultraThinMaterial, in: Capsule())
                    }
                    Button {
                        showLogs.toggle()
                    } label: {
                        Image(systemName: showLogs ? "terminal.fill" : "terminal")
                            .padding(7).background(.ultraThinMaterial, in: Circle())
                    }
                    Button {
                        showHud.toggle()
                    } label: {
                        Image(systemName: showHud ? "gamecontroller.fill" : "gamecontroller")
                            .padding(7).background(.ultraThinMaterial, in: Circle())
                    }
                }
                .padding(.horizontal, 10).padding(.top, 8)

                if !aotError.isEmpty {
                    Text("⚠️ AOT未生效：\(aotError)")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .padding(.horizontal, 12).padding(.vertical, 6)
                        .background(.red.opacity(0.85), in: RoundedRectangle(cornerRadius: 8))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 12)
                }

                if frames == 0 {
                    Text(statusLine)
                        .font(.caption.weight(.medium))
                        .padding(.horizontal, 12).padding(.vertical, 6)
                        .background(.black.opacity(0.75), in: Capsule())
                        .foregroundStyle(.yellow)
                }

                if showLogs {
                    ScrollView {
                        Text(logsText.isEmpty ? "等待引擎输出..." : logsText)
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.green)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                    }
                    .frame(maxHeight: 180)
                    .background(.black.opacity(0.82), in: RoundedRectangle(cornerRadius: 10))
                    .padding(.horizontal, 12)
                }

                Spacer()

                if showHud {
                    HStack(spacing: 8) {
                        hudButton("Esc") { tapKey(sc: 41, kc: 27) }
                        hudButton("Space") { tapKey(sc: 44, kc: 32) }
                        hudButton("Tab") { tapKey(sc: 43, kc: 9) }
                        Spacer()
                        hudButton("缩小-") { canvas.sendVirtualWheelDelta(-2.0) }
                        hudButton("放大+") { canvas.sendVirtualWheelDelta(2.0) }
                        hudButton("右键/取消") { canvas.sendVirtualRightClick() }
                    }
                    .padding(.horizontal, 12).padding(.bottom, 10)
                }
            }
        }
        .statusBarHidden(true)
        .onAppear {
            MewRecompFolders.ensure()
            canvas.resolutionPreset = resPreset
            canvas.targetFps = targetFps
            canvas.startGame(
                withGameDir: MewRecompFolders.game.path,
                prefDir: MewRecompFolders.saves.path,
                modsDir: MewRecompFolders.mods.path,
                dllModsDir: MewRecompFolders.dllMods.path
            )
        }
        .onDisappear {
            canvas.stopGame()
        }
        .onReceive(timer) { _ in
            frames = canvas.frameCount
            fps = canvas.currentFps
            aotPct = canvas.aotPercent
            aotCount = canvas.aotLoadedCount
            ramMB = canvas.ramUsageMB
            activeMods = canvas.loadedDataMods + canvas.loadedDllMods
            aotError = canvas.aotErrorText
            statusLine = canvas.statusText
            if showLogs { logsText = canvas.recentLogs }
        }
    }

    private func hudButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.white)
                .padding(.horizontal, 11).padding(.vertical, 7)
                .background(.black.opacity(0.62), in: Capsule())
                .overlay(Capsule().stroke(.white.opacity(0.22), lineWidth: 1))
        }
    }

    private func tapKey(sc: UInt32, kc: UInt32) {
        canvas.sendKeyScancode(sc, keycode: kc, down: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.06) {
            canvas.sendKeyScancode(sc, keycode: kc, down: false)
        }
    }
}

struct MewRecompRootView: View {
    @StateObject private var model = MewRecompModel()
    @State private var tab = 0
    @State private var showGamePlay = false

    var body: some View {
        TabView(selection: $tab) {
            overviewTab
                .tabItem { Label("无 JIT 启动", systemImage: "play.display") }
                .tag(0)
            modsTab
                .tabItem { Label("Mod 与修复", systemImage: "puzzlepiece.extension") }
                .tag(1)
            assetsTab
                .tabItem { Label("原生资产", systemImage: "archivebox") }
                .tag(2)
        }
        .tint(Color(red: 0.90, green: 0.64, blue: 0.26))
        .onAppear { model.refreshAll() }
        .fullScreenCover(isPresented: $showGamePlay) {
            MewPlayOverlayView()
        }
    }

    private var overviewTab: some View {
        NavigationStack {
            List {
                Section {
                    ZStack(alignment: .bottomLeading) {
                        Image("MewgenicsLauncherArt")
                            .resizable().scaledToFill()
                            .frame(height: 150).clipped()
                            .overlay(LinearGradient(colors: [.clear, .black.opacity(0.85)], startPoint: .top, endPoint: .bottom))
                        VStack(alignment: .leading, spacing: 3) {
                            Text(MewIOSCanvasView.isNativeAotBuild()
                                 ? "喵喵的结合 · 真原生 ARM64 AOT v0.3.2"
                                 : "喵喵的结合 · 免 JIT 静态重编译版 v0.3.2")
                                .font(.headline.weight(.bold)).foregroundStyle(.white)
                            Text(MewIOSCanvasView.isNativeAotBuild()
                                 ? "零头Slab极低内存 · CADisplayLink稳帧 · 全Mod实机接入（数据+DLL）"
                                 : "零 JIT 引擎 + 硬件 OpenGL ES 3.0 + 全 Mod 支持")
                                .font(.caption2).foregroundStyle(.white.opacity(0.85))
                        }.padding(10)
                    }
                    .listRowInsets(EdgeInsets())
                }

                Section("启动游戏（iOS 16+ 完全免 JIT）") {
                    Button {
                        model.refreshAll()
                        if model.exePresent {
                            showGamePlay = true
                        }
                    } label: {
                        HStack {
                            Image(systemName: "play.fill")
                            Text(model.exePresent ? "启动无 JIT 实机画面（OpenGL ES 3.0）" : "请先放入 Mewgenics.exe 与 resources.gpak")
                                .fontWeight(.bold)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(model.exePresent ? Color(red: 0.85, green: 0.56, blue: 0.16) : .gray)
                    .disabled(!model.exePresent)

                    LabeledContent("已启用数据/工坊 Mod", value: "\(model.enabledDataModCount) / \(model.dataMods.count)")
                    LabeledContent("已启用 x86_64 DLL Mod", value: "\(model.enabledDllModCount) / \(model.dllMods.count)")

                    Button {
                        model.applyLowRamPreset()
                    } label: {
                        Label("一键应用极致省内存配置（不删存档）", systemImage: "memorychip")
                    }
                    if !model.lowRamNotice.isEmpty {
                        Text(model.lowRamNotice).font(.caption2).foregroundStyle(.green)
                    }

                    Text(model.exePresent
                         ? "已检测到游戏资产（\(model.gpakStatus)）。进入游戏后可随时点顶部「60帧/30稳帧」和「720p/540p极省」实时调节稳帧与内存。"
                         : "请把 Mewgenics.exe 和 resources.gpak 放到「文件 → 我的 iPhone → 喵喵的结合-重编译 → MewgenicsRecomp → game」，然后点下方刷新。")
                        .font(.caption).foregroundStyle(.secondary)
                    Button("刷新资产与 Mod 列表") { model.refreshAll() }
                }

                Section("引擎规格（0 JIT）") {
                    LabeledContent("执行引擎模式", value: MewIOSCanvasView.isNativeAotBuild() ? "真原生 ARM64 AOT 机器码（~95%+ 原生）" : "零 JIT 解释器")
                    LabeledContent("原生静态编译函数", value: "\(MEW_TOTAL_PDATA_FUNCS)")
                    LabeledContent("原生 HLE 切面（SDL3 / FAudio / IAT）", value: "\(MEW_HLE_SDL3_EXPORTS) / \(MEW_HLE_FAUDIO_EXPORTS) / \(MEW_HLE_WIN32_IAT_COUNT)")
                    LabeledContent("已索引 RTTI 虚表 / FH4 异常表", value: "\(g_mew_vtable_total_count) / \(g_mew_fh4_total_count)")
                }

                Section("实机无 JIT 重编译 & DLL Mod 桥接验证") {
                    Button {
                        model.runSelftest()
                    } label: {
                        Label("运行 ARM64 原生静态重编译 + x86_64 Mod 自检", systemImage: "checkmark.shield.fill")
                    }
                    if let passed = model.selftestPassed {
                        Label(passed ? "全部 5 项实机验证通过（无需 JIT）" : "验证发现异常",
                              systemImage: passed ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(passed ? .green : .orange)
                    }
                    Text(model.selftestLog)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            .navigationTitle("喵喵的结合 · 免JIT")
        }
    }

    private var modsTab: some View {
        NavigationStack {
            List {
                Section("数据 / 创意工坊 / 汉化 / GPAK Mod（MewgenicsRecomp/mods/）") {
                    if model.dataMods.isEmpty {
                        Text("暂未检测到数据 Mod。把 PC / 创意工坊 Mod 文件夹复制到「文件 → 我的 iPhone → 喵喵的结合-重编译 → MewgenicsRecomp → mods」，点刷新即可通过官方 -modpaths 原生加载（支持 .append/.merge/.patch/data/swfs/shaders/audio）。")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        ForEach(model.dataMods) { item in
                            HStack(spacing: 8) {
                                Button {
                                    model.toggleDataMod(item.id)
                                } label: {
                                    Image(systemName: item.enabled ? "checkmark.circle.fill" : "circle")
                                        .foregroundStyle(item.enabled ? .green : .secondary)
                                }
                                .buttonStyle(.plain)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.id).font(.subheadline.weight(.semibold))
                                    Text(item.badge).font(.caption2).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button { model.moveDataMod(item.id, delta: -1) } label: {
                                    Image(systemName: "arrow.up.circle").font(.callout)
                                }.buttonStyle(.plain)
                                Button { model.moveDataMod(item.id, delta: 1) } label: {
                                    Image(systemName: "arrow.down.circle").font(.callout)
                                }.buttonStyle(.plain)
                            }
                        }
                    }
                }

                Section("Windows x86_64 DLL 插件 Mod（MewgenicsRecomp/dll_mods/）") {
                    if model.dllMods.isEmpty {
                        Text("暂未检测到 DLL Mod。把 PC 的 `.dll` Mod 放进「MewgenicsRecomp → dll_mods」，启动游戏时将通过无 JIT 引擎实机挂载（内置模糊 AOB 重定位 + 崩溃哨兵隔离）。")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        ForEach(model.dllMods) { item in
                            HStack(spacing: 8) {
                                Button {
                                    model.toggleDllMod(item.id)
                                } label: {
                                    Image(systemName: item.enabled ? "checkmark.circle.fill" : "circle")
                                        .foregroundStyle(item.enabled ? .green : .secondary)
                                }
                                .buttonStyle(.plain)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.id).font(.subheadline.weight(.semibold))
                                    Text(item.badge).font(.caption2).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button { model.moveDllMod(item.id, delta: -1) } label: {
                                    Image(systemName: "arrow.up.circle").font(.callout)
                                }.buttonStyle(.plain)
                                Button { model.moveDllMod(item.id, delta: 1) } label: {
                                    Image(systemName: "arrow.down.circle").font(.callout)
                                }.buttonStyle(.plain)
                            }
                        }
                    }
                }

                Section("MewAutoFix 自动兼容扫描与预检") {
                    Button {
                        model.runAutoFixPass()
                    } label: {
                        Label("扫描全部数据 Mod 与 DLL Mod", systemImage: "wand.and.stars")
                    }
                    Button("重新读取 Mod 目录") { model.refreshModsLists() }
                    Text(model.autofixSummary).font(.caption).foregroundStyle(.secondary)

                    ForEach(model.dllReports) { item in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Text(item.id).font(.subheadline.weight(.semibold))
                                Spacer()
                                Text("\(item.sizeKB) KB").font(.caption2).foregroundStyle(.secondary)
                            }
                            Text(item.status)
                                .font(.caption2)
                                .foregroundStyle(item.ok ? .green : .orange)
                        }
                    }
                }
            }
            .navigationTitle("Mod 管理与修复")
        }
    }

    private var assetsTab: some View {
        NavigationStack {
            List {
                Section("原生 GPAK v1 零解压挂载") {
                    HStack {
                        Text("Mewgenics.exe (.text AOB 镜像)")
                        Spacer()
                        Text(model.exePresent ? "已就绪" : "未导入").foregroundStyle(model.exePresent ? .green : .secondary)
                    }
                    Text(model.gpakStatus).font(.caption)
                    Button("重新扫描文件目录") { model.refreshAll() }
                }
                if let st = model.gpakStats {
                    Section("resources.gpak 原生 C11 索引统计") {
                        LabeledContent("总资源条目", value: "\(st.total_entries)")
                        LabeledContent("Flash 矢量 SWF", value: "\(st.swf_count)")
                        LabeledContent("GON 游戏配置", value: "\(st.gon_count)")
                        LabeledContent("LVL 战棋房间", value: "\(st.lvl_count)")
                        LabeledContent("GLSL 着色器", value: "\(st.shader_count)")
                        LabeledContent("WAV / OGG 音频", value: "\(st.audio_count)")
                        LabeledContent("已启用数据 / DLL Mod", value: "\(model.enabledDataModCount) / \(model.enabledDllModCount)")
                    }
                }
            }
            .navigationTitle("原生资产检验")
        }
    }
}
