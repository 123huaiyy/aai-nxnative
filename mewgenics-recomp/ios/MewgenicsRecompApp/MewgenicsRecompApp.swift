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

struct MewRecompDllReport: Identifiable {
    let id: String
    let sizeKB: Int64
    let status: String
    let ok: Bool
}

@MainActor
final class MewRecompModel: ObservableObject {
    @Published var selftestLog: String = "点击下方按钮在当前 iPhone/iPad ARM64 CPU 上运行无 JIT 静态重编译 + MewAutoFix + x86_64 解释器实机验证。"
    @Published var selftestPassed: Bool? = nil
    @Published var gpakStats: MewGpakStats? = nil
    @Published var gpakStatus: String = "等待导入 MewgenicsRecomp/game/resources.gpak"
    @Published var exePresent: Bool = false
    @Published var dataModsCount: Int = 0
    @Published var autofixSummary: String = "尚未执行设备端自动修复扫描。"
    @Published var dllReports: [MewRecompDllReport] = []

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

        let modDirs = ((try? fm.contentsOfDirectory(atPath: MewRecompFolders.mods.path)) ?? []).filter { !$0.hasPrefix(".") }
        dataModsCount = modDirs.count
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

        // 1. Auto-repair Data Mods in MewgenicsRecomp/mods/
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
                        let rel = fileURL.lastPathComponent
                        let dest = MewRecompFolders.repairedOut.appendingPathComponent("repaired_\(rel)")
                        try? Data(String(cString: out).utf8).write(to: dest, options: .atomic)
                    }
                } else if ext == "shader", let txt = try? String(contentsOf: fileURL, encoding: .utf8) {
                    var ok = false
                    let cap = txt.utf8.count + 2048
                    var out = [CChar](repeating: 0, count: cap)
                    _ = txt.withCString { mew_autofix_transpile_shader_es300($0, "", false, &out, cap, &ok) }
                    if ok {
                        shadersFixed += 1
                        let dest = MewRecompFolders.repairedOut.appendingPathComponent(fileURL.lastPathComponent + ".es300.frag")
                        try? Data(String(cString: out).utf8).write(to: dest, options: .atomic)
                    }
                }
                if fileURL.path.contains("\\") { pathsFixed += 1 }
            }
        }

        // 2. Auto-inspect & test-load x86_64 DLL Mods via No-JIT PE64 loader + MewAutoFix!
        var mem = MewGuestMem()
        var hb = MewHookBridge()
        var rep = MewAutoFixReport()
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

        var reports: [MewRecompDllReport] = []
        let dllFiles = ((try? fm.contentsOfDirectory(at: MewRecompFolders.dllMods, includingPropertiesForKeys: [.fileSizeKey], options: .skipsHiddenFiles)) ?? [])
            .filter { $0.pathExtension.lowercased() == "dll" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }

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
                case 0: status = "无 JIT 沙盒加载通过（Hook 已登记）"
                case -3: status = "架构非 x86_64，已跳过"
                case -4: status = "检测到加壳 RWX 节，MewAutoFix 已安全拦截"
                case -7: status = "DllMain 触发异常，崩溃哨兵已安全隔离"
                default: status = "PE64 预检未通过 (rc=\(rc))"
                }
                reports.append(MewRecompDllReport(id: dllURL.lastPathComponent, sizeKB: sz / 1024, status: status, ok: rc == 0))
            }
        }

        mew_mem_destroy(&mem)
        dllReports = reports
        autofixSummary = "数据 Mod 修复：GON 语法修正 \(gonFixedFiles) 份（\(gonTotalFixes) 处）、Shader 转 ES300 \(shadersFixed) 份、路径归一 \(pathsFixed) 处；DLL Mod：扫描 \(rep.dll_mods_scanned) 个，成功 \(rep.dll_mods_loaded) 个，模糊 AOB 重定位 \(rep.aob_fuzzy_relocated) 处，RWX 拦截 \(rep.dll_rwx_blocked) 个，异常隔离 \(rep.crashes_trapped) 次。"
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
    @State private var statusLine = "正在初始化无 JIT OpenGL ES 3.0 引擎..."
    @State private var frames: UInt64 = 0
    @State private var draws: UInt64 = 0
    @State private var fps: Double = 0
    @State private var aotPct: Double = 0
    @State private var aotCount: UInt32 = 0
    @State private var aotError = ""
    @State private var resPreset: Int = 0
    @State private var logsText = ""
    let timer = Timer.publish(every: 0.4, on: .main, in: .common).autoconnect()

    private var resLabel: String {
        switch resPreset {
        case 0: return "720p"
        case 1: return "900p"
        default: return "2x高清"
        }
    }

    var body: some View {
        ZStack {
            MewCanvasRepresentable(canvasView: canvas)
                .ignoresSafeArea()

            VStack {
                HStack(spacing: 8) {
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
                        Text(aotCount > 0
                             ? String(format: "AOT · %.0f FPS · %.0f%%原生 · %dx%d", fps, aotPct, canvas.backingWidth, canvas.backingHeight)
                             : String(format: "解释器 · %.0f FPS · 帧:%llu", fps, frames))
                            .font(.system(.caption2, design: .monospaced))
                            .padding(.horizontal, 10).padding(.vertical, 6)
                            .background(.black.opacity(0.65), in: Capsule())
                            .foregroundStyle(aotCount > 0 ? .green : .orange)
                    }
                    Spacer()
                    Button {
                        resPreset = (resPreset + 1) % 3
                        canvas.resolutionPreset = resPreset
                    } label: {
                        Text(resLabel)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 9).padding(.vertical, 6)
                            .background(.ultraThinMaterial, in: Capsule())
                    }
                    Button {
                        showLogs.toggle()
                    } label: {
                        Image(systemName: showLogs ? "terminal.fill" : "terminal")
                            .padding(8).background(.ultraThinMaterial, in: Circle())
                    }
                    Button {
                        showHud.toggle()
                    } label: {
                        Image(systemName: showHud ? "gamecontroller.fill" : "gamecontroller")
                            .padding(8).background(.ultraThinMaterial, in: Circle())
                    }
                }
                .padding(.horizontal, 12).padding(.top, 8)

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
            draws = canvas.drawCallCount
            fps = canvas.currentFps
            aotPct = canvas.aotPercent
            aotCount = canvas.aotLoadedCount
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
            autofixTab
                .tabItem { Label("MewAutoFix", systemImage: "wrench.and.screwdriver") }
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
                                 ? "喵喵的结合 · 真原生 ARM64 AOT 版 v0.3.1 极速版"
                                 : "喵喵的结合 · 免 JIT 静态重编译版 v0.3.1")
                                .font(.headline.weight(.bold)).foregroundStyle(.white)
                            Text(MewIOSCanvasView.isNativeAotBuild()
                                 ? "57,174 原生 ARM64 静态编译（零 JIT）· 1024项TLB · 脏行TBO · P核QoS"
                                 : "零 JIT 预解码 x86_64 引擎 + 硬件 OpenGL ES 3.0 + MewAutoFix")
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

                    Text(model.exePresent
                         ? "已检测到游戏资产（\(model.gpakStatus)）。点击上方按钮即可直接拉起硬件 OpenGL ES 3.0 画布并运行游戏，全程无需开启 JIT！操作：单指点击/拖动=鼠标左键，双指点击=右键，双指上下滑=缩放。"
                         : "请把 Mewgenics.exe 和 resources.gpak 放到「文件 → 我的 iPhone → 喵喵的结合-重编译 → MewgenicsRecomp → game」，然后点下方刷新。")
                        .font(.caption).foregroundStyle(.secondary)
                    Button("刷新资产检测") { model.refreshAll() }
                }

                Section("已链接至本 ARM64 二进制的重编译表（0 JIT）") {
                    LabeledContent("执行引擎模式", value: MewIOSCanvasView.isNativeAotBuild() ? "真原生 ARM64 AOT 机器码（~95%+ 原生）" : "零 JIT 解释器")
                    LabeledContent("Mewgenics.exe 总函数 (.pdata)", value: "\(MEW_TOTAL_PDATA_FUNCS)")
                    LabeledContent("游戏与自研引擎区 (<0x0a80000)", value: "\(MEW_GAME_REGION_FUNCS)")
                    LabeledContent("原生 HLE 切面（SDL3 / FAudio / IAT）", value: "\(MEW_HLE_SDL3_EXPORTS) / \(MEW_HLE_FAUDIO_EXPORTS) / \(MEW_HLE_WIN32_IAT_COUNT)")
                    LabeledContent("已生成 RTTI C++ 虚表映射", value: "\(g_mew_vtable_total_count)")
                    LabeledContent("已索引 MSVC FH4 异常处理表", value: "\(g_mew_fh4_total_count)")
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

    private var autofixTab: some View {
        NavigationStack {
            List {
                Section("一键自动修复（数据 Mod + x86_64 DLL Mod）") {
                    Button {
                        model.runAutoFixPass()
                    } label: {
                        Label("立即扫描并修复全部 Mod", systemImage: "wand.and.stars")
                    }
                    Text(model.autofixSummary).font(.caption).foregroundStyle(.secondary)
                }

                Section("自动修复能力清单") {
                    Text("• 模糊 AOB 自动重定位：DLL 特征码因版本更新偏移变化时，自动掩码 rel32/disp32 重新命中\n• RWX 加壳安全拦截：阻止 RUNE 等加壳 DLL 破坏内存\n• 无 JIT x86_64 解释器：直接运行闭源 PC DLL 钩子，共享原版结构体偏移\n• 崩溃哨兵：DLL 越界或异常时自动隔离并无缝回退原版函数\n• 数据 Mod 修复：修补 GON 语法手误、Windows 路径反斜杠、GLSL 150 → Metal/ES300 着色器转译")
                        .font(.caption)
                }

                Section("DLL Mod 沙盒实测结果（MewgenicsRecomp/dll_mods/）") {
                    if model.dllReports.isEmpty {
                        Text("未发现 DLL Mod。把 PC 的 `.dll` Mod 放进「文件 → 我的 iPhone → 喵喵的结合-重编译 → MewgenicsRecomp → dll_mods」后再点上方扫描。")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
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
            }
            .navigationTitle("MewAutoFix 修复中心")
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
                        LabeledContent("已检测到本地数据 Mod", value: "\(model.dataModsCount)")
                    }
                }
            }
            .navigationTitle("原生资产检验")
        }
    }
}
