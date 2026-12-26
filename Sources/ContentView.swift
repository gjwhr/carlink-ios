import SwiftUI
import UniformTypeIdentifiers
import UIKit

private func hideKeyboard() {
    UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
}

private func formatSize(_ bytes: Int64) -> String {
    if bytes >= 1024 * 1024 { return String(format: "%.2f MB", Double(bytes) / 1024.0 / 1024.0) }
    if bytes >= 1024 { return String(format: "%.1f KB", Double(bytes) / 1024.0) }
    return "\(bytes) B"
}

struct ContentView: View {
    @EnvironmentObject var session: CarSession
    @State private var tab = 0

    var body: some View {
        TabView(selection: $tab) {
            NavigationView { ConnectionView() }
                .navigationViewStyle(StackNavigationViewStyle())
                .tabItem { Label("连接", systemImage: "wifi") }
                .tag(0)
            NavigationView { InstallView() }
                .navigationViewStyle(StackNavigationViewStyle())
                .tabItem { Label("安装", systemImage: "arrow.down.app") }
                .tag(1)
            NavigationView { ShellView() }
                .navigationViewStyle(StackNavigationViewStyle())
                .tabItem { Label("Shell", systemImage: "terminal") }
                .tag(2)
            NavigationView { AppsView() }
                .navigationViewStyle(StackNavigationViewStyle())
                .tabItem { Label("应用", systemImage: "square.grid.2x2") }
                .tag(3)
            NavigationView { FilesView() }
                .navigationViewStyle(StackNavigationViewStyle())
                .tabItem { Label("文件", systemImage: "folder") }
                .tag(4)
            NavigationView { LogView() }
                .navigationViewStyle(StackNavigationViewStyle())
                .tabItem { Label("日志", systemImage: "doc.text") }
                .tag(5)
        }
        .accentColor(.blue)
    }
}

// MARK: - Connection
struct ConnectionView: View {
    @EnvironmentObject var session: CarSession
    @State private var gatePassword = ""
    @State private var pairHost = ""
    @State private var pairPort = ""
    @State private var pairCode = ""
    @State private var showUnlock = false
    @State private var showShare = false

    var body: some View {
        Form {
            Section(header: Text("无线 ADB 连接")) {
                HStack {
                    Circle()
                        .fill(session.connected ? Color.green : (session.connecting ? Color.orange : Color.gray))
                        .frame(width: 10, height: 10)
                    Text(session.connected ? "已连接 \(session.deviceModel.isEmpty ? "" : session.deviceModel)" : (session.connecting ? "正在连接…" : "未连接"))
                        .font(.headline)
                }
                TextField("车机 IP", text: $session.host)
                    .keyboardType(.numbersAndPunctuation)
                    .disableAutocorrection(true)
                    .autocapitalization(.none)
                TextField("端口", text: $session.port)
                    .keyboardType(.numberPad)
                HStack {
                    Button(action: {
                        if session.connected { session.disconnect() }
                        else { session.connect(host: session.host, port: session.port) }
                    }) {
                        Text(session.connected ? "断开" : "连接")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(session.connected ? .red : .blue)

                    Button(action: { session.discoverConnectServices(autoConnect: true) }) {
                        Text(session.discovering ? "搜索中…" : "自动搜索端口")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .disabled(session.discovering || session.connecting)
                }
                if !session.discoveredConnect.isEmpty {
                    ForEach(session.discoveredConnect, id: \.address) { s in
                        Button("\(s.address):\(s.port)  (\(s.name))") {
                            session.connect(host: s.address, port: s.port)
                        }
                        .font(.footnote)
                    }
                }
                Text("先连接同一个热点/WiFi；老车机无线调试端口每次重启可能变化，可用「自动搜索端口」发现 _adb-tls-connect._tcp 服务。")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }

            Section(header: Text("Shell 密码闸门")) {
                HStack {
                    Text("状态")
                    Spacer()
                    Text(session.gateStatus)
                        .foregroundColor(session.gateUnlocked ? .green : .orange)
                }
                HStack {
                    Button("手工输入密码解锁") { showUnlock = true }
                        .buttonStyle(.bordered)
                        .disabled(!session.connected)
                    Button("重试自动解锁") { session.retryGateUnlock() }
                        .buttonStyle(.bordered)
                        .disabled(!session.connected)
                }
            }

            Section(header: Text("无线调试配对（首次连接或车机重置后）")) {
                Text("在车机「无线调试 → 使用配对码配对设备」弹出 6 位配对码后，点下面搜索配对端口并输入配对码。")
                    .font(.footnote)
                    .foregroundColor(.secondary)
                Button(action: { session.discoverPairingServices() }) {
                    HStack {
                        Image(systemName: "magnifyingglass")
                        Text(session.discovering ? "搜索中…" : "搜索配对端口")
                    }
                }
                .disabled(session.discovering)
                if !session.discoveredPairing.isEmpty {
                    ForEach(session.discoveredPairing, id: \.address) { s in
                        Button("\(s.address):\(s.port)  (\(s.name))") {
                            pairHost = s.address
                            pairPort = String(s.port)
                        }
                        .font(.footnote)
                    }
                }
                TextField("配对 IP", text: $pairHost)
                    .keyboardType(.numbersAndPunctuation)
                    .disableAutocorrection(true)
                    .autocapitalization(.none)
                TextField("配对端口", text: $pairPort)
                    .keyboardType(.numberPad)
                TextField("6 位配对码", text: $pairCode)
                    .keyboardType(.numberPad)
                Button(action: {
                    hideKeyboard()
                    session.pair(host: pairHost, port: pairPort, code: pairCode)
                }) {
                    HStack {
                        if session.pairBusy { ProgressView().padding(.trailing, 4) }
                        Text(session.pairBusy ? "配对中…" : "配对")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(session.pairBusy)
                if !session.pairMessage.isEmpty {
                    Text(session.pairMessage)
                        .font(.footnote)
                        .foregroundColor(session.pairMessage.contains("成功") ? .green : .orange)
                }
            }

            Section(header: Text("设备信息")) {
                if session.deviceProps.isEmpty {
                    Text(session.connected ? "读取中…" : "连接后显示")
                        .foregroundColor(.secondary)
                } else {
                    ForEach(session.deviceProps) { p in
                        HStack(alignment: .top) {
                            Text(p.key).font(.caption).foregroundColor(.secondary)
                            Spacer()
                            Text(p.value).font(.caption.monospaced()).multilineTextAlignment(.trailing)
                        }
                    }
                }
                if session.connected {
                    Button("刷新设备信息") { session.refreshDeviceInfo() }
                }
            }
        }
        .navigationTitle("车机工具箱")
        .onAppear {
            if pairHost.isEmpty { pairHost = session.suggestedPairHost.isEmpty ? session.host : session.suggestedPairHost }
            if pairPort.isEmpty { pairPort = session.suggestedPairPort }
        }
        .onChange(of: session.suggestedPairHost) { v in
            if !v.isEmpty { pairHost = v }
        }
        .onChange(of: session.suggestedPairPort) { v in
            if !v.isEmpty { pairPort = v }
        }
        .sheet(isPresented: $showUnlock) {
            UnlockSheet()
                .environmentObject(session)
        }
        .toolbar {
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button("完成") { hideKeyboard() }
            }
        }
    }
}

struct UnlockSheet: View {
    @EnvironmentObject var session: CarSession
    @Environment(\.presentationMode) var presentation
    @State private var password = ""

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("Shell 密码")) {
                    SecureField("输入密码", text: $password)
                        .disableAutocorrection(true)
                        .autocapitalization(.none)
                    Button("解锁") {
                        let pwd = password
                        password = ""
                        session.unlockGate(password: pwd)
                        presentation.wrappedValue.dismiss()
                    }
                    .disabled(password.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .navigationTitle("手工解锁闸门")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { presentation.wrappedValue.dismiss() }
                }
            }
        }
    }
}

// MARK: - Install
struct InstallView: View {
    @EnvironmentObject var session: CarSession
    @State private var showPicker = false

    var body: some View {
        Form {
            Section(header: Text("静默安装（JDWP 跳板 + PackageInstaller）")) {
                Text("不启动工程模式、不切前台。选择 APK 后自动解析包名与权限，依次尝试可调试的跳板进程，通过 PackageInstaller 会话写入并提交安装，完成后补充 pm grant / appops 授权。")
                    .font(.footnote)
                    .foregroundColor(.secondary)
                Button(action: { showPicker = true }) {
                    HStack {
                        Image(systemName: "square.and.arrow.down")
                        Text(session.installRunning ? "安装进行中…" : "选择 APK 并安装")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(!session.connected || session.installRunning)

                if !session.connected {
                    Text("请先在「连接」页连接车机")
                        .font(.footnote)
                        .foregroundColor(.orange)
                }

                if session.installRunning || session.installProgress > 0 {
                    VStack(alignment: .leading, spacing: 8) {
                        ProgressView(value: Double(session.installProgress), total: 100)
                        HStack {
                            Text("进度 \(session.installProgress)%")
                            Spacer()
                            if session.installRunning {
                                Button("取消") { session.cancelInstall() }
                                    .foregroundColor(.red)
                            }
                        }
                        .font(.footnote)
                    }
                }

                if !session.installMessage.isEmpty {
                    HStack(alignment: .top) {
                        Image(systemName: session.installSuccess ? "checkmark.circle.fill" : (session.installRunning ? "hourglass" : "xmark.octagon.fill"))
                            .foregroundColor(session.installSuccess ? .green : (session.installRunning ? .orange : .red))
                        Text(session.installMessage)
                            .font(.footnote)
                    }
                }
            }

            Section(header: Text("说明")) {
                Text("• 适用于 Android 11+ 无线调试（TLS）端口；老端口 5555 也可直连。\n• APK 权限来自 AndroidManifest 解析；包名解析失败时安装会中止。\n• 若提示「所有跳板进程都失败」，可稍后重试，或先打开任意车机自带应用增加可调试进程。")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }
        }
        .navigationTitle("安装")
        .fileImporter(isPresented: $showPicker,
                      allowedContentTypes: [UTType(filenameExtension: "apk") ?? .data],
                      allowsMultipleSelection: false) { result in
            switch result {
            case .success(let urls):
                if let url = urls.first { session.installApk(from: url) }
            case .failure(let err):
                session.log("选择文件失败: \(err.localizedDescription)")
            }
        }
    }
}

// MARK: - Shell
struct ShellView: View {
    @EnvironmentObject var session: CarSession
    @State private var command = ""

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                TextField("输入 shell 命令，例如 getprop ro.product.model", text: $command)
                    .textFieldStyle(.roundedBorder)
                    .disableAutocorrection(true)
                    .autocapitalization(.none)
                    .onSubmit { run() }
                Button(action: run) {
                    if session.shellRunning {
                        ProgressView()
                    } else {
                        Text("执行")
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!session.connected || session.shellRunning)
            }
            .padding()

            HStack(spacing: 8) {
                ForEach(["getprop ro.product.model", "wm size", "dumpsys package com.android.settings | grep versionName", "ps -A | head -20"], id: \.self) { c in
                    Button(c) {
                        command = c
                        run()
                    }
                    .font(.caption2)
                    .buttonStyle(.bordered)
                    .lineLimit(1)
                }
            }
            .padding(.horizontal, 8)

            ScrollView {
                Text(session.shellOutput.isEmpty ? (session.connected ? "输入命令后点执行" : "未连接车机") : session.shellOutput)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
                    .textSelection(.enabled)
            }
            .background(Color(UIColor.secondarySystemBackground))
        }
        .navigationTitle("Shell")
        .toolbar {
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button("完成") { hideKeyboard() }
            }
        }
    }

    private func run() {
        hideKeyboard()
        session.runShell(command)
    }
}

// MARK: - Apps
struct AppsView: View {
    @EnvironmentObject var session: CarSession
    @State private var includeSystem = false
    @State private var pendingUninstall: AppEntry?
    @State private var search = ""

    private var filtered: [AppEntry] {
        if search.trimmingCharacters(in: .whitespaces).isEmpty { return session.apps }
        return session.apps.filter { $0.package.lowercased().contains(search.lowercased()) }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Toggle("含系统应用", isOn: $includeSystem)
                    .onChange(of: includeSystem) { v in
                        if session.connected { session.loadApps(includeSystem: v) }
                    }
                Spacer()
                Button(action: { session.loadApps(includeSystem: includeSystem) }) {
                    Image(systemName: "arrow.clockwise")
                }
                .disabled(!session.connected || session.appsLoading)
            }
            .padding(.horizontal)
            .padding(.top, 8)

            HStack {
                Image(systemName: "magnifyingglass").foregroundColor(.secondary)
                TextField("搜索包名", text: $search)
                    .disableAutocorrection(true)
                    .autocapitalization(.none)
            }
            .padding(8)
            .background(Color(UIColor.secondarySystemBackground))
            .cornerRadius(8)
            .padding(.horizontal)
            .padding(.bottom, 6)

            Text("共 \(filtered.count) 个应用" + (session.appsLoading ? " · 加载中…" : ""))
                .font(.caption)
                .foregroundColor(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal)

            List {
                ForEach(filtered) { app in
                    VStack(alignment: .leading, spacing: 6) {
                        Text(app.package)
                            .font(.system(.footnote, design: .monospaced))
                            .lineLimit(2)
                        HStack(spacing: 8) {
                            Button("强停") { session.forceStopApp(app.package) }
                                .font(.caption)
                                .buttonStyle(.bordered)
                            Button("卸载") { pendingUninstall = app }
                                .font(.caption)
                                .buttonStyle(.bordered)
                                .tint(.red)
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
            .listStyle(.plain)
        }
        .navigationTitle("应用")
        .alert(item: $pendingUninstall) { app in
            Alert(title: Text("卸载 \(app.package)？"),
                  primaryButton: .destructive(Text("卸载")) { session.uninstallApp(app.package) },
                  secondaryButton: .cancel())
        }
        .toolbar {
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button("完成") { hideKeyboard() }
            }
        }
    }
}

// MARK: - Files
struct FilesView: View {
    @EnvironmentObject var session: CarSession
    @State private var pathInput = "/sdcard/Download"
    @State private var showPushPicker = false

    var body: some View {
        Form {
            Section(header: Text("车机目录")) {
                HStack {
                    TextField("路径", text: $pathInput)
                        .disableAutocorrection(true)
                        .autocapitalization(.none)
                    Button("打开") {
                        hideKeyboard()
                        session.listDir(pathInput)
                    }
                    .buttonStyle(.bordered)
                }
                HStack {
                    Button("上一级") {
                        let p = session.currentDir
                        var parts = p.split(separator: "/").map(String.init)
                        if !parts.isEmpty {
                            parts.removeLast()
                            let up = "/" + parts.joined(separator: "/")
                            pathInput = up
                            session.listDir(up)
                        }
                    }
                    .buttonStyle(.bordered)
                    Spacer()
                    Button("刷新") { session.listDir(session.currentDir) }
                        .buttonStyle(.bordered)
                    Spacer()
                    Button("截屏") { session.takeScreenshot() }
                        .buttonStyle(.bordered)
                }
                Button(action: { showPushPicker = true }) {
                    HStack {
                        Image(systemName: "arrow.up.doc")
                        Text("推送文件到当前目录")
                    }
                }
                .disabled(!session.connected)
            }

            if !session.fileStatus.isEmpty {
                Section {
                    Text(session.fileStatus)
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }

            if !session.lastScreenshotPath.isEmpty, let img = UIImage(contentsOfFile: session.lastScreenshotPath) {
                Section(header: Text("最新截屏")) {
                    Image(uiImage: img)
                        .resizable()
                        .scaledToFit()
                        .frame(maxHeight: 260)
                }
            }

            Section(header: Text("\(session.currentDir)  (\(session.files.count))" + (session.filesLoading ? " · 加载中" : ""))) {
                if session.files.isEmpty {
                    Text(session.connected ? "空目录或未加载" : "请先连接车机")
                        .foregroundColor(.secondary)
                }
                ForEach(session.files) { f in
                    Button(action: {
                        if f.isDir {
                            pathInput = f.path
                            session.listDir(f.path)
                        } else {
                            session.pullFile(f)
                        }
                    }) {
                        HStack {
                            Image(systemName: f.isDir ? "folder.fill" : "doc")
                                .foregroundColor(f.isDir ? .yellow : .secondary)
                            Text(f.name)
                                .font(.footnote)
                                .lineLimit(1)
                            Spacer()
                            Text(f.isDir ? "目录" : formatSize(f.size))
                                .font(.caption2)
                                .foregroundColor(.secondary)
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .navigationTitle("文件")
        .onAppear {
            if session.connected && session.files.isEmpty { session.listDir(session.currentDir) }
            pathInput = session.currentDir
        }
        .fileImporter(isPresented: $showPushPicker, allowedContentTypes: [.item], allowsMultipleSelection: false) { result in
            if case .success(let urls) = result, let url = urls.first {
                session.pushFile(from: url)
            }
        }
    }
}

// MARK: - Logs
struct LogView: View {
    @EnvironmentObject var session: CarSession
    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("运行日志（\(session.logs.count)）")
                    .font(.footnote)
                    .foregroundColor(.secondary)
                Spacer()
                Button("清空") { session.logs.removeAll() }
                    .font(.footnote)
            }
            .padding(.horizontal)
            .padding(.vertical, 6)

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 4) {
                        ForEach(session.logs) { line in
                            HStack(alignment: .top, spacing: 6) {
                                Text(Self.timeFormatter.string(from: line.time))
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundColor(.secondary)
                                Text(line.text)
                                    .font(.system(.caption, design: .monospaced))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .textSelection(.enabled)
                            }
                            .id(line.id)
                        }
                    }
                    .padding(8)
                }
                .onChange(of: session.logs.count) { _ in
                    if let last = session.logs.last {
                        withAnimation { proxy.scrollTo(last.id, anchor: .bottom) }
                    }
                }
            }
            .background(Color(UIColor.secondarySystemBackground))
        }
        .navigationTitle("日志")
    }
}