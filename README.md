# EchoBrowser

**EchoBrowser** 是一款面向 **macOS、Windows、iOS、Android** 四端构建的轻量级校园内网浏览器，直接将 [`smelly-connect`](https://github.com/sunnysab/smelly-connect) 以进程内 Rust 库（`rlib`）形式内置集成，固定接入上海应用技术大学内网网关 **`https://vpn1.sit.edu.cn`**，无需安装任何第三方 VPN 客户端、虚拟网卡驱动或系统代理插件，打开即用。

---

## 核心特性

1. **进程内内置 `smelly-connect`（零外部依赖 / 零虚拟网卡）**
   - 直接将 `smelly-connect` 与 `smelly-tls` 编译进 `echo-core`，在进程内通过 `smelly_connect::Session` 与用户态 `smoltcp` 协议栈转发校内 TCP 流量。
   - **绝不修改操作系统全局代理或 TUN 路由表**，仅对 EchoBrowser 内部标签页 WebView 生效。
2. **启动引导配置与可选「记住账号密码」**
   - 服务端地址固定为 `https://vpn1.sit.edu.cn`（不可篡改，避免误配或钓鱼风险）。
   - 首次启动自动弹出校内认证面板，支持学号/工号与密码登录、图形验证码（CAPTCHA）弹窗交互，以及 **「记住账号密码」**（AES-256-GCM 本地加密持久化）与自动登录。
3. **全生命周期断线自动重连**
   - 内置 `EchoVpnManager` 连接守护协程：一旦检测到隧道断开、心跳超时或网络切换，自动采用指数退避（`1s -> 2s -> 4s -> ... -> 30s`）后台无感重连并热替换 `Session`，直到用户关闭 EchoBrowser。
4. **智能校内分流（Smart Split Routing）**
   - 本地回环持久监听 HTTP/CONNECT（`127.0.0.1:<http_port>`）与 SOCKS5（`127.0.0.1:<socks5_port>`）。
   - 默认启用 **「智能分流（仅校内走 VPN）」**：根据网关下发的路由表及 `*.sit.edu.cn` / 校内网段自动走 VPN 隧道，外网流量直连；同时支持一键切换「全局 VPN」或「全部直连」。
5. **四端原生 WebView 应用内代理隔离（iOS 严格使用 WebKit 官方 `ProxyConfiguration`）**

| 平台 | 最低版本 | 应用内 WebView 代理实现机制 | 系统扩展 / 全局代理 |
| :--- | :--- | :--- | :--- |
| **macOS** | macOS 14.0+ | `WKWebsiteDataStore.proxyConfigurations`（`nw_proxy_config_create_socksv5` -> 本地回环 SOCKS5） | 零系统扩展、零系统代理修改 |
| **Windows** | Windows 10/11 | Edge WebView2 `CoreWebView2EnvironmentOptions`（`--proxy-server=http://127.0.0.1:<port>`） | 零虚拟网卡、零系统代理修改 |
| **iOS** | **iOS 17.0+** | **Apple WebKit 官方 `WKWebsiteDataStore.proxyConfigurations` + `Network.ProxyConfiguration(socksv5Proxy:)`** | **严格零系统 VPN Profile 扩展** |
| **Android** | Android 7.0+ (API 24+) | `androidx.webkit.ProxyController` (`ProxyConfig` -> 本地回环 HTTP/CONNECT) + 原生多标签 `WebView` 容器 | 零 `VpnService` 权限要求 |

---

## 目录与工作区架构

```text
EchoBrowser/
├── Cargo.toml                           # Rust Workspace 根配置
├── package.json                         # Vite + TypeScript 浏览器 Chrome UI 与 Vitest 测试
├── index.html                           # 浏览器顶栏、标签栏、登录引导与起始页挂载入口
├── src/                                 # 浏览器前端 UI (多标签、地址栏、登录/验证码弹窗、书签、下载、设置)
│   ├── app.ts
│   ├── ipc.ts
│   ├── styles.css
│   ├── types.ts
│   └── app.test.ts
├── src-tauri/                           # Tauri 2 跨平台宿主与多标签窗口调度器
│   ├── tauri.conf.json
│   ├── capabilities/default.json        # 最小权限隔离：仅授权 Chrome UI WebView 访问 Tauri IPC
│   └── src/
│       ├── lib.rs                       # IPC 命令、VPN 状态事件流与退出清理钩子
│       └── tabs.rs                      # 桌面端独立子 WebView 与移动端原生标签容器桥接
├── crates/
│   ├── smelly-tls/                      # EasyConnect 兼容 TLS 握手机制
│   ├── smelly-connect/                  # 进程内 EasyConnect 协议客户端与 smoltcp 虚拟网络栈
│   ├── echo-core/                       # 核心业务层
│   │   └── src/
│   │       ├── vpn.rs                   # vpn1.sit.edu.cn 认证、验证码桥接与断线自动重连守护
│   │       ├── proxy.rs                 # 持久本地回环 HTTP/CONNECT + SOCKS5 智能分流代理
│   │       ├── vault.rs                 # AES-256-GCM 凭据保险箱与偏好存储
│   │       └── browser.rs               # URL/搜索智能归一化与校园网常用导航书签
│   └── tauri-plugin-echo-proxy/         # 四端原生 WebView 代理与移动端多标签插件
│       ├── ios/                         # Swift Package (iOS 17+ WKWebsiteDataStore.proxyConfigurations)
│       └── android/                     # Kotlin Library (AndroidX WebKit ProxyController)
├── .github/workflows/ci-build.yml       # GitHub Actions 四端自动化测试与打包流水线
└── .gitea/workflows/ci-build.yml        # Gitea Actions 四端自动化测试与打包流水线
```

---

## 本地开发与构建指南

### 环境依赖

- **Rust**：Stable 工具链（1.85+）
- **Node.js**：20+ / 22+
- **桌面端**：
  - **macOS**：macOS 14.0+ 与 Xcode Command Line Tools
  - **Windows**：Windows 10/11、Visual Studio C++ Build Tools 与 WebView2 Runtime
- **移动端**：
  - **iOS**：Xcode 15+（iOS 17.0+ SDK，无需任何特殊 VPN Entitlement 即可真机签名运行）
  - **Android**：JDK 17、Android SDK (API 36) 与 Android NDK 27+

### 1. 安装依赖与运行单元测试

```bash
npm install
npm test
cargo test -p echo-core -p smelly-connect
```

### 2. 第一阶段：构建 macOS 与 Windows 桌面客户端

```bash
# 本地开发调试
npx tauri dev

# 构建 macOS Universal (.dmg / .app)
MACOSX_DEPLOYMENT_TARGET=14.0 npx tauri build --target universal-apple-darwin

# 构建 Windows x64 (.msi / .exe)
npx tauri build --target x86_64-pc-windows-msvc
```

### 3. 第二阶段：构建 iOS 与 Android 移动客户端

```bash
# iOS (iOS 17.0+, 纯 WebKit ProxyConfiguration)
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
IPHONEOS_DEPLOYMENT_TARGET=17.0 npx tauri ios init
IPHONEOS_DEPLOYMENT_TARGET=17.0 npx tauri ios build --no-sign --target aarch64

# Android (.apk / .aab)
rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android
npx tauri android init
npx tauri android build --apk --aab
```

---

## 开源致谢

- 内网连接协议核心基于 [`sunnysab/smelly-connect`](https://github.com/sunnysab/smelly-connect) 构建。
- 跨平台轻量原生宿主基于 [Tauri 2](https://v2.tauri.app/) 构建。
