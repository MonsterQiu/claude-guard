# Claude Guard Desktop (`Go + MyGo`)

支持 **macOS (`arm64` / `amd64`)** 与 **Windows (`amd64`)** 的轻量级 **Claude / Claude Code 防直连泄漏桌面软件**。  
基于 `Go 1.27 + egoist/mygo` 原生 GPU 视图与系统托盘构建（`CGO_ENABLED=0`，无 WebView 进程，低内存；后台守护靠系统网络事件驱动，不轮询启动子进程）。

---

## 一、分发给小伙伴怎么用？

- **macOS 版**：打开 `dist/Claude Guard.app`（首次打开若提示未知开发者，右键 `.app` 选「打开」即可）。顶部菜单栏会出现盾牌图标，同时弹出控制面板，打开 **「防直连保护」** 开关即可。
- **Windows 版**：双击运行 `dist/ClaudeGuard-windows-amd64.exe`，右下角系统托盘会出现盾牌图标并打开控制面板（普通用户双击即用；若右键「以管理员身份运行」还会自动额外激活 Windows WFP 动态内核级防火墙规则，退出或关机自动清理）。

---

## 二、核心防护机制

1. **启动前地域与断梯预检**：开启保护后，未开代理软件或代理节点落在 **中国大陆 / 香港 / 澳门 / 俄罗斯** 等受限区时，直接阻止启动终端 `claude` 与桌面端 `Claude`，防止首包直连暴露。
2. **运行中途关梯防漏**：
   - **macOS**：终端 `claude` 由 `/usr/bin/sandbox-exec` (Seatbelt) 内核级锁死本地代理端口（关梯子 1ms 内阻断一切非代理公网连接，含 Sentry/Datadog）；桌面端 `Claude.app` 由 `/sbin/route -n monitor` 事件监听守护，断梯瞬间 `SIGSTOP` 冻结防重连发包，恢复后自动唤醒。
   - **Windows**：自动配置 `claude.cmd` 垫片与桌面端 Chromium 硬锁代理参数，断网瞬间通过 `NtSuspendProcess` 挂起桌面端防重连；管理员权限下自动追加 `FWPM_SESSION_FLAG_DYNAMIC` 动态 WFP 内核规则（仅放行 `127.0.0.0/8` 与 `198.18.0.0/15`）。
3. **随时开关与无痕还原**：面板开关切回关闭即刻恢复所有已开终端直通；底部「还原并卸载」一键清除垫片与本地配置。

---

## 三、界面结构

控制面板采用「侧边导航 + 页面 + 底部状态栏」结构（`⌘1`–`⌘5` / `Ctrl+1`–`Ctrl+5` 切换页面，`⌘R` 刷新）：

| 分组 | 页面 | 内容 |
| --- | --- | --- |
| MONITOR | 概览 | 防护状态与总开关、代理 / 出口 / 虚拟网卡 / 终端 CLI 指标、最近活动 |
| MONITOR | 网络 | 代理端口识别方式与手动端口、出口 IP / 地区策略 / 延迟、TUN 网卡 |
| DEFENSE | 防护 | 防护引擎与急停守护、终端 CLI 与桌面端接管状态、防护机制说明 |
| DEFENSE | 诊断 | 终端风格的防漏自检输出、完整事件日志 |
| SYSTEM | 系统 | 版本 / 平台 / 配置目录、受限地区清单、还原卸载与退出 |

`go run ./cmd/claude-guard --render-preview <目录>` 可离线渲染各页面的浅色 / 深色预览图。

---

## 四、开发与双端打包命令

```zsh
cd /Users/camus/projects/claude-guard-desktop

# 运行单元测试
go test ./...

# 构建 macOS 原生二进制与应用包
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/claude-guard-darwin-arm64 ./cmd/claude-guard

# 在 Mac 上直接交叉编译 Windows 64 位无黑框 GUI 程序 (.exe)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o dist/ClaudeGuard-windows-amd64.exe ./cmd/claude-guard
```
