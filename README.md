# Claude Guard Desktop (`Go + MyGo`)

支持 **macOS (`arm64` / `amd64`)** 与 **Windows (`amd64`)** 的轻量级 **Claude / Claude Code 防直连泄漏桌面软件**。  
基于 `Go 1.27 + egoist/mygo` 原生 GPU 视图与系统托盘构建（`CGO_ENABLED=0`，无 WebView 进程，低内存、待机零轮询耗电）。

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
3. **进程级虚拟时区对齐**：支持 **「自动跟随节点」**（默认根据当前代理出口城市自动匹配 IANA 时区，如美西节点注入 `America/Los_Angeles`、东京节点注入 `Asia/Tokyo`）、**手动指定固定时区**（美西 / 美东 / 东京 / 新加坡 / 台北 / 伦敦 / 法兰克福）或 **保持系统默认**，仅作用于 `claude` / `Claude` 子进程，不改动本机系统时钟与其余应用。
4. **随时开关与无痕还原**：面板开关切回关闭即刻恢复所有已开终端直通；底部「还原并卸载」一键清除垫片与本地配置。

---

## 三、开发与双端打包命令

```zsh
cd /Users/camus/projects/claude-guard-desktop

# 运行单元测试
go test ./...

# 构建 macOS 原生二进制与应用包
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/claude-guard-darwin-arm64 ./cmd/claude-guard

# 在 Mac 上直接交叉编译 Windows 64 位无黑框 GUI 程序 (.exe)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o dist/ClaudeGuard-windows-amd64.exe ./cmd/claude-guard
```
