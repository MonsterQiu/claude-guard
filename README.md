# Claude Guard Desktop (`Go + MyGo`)

仅针对 **Claude（终端 `claude` CLI、桌面端 `Claude` 及 VS Code / Cursor / Windsurf 内置 Claude Code 插件）** 生效的一体化防直连泄漏与专属静态 IP 守护工具，支持 **macOS (`arm64` / `amd64`)** 与 **Windows (`amd64`)**。  
基于 `Go 1.27 + egoist/mygo` 原生 GPU 视图与系统托盘构建（`CGO_ENABLED=0`，无 WebView 进程；后台守护靠系统网络事件驱动，绝不修改系统全局代理或路由，与本地梯子零冲突）。

---

## 一、核心能力

1. **双通道零冲突架构（复用本地代理 / 内置专属静态 IP）**
   - **专属静态 IP 模式**：支持一键粘贴 `host:port:账号:密码`、`socks5://`、`http(s)://` 等任意格式静态住宅/ISP 代理，由内置本地隔离回环中转（`127.0.0.1:17890+`）单独供给 Claude，不改系统代理、不开虚拟网卡，不影响电脑其他软件。
   - **智能防冲突拨号**：检测到本机开有小火箭 / Clash / v2rayN 时自动借道前置穿墙（哪怕本地梯子正挂着香港节点，Claude 依然从专属美/日纯净 IP 落地出网）；本机无任何代理软件时自动无缝直连中转专线 IP。
   - **复用本地代理模式**：并发探测本地代理端口（支持识别 HTTP / SOCKS5 / Mixed 协议）与默认路由 TUN 状态。
2. **全链路防直连与误切节点急停**
   - **启动前红线拦截**：未连通道或节点落入 **中国大陆 / 香港 / 澳门 / 俄罗斯** 等受限地区时直接拦截启动。
   - **运行中途急停与自动恢复**：代理断开或中途误切到香港等受限节点时，毫秒级冻结桌面端发包（macOS `Seatbelt` + `SIGSTOP` / Windows 动态 `WFP` + `NtSuspendProcess`），切回合规出口自动解冻。
   - **桌面端裸开自动接管 + 编辑器插件同步保护**：从 Dock/桌面直接裸开 `Claude` 时自动重启注入防漏锁；自动同步保护 VS Code / Cursor / Windsurf 的 `claudeCode.claudeProcessWrapper`。
3. **进程级虚拟时区与环境对齐 + 诚实三态四合一体检**
   - 支持 **自动跟随节点城市时区**、手动指定固定时区或保持系统默认，并支持 `en_US.UTF-8` 进程语言变量对齐（不影响中文对话）。
   - 诊断页内置三态（`PASS` / `UNVERIFIED` / `FAIL`）防漏演练：**IPv4 裸连内核拒绝验证 + IPv6 旁路阻断验证 + ISP 住宅/机房识别 + `claude.ai` 分流一致性校验**。

---

## 二、界面结构

控制面板采用「侧边导航 + 页面 + 底部状态栏」结构（`⌘1`–`⌘5` / `Ctrl+1`–`Ctrl+5` 切换页面，`⌘R` 刷新）：

| 分组 | 页面 | 内容 |
| --- | --- | --- |
| MONITOR | 概览 | 防护状态与总开关、连接通道 / 出口 / 网卡与时区 / 终端与插件指标、最近活动 |
| MONITOR | 网络 | 本地代理 / 专属静态 IP 通道切换与弹窗配置、出口 ASN 属性 / 延迟、进程虚拟时区与英文指纹 |
| DEFENSE | 防护 | 防护引擎与开机自启、终端 CLI 与编辑器插件绑定、桌面端裸开接管、防护机制说明 |
| DEFENSE | 诊断 | 终端风格的四合一三态防漏自检输出、持久化事件日志 |
| SYSTEM | 系统 | 版本 / 平台 / 配置目录 / 生效时区、受限地区清单、还原卸载与退出 |

---

## 三、开发、双端打包与「带专属 IP 发货」命令

```zsh
cd /Users/camus/projects/claude-guard-desktop

# 1. 运行全量测试
go test ./...

# 2. 构建标准双端安装包（输出至 dist/ClaudeGuard-macOS-Universal.zip 与 ClaudeGuard-Windows-x64.zip）
./scripts/package.sh

# 3. 预置静态 IP 打包分发（买家解压双击即自动开启保护并连入该 IP，密码界面全程掩码隐藏）
chmod +x ./scripts/bundle-ip.sh
./scripts/bundle-ip.sh "gate.isp.example:10002:<账号>:<密码>" --label "美西原生ISP"
# 产物位于 dist/bundle/ClaudeGuard-macOS-Universal.zip 与 dist/bundle/ClaudeGuard-Windows-x64.zip
```
