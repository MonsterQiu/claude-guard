# Furci Desktop (`Go + MyGo`)

> 原名 Claude Guard，自 v1.4.6 起改名 Furci。
>
> **只是想用它？看[使用说明](docs/GUIDE.md)**（安装、设置、登录和常见问题，带截图）。下面是写给开发者的。

仅针对 **Claude（终端 `claude` CLI、桌面端 `Claude`、macOS `Claude Duet`、VS Code / Cursor / Windsurf 内置 Claude Code 插件及网页版 claude.ai）** 生效的一体化防直连泄漏与专属静态 IP 守护工具（`v1.6.9`），支持 **macOS (`arm64` / `amd64`)** 与 **Windows (`amd64`)**。
基于 `Go 1.27 + egoist/mygo` 原生 GPU 视图与系统托盘构建（`CGO_ENABLED=0`，无 WebView 进程；后台守护由系统网络事件驱动，不修改系统全局代理或路由，与本机代理工具零冲突）。

---

## 一、核心能力（v1.6.9）

1. **双通道零冲突架构 + 多节点池测速择优与同国容灾**
   - **专属静态 IP 模式**：支持粘贴 `gate.isp.example:10002:<账号>:<密码>` 等格式静态住宅/ISP 节点或 `cg1://` 加密激活码，由本地隔离回环中转（`127.0.0.1:17890+`）单独供给 Claude，不改系统代理、不开虚拟网卡。
   - **多节点池自动择优与主备故障切换**：支持导入多个候选静态 IP 或 `cg1://` 激活码，按 **70% IP 纯净度 + 30% 延迟** 并发测速评分，采用防关联粘性切换策略（当前节点健康时仅当候选节点高出 18 分以上才切换），并自动配对同国家合规节点作为备用容灾；只有 Claude 自己的网站连续 3 次连不上才切到备用节点，其他网站连不上不影响出口 IP。
   - **智能防冲突拨号**：本机运行 Clash / Shadowrocket / v2rayN 时可自动借道前置穿墙并从专属美/日纯净静态 IP 落地；借道连不上节点时（如 FlClash / Clash 当前线路到不了该节点）自动改走直连，5 分钟后再优先试借道；无本地代理时自动直连上游专线；亦支持直接复用本地代理端口（识别 HTTP / SOCKS5 / Mixed 协议与默认路由 TUN）。
2. **Claude 专属域名锁、凭证密文保护与 Ed25519 签名更新**
   - **Claude 域名白名单锁与非 Claude 网站智能分流**：Claude 全家桶始终锁死专属静态住宅 IP 且内核防直连沙盒不降级；在 Claude 里访问非 Claude 网站（`curl`、`npm`、`git`、MCP 等）时自动分流走本机代理，更快且不耗住宅流量；未开本地代理时按「只放行 Claude 域名」开关拦截或回落专属 IP，绝不裸连，并持久化统计今日流量、累计流量与拦截请求数。macOS 终端 Claude 内直接运行 `ssh` / `scp` / `sftp` / `git` SSH 时自动经本地网关隧道连通，无需改动 `~/.ssh/config`。
   - **`cg1://` 加密激活码与全量落盘密文**：支持 `AES-256-GCM` 加密的 `cg1://` 激活码（含主备与候选节点池）签发与导入；所有预置节点在 `config.json` 与 `preset.json` 中均以 `enc1:` 密文存储（`sealedSecret`），界面不回显真实上游主机与密码。
   - **到期提醒、远程订阅续期与签名自动更新**：专属 IP 模式下定时拉取远程订阅（续费仅更新到期日、不中断连接）；后台自动检查新版本，默认先显示更新内容，用户确认后下载，也可开启自动更新（`Ed25519` 双层签名 + `SHA-256` 校验，验证不通过一律拒绝），重启后生效，更新包可发布到 GitHub 公开仓库或 S3 / Cloudflare R2（见 `docs/UPDATES.md`）。
3. **多账号独立分身（Isolated Profiles）**
   - 支持创建多个互不干扰的 Claude 桌面端分身，每个分身拥有独立的本地用户数据目录、独立时区策略，并可单独绑定专属静态 IP 或 `cg1://` 激活码，启动前自动校验出口合规性。
4. **全链路防直连急停、终端秒级启动与 Windows 免弹窗内核守护**
   - **启动前红线拦截与运行中途急停**：未连通道或出口落入 **中国大陆 / 香港 / 澳门 / 俄罗斯** 等受限地区时直接拦截启动；运行中途断连或误切受限节点时毫秒级冻结桌面端发包（macOS `Seatbelt` + `SIGSTOP` / Windows 动态 `WFP` + `NtSuspendProcess`），崩溃重启亦能安全恢复；Windows 支持登录计划任务静默拉起 WFP 守护助手，免重复弹出 UAC 且保持 Claude 普通权限运行。
   - **每次新连接前先核对出口**：本地代理模式下，网关在 Claude 每次新连 `claude.ai` / `claude.com` / `anthropic.com` 前，先经同一代理问清该网站看到的出口（`/cdn-cgi/trace`，结果保留 3 秒），在受限地区即拒绝；代理软件按域名分流到不同节点时逐个判断。出口 IP 变化会提醒。
   - **内核级拦截的范围**：macOS 的 Seatbelt 沙盒只覆盖终端 `claude`，桌面端按启动参数走网关，但检查更新时只认系统代理（自检会如实显示）；Windows 的 WFP 规则覆盖终端、编辑器插件、桌面端和它的更新程序 `Update.exe`，MSIX 版的更新包由系统的 `svchost.exe` 下载，不在其内。每周用真正的 Claude 在 GitHub 的 Windows 和 macOS 上复查一遍（`.github/workflows/real-claude.yml`）。
   - **macOS 的 Claude Duet**：它没有代理设置，只认系统代理或虚拟网卡，进不了 Furci 的网关，所以只能看着它（「打开 Duet」会先核对这条路，不合规就不打开；想和 Claude 用同一个专属 IP，用「防护」页或托盘里的 Duet 网页版）：按 macOS 自己的规则读系统设置（PAC、HTTPS、SOCKS、忽略名单，只设 HTTP 不算；指向 Furci 网关也算；PAC 里的代理拒绝连接时，macOS 可能直连），再经同一条路问 claude.ai 它从哪里出去。会直连、在受限地区或 Claude 已急停时用 `SIGSTOP` 暂停，它自己的出口合规后才恢复；和 Claude 不是同一个 IP 时提醒。这是尽力而为：每 2 秒看一次，语音通话（自带 WebRTC）是否走代理没法保证。
   - **受保护的浏览器（登录 / 网页版、Duet 网页版）**：借用已安装的 Chrome / Edge / Brave / Vivaldi，以独立用户目录和窗口经网关打开 claude.ai、claude.ai/duet 或刚复制的 Claude 登录链接；终端 `claude` 的登录页通过 `$BROWSER` 自动在这里打开（macOS 上由沙盒外的网关代开：沙盒里的程序打开应用时，启动参数会被系统丢掉）；关闭 WebRTC 直连、QUIC、DoH 与扩展，跳过被管理策略指定了代理的浏览器，`localhost` 回调保持直连。
   - **终端 `claude` 快速启动 + 五合一体检**：复用 60 秒内合规出口缓存与 `40ms` 本地回环端口快探，网络或代理关闭时即刻失效重检；内置五项防漏与纯净度自检、自检历史记录及一键复制脱敏诊断单。

---

## 二、界面结构

控制面板采用「侧边导航 + 页面」结构，操作进度与结果以底部浮动提示显示，几秒后自动消失（`⌘1`–`⌘6` / `Ctrl+1`–`Ctrl+6` 切换页面，`⌘R` 刷新，快捷键在导航项的悬停提示里；托盘菜单可直接打开 Claude、网页版、Duet（桌面版与网页版）和分身；有新版本时，点右上角或托盘的「更新到 vX」查看说明、发布时间和安装包大小。可以下载、明天再看或跳过此版本。下载时可查看进度和速度、转到后台或取消，失败后可直接重试。验证完成后自行选择重启时间）：

| 页面 | 内容 |
| --- | --- |
| 概览 (`⌘1`) | 打开 Claude、「登录 / 网页版」、「打开 Duet」、防护状态与总开关、连接通道 / 出口 / 运行时区 / 终端与插件、流量与到期、最近活动 |
| 网络 (`⌘2`) | 本地代理 / 专属静态 IP 切换、`cg1://` 激活码、候选节点池测速择优（高级设置）、只放行 Claude 域名、订阅更新、出口与虚拟网卡、虚拟时区与英文环境 |
| 分身 (`⌘3`) | 多账号独立 Claude 桌面端分身列表、新建 / 编辑 / 删除（删除前确认）、一键启动 |
| 防护 (`⌘4`) | 防护总开关、急停守护与开机自启、Windows 管理员启用 WFP 内核拦截与开机免弹窗计划任务、终端 claude 快速启动与编辑器插件、桌面端直接打开接管、受保护的浏览器（登录 / 网页版）、Claude Duet（桌面版与网页版） |
| 诊断 (`⌘5`) | 五项自检清单（通过项只显示结论，异常项附原因）、自检历史（最近 7 次的通过项、延迟与纯净度）、复制脱敏诊断单、事件日志（界面操作与后台守护的记录，可筛选、导出） |
| 系统 (`⌘6`) | 软件更新（当前版本与最近一次检查结果、检查更新、自动更新开关、离线更新日志，开发版另有更新源地址）、使用说明、关于、受限地区清单、还原卸载与退出 |

界面中文使用系统自带的界面字体（macOS 苹方 PingFang SC、Windows 微软雅黑 Microsoft YaHei UI），与主流软件一致、不占安装包体积；英文、数字与西文标点使用内置的圆体 **Guard Rounded**（有爱圆体 CN 的西文子集，三档字重合计约 75 KB，SIL OFL 1.1，许可见 `internal/ui/fonts/OFL.txt`），端口、IP 与时间为等宽数字。字体仅在打开控制面板时注册，终端 `claude` 包装器不受影响；重新生成见 `scripts/build-ui-font.py`（需 `pip install fonttools`）。

---

## 三、开发、双端打包与预置节点分发命令

```zsh
cd claude-guard   # 仓库根目录

# 1. 运行全量测试
go test ./...

# 2. 构建标准双端安装包（输出 macOS .dmg + .zip 与 Windows .zip）
./scripts/package.sh
# 产物：
#   dist/Furci-macOS-Universal.dmg
#   dist/Furci-macOS-Universal.zip
#   dist/Furci-Windows-x64.zip

# 3. 预置静态 IP 打包分发（同时生成 .dmg / .zip 安装包并输出配套 cg1:// 激活码）
chmod +x ./scripts/bundle-ip.sh
./scripts/bundle-ip.sh "gate.isp.example:10002:<账号>:<密码>" \
  --backup-proxy "198.51.100.10:10002:<账号>:<密码>" \
  --label "美西原生ISP" \
  --expires 2026-12-31 \
  --sub-url "https://sub.isp.example/api/v1/token"
# 产物位于 dist/bundle/Furci-macOS-Universal.dmg、Furci-macOS-Universal.zip、Furci-Windows-x64.zip

# 4. 单独签发或导入 cg1:// 加密激活码（支持 --pool-proxy 打包多节点池）
./dist/Furci.app/Contents/MacOS/Furci gen-token \
  --proxy "gate.isp.example:10002:<账号>:<密码>" \
  --pool-proxy "198.51.100.10:10002:<账号>:<密码>" \
  --label "美西原生ISP" \
  --expires 2026-12-31
./dist/Furci.app/Contents/MacOS/Furci import-token "cg1://..."

# 5. 自动更新：生成 Ed25519 更新密钥（一次性）；之后把版本号改动合并到 main，CI 通过后自动打 tag、构建、签名并发布
#    （改 mygo.json 与 internal/core/types.go 的版本号，更新内容写在 docs/releases/v<版本号>.md）
go run ./cmd/furci gen-update-key
git tag -a v1.6.9 -F docs/releases/v1.6.9.md && git push origin v1.6.9   # 也可手动打 tag 发版
# 本地构建时内置更新源：UPDATE_MANIFEST_URL=... UPDATE_PUBLIC_KEY=... ./scripts/package.sh
# 完整步骤（发布位置、仓库变量与密钥、老版本过渡）见 docs/UPDATES.md
# 让系统第一次打开时不再拦的正式签名：见 docs/SIGNING.md
```
