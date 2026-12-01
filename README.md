# Claude Guard Desktop (`Go + MyGo`)

仅针对 **Claude（终端 `claude` CLI、桌面端 `Claude` 及 VS Code / Cursor / Windsurf 内置 Claude Code 插件）** 生效的一体化防直连泄漏与专属静态 IP 守护工具（`v1.3.0`），支持 **macOS (`arm64` / `amd64`)** 与 **Windows (`amd64`)**。  
基于 `Go 1.27 + egoist/mygo` 原生 GPU 视图与系统托盘构建（`CGO_ENABLED=0`，无 WebView 进程；后台守护由系统网络事件驱动，不修改系统全局代理或路由，与本机代理工具零冲突）。

---

## 一、核心能力（v1.3.0）

1. **双通道零冲突架构 + 主备静态 IP 自动容灾**
   - **专属静态 IP 模式**：支持粘贴 `gate.isp.example:10002:<账号>:<密码>` 等格式静态住宅/ISP 节点或 `cg1://` 加密激活码，由本地隔离回环中转（`127.0.0.1:17890+`）单独供给 Claude，不改系统代理、不开虚拟网卡。
   - **主备节点自动故障切换（Failover）**：支持同时配置主用与备用静态 IP，主节点异常时自动无缝切至备用节点，主节点恢复后自动回切。
   - **智能防冲突拨号**：本机运行 Clash / Shadowrocket / v2rayN 时可自动借道前置穿墙并从专属美/日纯净静态 IP 落地；无本地代理时自动直连上游专线；亦支持直接复用本地代理端口（识别 HTTP / SOCKS5 / Mixed 协议与默认路由 TUN）。
2. **Claude 专属域名锁与流量计量 + 凭证加密保护**
   - **Claude 域名白名单锁（防跑流量）**：启用后本地中转仅放行 `claude.ai`、`anthropic.com`、登录鉴权与连通探测等 Claude 生态必需域名，拦截无关流量，并持久化统计今日流量、累计流量与拦截请求数。
   - **`cg1://` 加密激活码与落盘密文保护**：支持 `AES-256-GCM` 加密的 `cg1://` 激活码签发与导入；预置节点凭证在本地配置文件中以 `enc1:` 密文存储（`sealedSecret`），界面不回显真实上游主机与密码。
   - **到期提醒与远程订阅自动续期**：支持配置到期日期（`YYYY-MM-DD`）与 HTTPS 远程订阅地址。专属 IP 模式下每天自动拉取一次订阅（临期或已到期时每 3 小时一次），续费只更新到期日、不中断 Claude 正在使用的连接，换了节点才重启中转；到期前 3 天起每天一次系统通知提醒续费。也可在「网络」页手动更新。
3. **多账号独立分身（Isolated Profiles）**
   - 支持创建多个互不干扰的 Claude 桌面端分身，每个分身拥有独立的本地用户数据目录、独立时区策略，并可单独绑定专属静态 IP 或 `cg1://` 激活码，启动前自动校验出口合规性。
4. **全链路防直连急停 + 五合一纯净度自检与脱敏诊断单**
   - **启动前红线拦截与运行中途急停**：未连通道或出口落入 **中国大陆 / 香港 / 澳门 / 俄罗斯** 等受限地区时直接拦截启动；运行中途断连或误切受限节点时毫秒级冻结桌面端发包（macOS `Seatbelt` + `SIGSTOP` / Windows 动态 `WFP` + `NtSuspendProcess`），恢复合规后自动解冻；同步接管 Dock 裸开与编辑器插件包装器。
   - **虚拟时区对齐 + 五合一体检**：支持自动跟随出口城市时区与 `en_US.UTF-8` 进程语言对齐；内置 `[1/5]` IPv4 裸连阻断、`[2/5]` IPv6 旁路阻断、`[3/5]` 代理出口核验、`[4/5]` `claude.ai` 分流一致性及 `[5/5]` **IP 纯净度与原生/广播住宅评级**（0–100 分与抖动评估），支持一键复制不含真实 IP 与密钥的**脱敏诊断单**。

---

## 二、界面结构

控制面板采用「侧边导航 + 页面」结构，操作进度与结果以底部浮动提示显示，几秒后自动消失（`⌘1`–`⌘6` / `Ctrl+1`–`Ctrl+6` 切换页面，`⌘R` 刷新，快捷键在导航项的悬停提示里）：

| 页面 | 内容 |
| --- | --- |
| 概览 (`⌘1`) | 防护状态与总开关、连接通道 / 出口 / 运行时区 / 终端与插件、流量与到期、最近活动 |
| 网络 (`⌘2`) | 本地代理 / 专属静态 IP 切换、`cg1://` 激活码与主备节点（高级设置）、只放行 Claude 域名、订阅更新、出口与虚拟网卡、虚拟时区与英文环境 |
| 分身 (`⌘3`) | 多账号独立 Claude 桌面端分身列表、新建 / 编辑 / 删除（删除前确认）、一键启动 |
| 防护 (`⌘4`) | 防护总开关、急停守护与开机自启、Windows 普通用户一键以管理员身份启用内核级拦截、终端 claude 与编辑器插件、桌面端直接打开接管 |
| 诊断 (`⌘5`) | 五项自检清单（通过项只显示结论，异常项附原因）、自检历史（最近 7 次的通过项、延迟与纯净度）、复制脱敏诊断单、事件日志 |
| 系统 (`⌘6`) | 版本 / 平台 / 配置目录、受限地区清单、还原卸载与退出 |

界面中文使用系统自带的界面字体（macOS 苹方 PingFang SC、Windows 微软雅黑 Microsoft YaHei UI），与主流软件一致、不占安装包体积；英文、数字与西文标点使用内置的圆体 **Guard Rounded**（有爱圆体 CN 的西文子集，三档字重合计约 75 KB，SIL OFL 1.1，许可见 `internal/ui/fonts/OFL.txt`），端口、IP 与时间为等宽数字。字体仅在打开控制面板时注册，终端 `claude` 包装器不受影响；重新生成见 `scripts/build-ui-font.py`（需 `pip install fonttools`）。

---

## 三、开发、双端打包与预置节点分发命令

```zsh
cd /Users/camus/projects/claude-guard-desktop

# 1. 运行全量测试
go test ./...

# 2. 构建标准双端安装包（输出 macOS .dmg + .zip 与 Windows .zip）
./scripts/package.sh
# 产物：
#   dist/ClaudeGuard-macOS-Universal.dmg
#   dist/ClaudeGuard-macOS-Universal.zip
#   dist/ClaudeGuard-Windows-x64.zip

# 3. 预置静态 IP 打包分发（同时生成 .dmg / .zip 安装包并输出配套 cg1:// 激活码）
chmod +x ./scripts/bundle-ip.sh
./scripts/bundle-ip.sh "gate.isp.example:10002:<账号>:<密码>" \
  --backup-proxy "198.51.100.10:10002:<账号>:<密码>" \
  --label "美西原生ISP" \
  --expires 2026-12-31 \
  --sub-url "https://sub.isp.example/api/v1/token"
# 产物位于 dist/bundle/ClaudeGuard-macOS-Universal.dmg、ClaudeGuard-macOS-Universal.zip、ClaudeGuard-Windows-x64.zip

# 4. 单独签发或导入 cg1:// 加密激活码
./dist/claude-guard-darwin-arm64 gen-token \
  --proxy "gate.isp.example:10002:<账号>:<密码>" \
  --label "美西原生ISP" \
  --expires 2026-12-31
./dist/claude-guard-darwin-arm64 import-token "cg1://..."
```
