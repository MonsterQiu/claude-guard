# 开发交接（给下一个会话）

新会话请先读完本文件。完整的历史对话可以用会话 ID `session_01Dt4yJXtL2SRY8eUSHA5JP6` 读取（`list_events` 工具）。

## 项目一句话

Furci：Go + mygo（自绘 GPU 界面，无 WebView）的 macOS / Windows 托盘应用，只对 Claude（终端 `claude`、桌面端、编辑器插件）生效的防直连与专属静态 IP 中转工具。同一个二进制也作为终端 `claude` 的包装器运行（`__shim` / `__wrap`），所以**不要在 `init()` 里做任何耗时工作**。

## 已完成

| 内容 | 位置 |
|---|---|
| 界面减负：去掉英文标签 / 面包屑 / 说明卡，诊断改清单，底部状态栏改浮动提示，页面动效，分身删除确认 | PR #1（已 squash 合并到 `main`） |
| 字体：中文用系统字体（苹方 / 微软雅黑），英文数字用内置圆体 Guard Rounded（约 75 KB，`internal/ui/fonts/`，`scripts/build-ui-font.py` 生成） | PR #1 |
| 常驻开销优化（Windows PowerShell / macOS ps 轮询、中转每连接探测代理、流量计量锁、relay.json 频繁写、密钥派生缓存） | PR #1，`docs/OPTIMIZATION.md` 第 18–24 项 |
| 可靠性：崩溃后遗留冻结的恢复、巡检改用 Cloudflare、多进程流量合并 | PR #2，`docs/OPTIMIZATION.md` 第 25–27 项 |
| 订阅自动续期（每天一次，临期每 3 小时）+ 到期前 3 天每日通知；续期不重启中转；修复中转启动竞态（第 28 项） | PR #2，`internal/platform/subscription.go` |
| Windows 普通用户一键启用 WFP 内核拦截：UAC 启动只挂规则的管理员助手进程，Guard 与 Claude 仍为普通权限（第 29 项，需真机验证） | PR #2，`internal/platform/elevate_windows.go` |
| 诊断页自检历史（最近 30 条存于 `~/.furci/selftests.jsonl`，显示 7 条） | PR #2 |
| macOS 真机崩溃恢复验证：子进程 `SIGSTOP` 急停后模拟崩溃重启（保护开/关双路径）自动安全解冻 | v1.4.0，`internal/platform/freeze_darwin_test.go` |
| 终端 `claude` 启动提速：复用 60 秒内合规出口缓存 + `40ms` 本地端口秒探，网络/配置变化即刻失效（第 30 项） | v1.4.0，`internal/core/fastcheck.go`、「防护」页 |
| Windows 登录计划任务免重复弹 UAC：注册 `FurciWFPHelper`（`__wfp-daemon`）静默挂载动态 WFP 规则（第 31 项） | v1.4.0，`internal/platform/wfp_task.go`、`elevate_windows.go`、「防护」页 |
| 客户端 Ed25519 签名自动更新：支持自有 HTTPS / S3 / R2 清单验签、SHA-256 校验与原子替换（第 32 项） | v1.4.0，`internal/core/updater.go`、`scripts/sign-release.sh`、「系统」页 |
| 多节点池按纯净度 / 延迟自动择优：并发探测评分、防风控粘性切换与同国备用节点配对（第 33 项） | v1.4.0，`internal/core/nodepool.go`、「网络」页与专属 IP 弹窗 |
| 用户端自动更新：后台检查（启动 2 分钟后、每 6 小时）、自动下载验证安装、「重启并更新」、更新后通知；无公钥拒绝安装；没有本地代理时经专属 IP 下载；发版时自动内置更新源、签名并发布到 GitHub 公开仓库或 S3 / R2（第 35 项） | `internal/platform/autoupdate.go`、`internal/core/updater.go`、`cmd/sign-release`、`.github/workflows/build.yml`、`docs/UPDATES.md` |
| v1.5.1 审查修复：切换线路即断开旧连接，只有 Claude 自己的网站连不上才换代理或节点；终端命令复用界面的网关，界面自动跟随配置（`followConfig`）；终端 / 编辑器会话登记（退出前提醒）；按 Cloudflare 机房代码判断时区；商业 IP 不再标成家庭住宅 | v1.5.2，`internal/core/relay.go`、`exit_timezone.go`、`purity.go`，`internal/platform/sessions.go`、`platform.go`，回归测试在两处的 `v152_*_test.go` |
| v1.5.1 审查修复（二）：内核拦截按包装脚本背后的真正程序挂载（npm / pnpm / yarn / scoop / bun、编辑器扩展自带的 `claude.exe`，含链接解析后的路径），旧 npm 脚本版在自检里如实说明；Windows 直接向系统读命令行，冻结不再等 PowerShell；托盘里的 Claude 能重新打开；Ctrl+C 交给 Claude 处理；尊重任务管理器里关掉的自启；60 秒出口缓存记下经过的本地代理（`ExitInfo.Via`）；证书指纹只认服务器自己的证书 | v1.5.3，`internal/platform/claude_target.go`、`claude_target_windows.go`、`guard_windows.go`、`internal/core/fastcheck.go`、`relay.go`，回归测试 `v153_*_test.go`（Windows 的会真的挂载 WFP 规则，需管理员权限，CI 有） |
| 每次新连接前先核对出口（`ExitJudge`，按 claude.ai / claude.com / anthropic.com 分别判断）、出口 IP 变化提醒；受保护的浏览器「登录 / 网页版」；托盘启动分身；事件日志筛选、导出并合并后台守护记录；给用户看的使用说明 `docs/GUIDE.md`（截图用 `scripts/dev/linux.sh guide` 重新生成） | v1.6.0，`internal/core/exit_guard.go`、`internal/platform/exit_watch.go`、`browser*.go`、`internal/ui/eventlog.go`；真浏览器测试 `browser_real_test.go` 只在 CI 的 macOS 和 Windows 上跑 |
| macOS Claude Duet（`Aibo`）：按 macOS 的规则判断它从哪里上网（`duet_route.go`，规则都在真 Mac 上试过，见测试里的表），单独的 `duetLoop` 决定暂停和恢复，**别处不要再冻结或解冻它**；更新重启时靠 `~/.furci/frozen-duet` 接管暂停 | v1.6.1 加入（没有发布安装包），v1.6.2 审查后重写。`internal/platform/duet.go`、`duet_route.go`、`duet_darwin.go`、`guard_darwin.go`，测试 `duet_*_test.go`、`v162_duet_test.go`；真 Mac 上的端到端测试 `realduet_darwin_test.go` 每周跑（`real-claude.yml`） |
| 「打开 Duet」：在受保护的浏览器里打开 claude.ai/duet（概览页头、「防护」页、托盘；有更新按钮时，页头的两个浏览器按钮只留图标，720 px 宽才放得下）；「诊断」页异常项的原因完整显示；「只放行 Claude 域名」放行 `claude.app` | v1.6.3，`internal/ui/panel.go`、`pages.go`，`internal/platform/browser.go`（`DuetWebURL`），测试 `internal/ui/v163_test.go`。登录之后的网页版没有真机试过；浏览器不许 UDP 绕过代理，语音通话可能接不通 |
| v1.6.4 全面审计修复：修复网关 `Degraded`/`Frozen`→`Settling`→`Healthy` 恢复后 `softBlocked` 永久锁死、代理端口监听但节点不可达时裸启桌面端漏保、Windows MSIX 内置 `claude.exe` 与 `ELECTRON_RUN_AS_NODE` 误杀循环、Duet 过期探针解冻与 2-hop 探测超时/HTTP CONNECT 状态码透传、受保护浏览器 Windows 8.3 短路径与 fail-closed 命令行核验、手动下载更新生命周期与双击防护、退出/更新弹窗冲突与 `720x520` 节点弹窗滚动折叠、JSONC 块注释与非 Furci 包装器保护、脱敏规则与 `furci test` 超时/标签修复 | v1.6.4，`internal/core/*`、`internal/platform/*`、`internal/ui/*`、`cmd/furci/main.go`，版本升至 `1.6.4`，发版说明 `docs/releases/v1.6.4.md` |
| 非 Claude 流量自动分流本机代理 + macOS 沙盒透明 SSH 桥接：Claude 全家桶锁死专属住宅 IP 且 Seatbelt 不降级；非 Claude 域名（curl/npm/git/MCP 等）有本机代理时自动分流省住宅流量，无本机代理时按「只放行 Claude 域名」拦截或回落专属 IP；macOS 沙盒内通过 `~/.furci/sandbox-bin/{ssh,scp,sftp}` 与 `__ssh-wrap` / `__proxy-connect` 经回环网关透明隧道连通 SSH/git SSH | v1.6.5，`internal/core/*`、`internal/platform/ssh_bridge.go`、`guard_darwin.go`、`cmd/furci/main.go`，版本升至 `1.6.5`，发版说明 `docs/releases/v1.6.5.md` |
| v1.6.6 全链路安全与防漏加固：补全 13 组 Claude 生态遥测/风控/更新域名并加固 NAT64/非规范 IPv4/Anthropic IP 识别；网关阻断回环/元数据/自回环 SSRF、加固 CONNECT/WebSocket/443 防明文降级并增加 `/furci/open-link` 本地随机令牌认证与 DNS 重绑定防护；远程订阅强制 HTTPS；更新器防符号链接穿越/版本与重定向/内置公钥覆写保护及 macOS 签名校验；macOS Seatbelt 禁止篡改 `~/.furci`、拦截 `nsurlsessiond` 与底层代理端口旁路，SSH 桥接加固参数校验与防 `-F` 注入；Windows `FurciWFPHelper` 隔离至管理员受保护 `C:\ProgramData\Furci`、修复 `%TEMP%` 竞态与内核对象抢注并按真实路径严格 fail-closed；受保护浏览器 Claude 登录链接 fail-closed、`$BROWSER` 仅放行 HTTP/HTTPS；IDE `settings.json` JSONC 改为 last-key-wins 去重与原子写入；CLI 环境变量签名与 `status --json` 脱敏；CI/发版流水线权限与钥匙串隔离加固 | v1.6.6，`internal/core/*`、`internal/platform/*`、`cmd/furci/main.go`、`scripts/*`、`.github/workflows/*`，版本升至 `1.6.6`，发版说明 `docs/releases/v1.6.6.md` |
| 「打开 Duet」装了桌面版就打开桌面版（`OpenClaudeDuet`：先核对出口，会直连、受限或问不到出口就不打开；已暂停的也不打开），网页版移到「防护」页和托盘；借道代理的退避期内，直连一卡住就同时试代理（`raceDirectPrimaryAuto`），线路恢复后几秒内连上；Windows：计划任务用的 `furci-wfp.exe` 不再因版本不同而退出（`wfpDaemonVersion`；**`wfp_desired.json` 的 `binaryVersion` 留空才能让已装的 v1.6.6–v1.6.8 助手继续工作**），不存在的 Claude 路径不再让整组 WFP 规则挂不上（`presentWFPPaths`、`wfpMount`、`RefreshKernelFirewallPaths`） | v1.6.9，`internal/platform/duet.go`、`wfp_task.go`、`elevate_windows.go`、`guard_windows.go`，`internal/core/relay.go`，测试 `v169_*_test.go`（Windows 的在 CI 上真的挂载 WFP 规则）。桌面版没有在装了 Duet 的真机上点过 |

## 原候选待办（已在 v1.4.0 全部落地）

1. ✅ **真机验证**：已完成 macOS 真实进程 `SIGSTOP` 冻结 → 模拟崩溃 → 重启自动恢复验证（`freeze_darwin_test.go`），以及订阅续期/换节点落盘 `enc1:` 密文核验。
2. ✅ **终端 `claude` 启动提速**：已实现 60 秒内合规出口缓存（`verified_exit.json`）+ `40ms` 本地回环端口存活快检，「防护」页可随时开关。
3. ✅ **Windows 开机自启时自动提权**：已支持注册当前用户登录触发的 `FurciWFPHelper` 计划任务（`__wfp-daemon`），单次 UAC 授权后跨重启免弹窗保持普通权限运行 Claude。
4. ✅ **自动更新**：已内置 Ed25519 清单与安装包双层签名校验（`gen-update-key` / `sign-release` / `./scripts/sign-release.sh`），支持私有 HTTPS / S3 / R2 源。
5. ✅ **多节点池按延迟 / 纯净度自动选择**：已实现 70% 纯净度 + 30% 延迟综合评分、18 分粘性防跳变阈值与同国家备用节点自动配对，所有预置候选节点均以 `enc1:` 密文落盘。

## 需要负责人做的

- **启用自动更新**（一次性，步骤见 `docs/UPDATES.md`）：本机生成签名密钥（`go run ./cmd/furci gen-update-key`），私钥存为仓库密钥 `UPDATE_PRIVATE_KEY`、公钥存为仓库变量 `UPDATE_PUBLIC_KEY`；选择发布位置（GitHub 公开仓库 `UPDATE_GITHUB_REPO` + `UPDATE_GITHUB_TOKEN`，或 S3 / R2）。之后把版本号改动（`mygo.json`、`internal/core/types.go`，更新内容写在 `docs/releases/v<版本号>.md`）合并到 main，CI 通过后自动打 tag 并发布更新；也可手动推送 `v*` tag。v1.4.2 及更早的用户需要手动更新一次。
- **给安装包签名**（可选，要注册苹果开发者账号、买 Windows 代码签名证书，步骤见 `docs/SIGNING.md`）：填好密钥后每次发版自动签名；没填时打包和以前完全一样。
- **真机验证第 35 项**：macOS 与 Windows 上「重启并更新」后以新版本重新打开。

## 开发环境要点

- 云端环境：用名为 **furci** 的环境（全网络，启动脚本自动 `go mod download`）。
- 应用不支持 Linux，但 `scripts/dev/linux.sh` 会临时替换一个平台层桩：
  - `scripts/dev/linux.sh check`：对着桩做类型检查（CI 也会跑；给平台层 `Adapter` 加方法时，要同步改 `scripts/dev/_linuxstub/stub_linux.go`）；
  - `scripts/dev/linux.sh test`：跑 core / platform / UI 测试；
  - `scripts/dev/linux.sh preview`：把各页面渲染成 PNG 到 `dist/preview/`，改界面后用它截图核对；
  - `scripts/dev/linux.sh guide`：重新生成使用说明里的截图（`docs/images/`，需要 ImageMagick）。改了概览或诊断页的样子要跑一次。
- 发布前检查（与 CI 相同）：`gofmt -l cmd internal` 为空；`darwin/arm64`、`darwin/amd64`、`windows/amd64` 下 `go vet ./...` 与 `go build ./cmd/furci`；`go test -race ./internal/core/...`。
- 平台相关行为（Seatbelt、WFP、急停冻结、系统通知）只能在真机验证，`docs/OPTIMIZATION.md` 每项都写了测试方法。

## 其他已知情况

- **GitGuardian 报警（11-29，8 个）**：人工核查 `2d3df45`、`d41a683`、`9a68195`、`b1ace34`，命中的都是测试数据和文档占位符（如 `buyer1/pw1`、`<账号>:<密码>`），当前代码已无真实服务商域名。需要负责人在 GitGuardian 中逐个确认并标记误报；若有真实凭证，先在服务商处轮换再清理历史。
- **`cg1://` 激活码与 `enc1:` 密文**的解密密钥由代码中的常量派生，拿到程序文件即可解出代理账号密码。这是客户端必须持有明文凭证的固有限制，缓解方式是每个买家独立子账号并限流。
- `fd4102b` 曾包含 4.7 MB 字体文件；PR #1 是 squash 合并，`main` 历史中没有它们。但分支 `claude/epic-einstein-elmnkz` 的历史里仍有这个提交，**以后从这个分支合并到 `main` 必须用 Squash and merge**。
