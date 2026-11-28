# 优化清单与修复记录

按优先级排列。状态：⏳ 待修复 · ✅ 已修复并在开发环境验证（单元测试 / 实际运行） · 🧪 已修复，需在 macOS / Windows 真机验证。

全部 17 项已修复，代码在 macOS（arm64 / amd64）与 Windows（amd64）上编译和 `go vet` 通过；端口探测、协议识别、配置缓存、事件日志与各页面渲染有单元测试覆盖。依赖系统行为的部分（Seatbelt 沙盒、WFP、系统通知、网络事件、打包签名）需要真机确认，测试方法见每行最后一列。

## 一、可信度（防护软件最要紧的问题）

| # | 状态 | 问题 | 位置 | 修复方式 | 如何测试 |
|---|---|---|---|---|---|
| 1 | 🧪 | Windows 自检永远显示 PASS，没有做任何实际测试 | `internal/platform/guard_windows.go` `TestDirectLeakBlocked` | 自检改为三态（通过 / 失败 / 未验证）；Windows 无法做流量级测试时显示「未验证」，并说明 WFP 规则是否已加载 | Windows 普通用户与管理员各运行一次「诊断 → 运行自检」，第 1 项应显示 UNVERIFIED，而不是 PASS |
| 2 | 🧪 | macOS 自检把 curl 的任何失败（断网、超时）都算作「已阻断」 | `internal/platform/guard_darwin.go` `TestDirectLeakBlocked` | 只有沙盒明确拒绝（`Operation not permitted`）才判 PASS；直连成功判 FAIL；其它错误判「未验证」并附原因 | 正常联网运行自检 → PASS；关掉 Wi-Fi 运行自检 → UNVERIFIED（附 curl 错误），不再显示 PASS |
| 3 | 🧪 | 窗口关闭时后台线程直接修改界面状态（数据竞争） | `internal/ui/panel.go` `dispatchUI` | 窗口不存在时改用 `mygo.App.WhenReady` 投递到主线程 | 关闭面板，从托盘反复开关保护、运行自检，应用不崩溃，托盘图标状态正确 |
| 4 | 🧪 | Windows 虚拟网卡识别把 Teredo 等系统隧道网卡误判为 TUN | `internal/platform/guard_windows.go` `DetectTunInterface` | 先查到 1.1.1.1 的默认路由所在网卡，只判断这一块网卡是否为 TUN，并排除 Teredo / ISATAP / 6to4 | 不开 TUN 时「网络 → 虚拟网卡」应显示「未激活」；开 Clash/mihomo TUN 后显示对应网卡并「已接管」 |

## 二、性能与耗电

| # | 状态 | 问题 | 位置 | 修复方式 | 如何测试 |
|---|---|---|---|---|---|
| 5 | 🧪 | 看门狗每 2 秒读一次配置文件，并启动 pgrep / scutil / route 等子进程 | `internal/platform/platform.go` `watchdogLoop` | 配置按文件修改时间缓存；macOS 用 sysctl 原生枚举进程；平时只做一次本机端口连通检查，完整检测只在网络变化时或每 30 秒做一次 | 「活动监视器」里看 Claude Guard：Claude 桌面端运行时不再持续出现 pgrep/scutil/route 子进程，CPU 接近 0 |
| 6 | 🧪 | `route -n monitor` 每行输出都触发一次完整刷新和出网探测 | `internal/platform/platform.go` `watchdogLoop` | 网络事件加 400ms 防抖，合并成一次检查 | 切换 Wi-Fi 或开关 TUN，诊断页事件日志里只出现一次状态变化 |
| 7 | ✅ | 未开代理时端口探测串行尝试约 11 个端口，Windows 上最坏约 2.4 秒 | `internal/core/probe.go` `DetectProxyPort` | 所有候选端口并发探测，按原优先级取结果，最长约 300ms | 关闭代理软件后点「刷新」，Windows 上应在 1 秒内完成 |
| 8 | 🧪 | Windows 网络监听每 1.5 秒轮询网卡和注册表 | `internal/platform/guard_windows.go` `WatchNetworkChanges` | 改用 `NotifyRouteChange2` / `NotifyIpInterfaceChange` 和注册表变更通知，注册失败时才回退到轮询 | Windows 上开关代理软件的系统代理或 TUN，状态应即时更新；任务管理器中 CPU 接近 0 |

## 三、功能与体验

| # | 状态 | 问题 | 位置 | 修复方式 | 如何测试 |
|---|---|---|---|---|---|
| 9 | 🧪 | 纯 SOCKS5 端口（如部分客户端的 1080 / 10808）被误报「无法连通海外网络」 | `internal/core/probe.go` | 识别端口协议（HTTP / SOCKS5 / 混合）；纯 SOCKS5 端口用 SOCKS5 探测出口，桌面端用 `socks5://` 启动，终端 claude 给出明确提示 | 手动指定一个纯 SOCKS5 端口：网络页显示协议 SOCKS5、出口正常；终端运行 claude 提示改用 HTTP / mixed 端口 |
| 10 | 🧪 | 窗口关着时从托盘操作，结果用户看不到 | `internal/ui/panel.go` | 窗口不可见时，操作结果用系统通知发出 | 关闭面板，托盘点「安全打开 Claude」（不开代理），应弹出「已阻止启动」通知 |
| 11 | 🧪 | 窗口固定 800×640 不能调整，小屏幕上会超出 | `internal/ui/panel.go` `ensureWindow` | 允许调整大小（最小 720×520），初始高度按屏幕可用区域自适应 | 1366×768、125% 缩放的 Windows 上，窗口完整显示且能拖动边缘调整 |
| 12 | 🧪 | 重新打开面板时可能显示很久以前的状态 | `internal/ui/panel.go` `ShowWindow` | 打开面板时，距上次更新超过 30 秒就自动刷新 | 关闭面板，切换代理节点，30 秒后再打开，状态自动更新 |
| 13 | ✅ | 事件日志只存在内存里；托盘操作不检查「忙碌中」 | `internal/ui/panel.go` | 日志写入 `~/.claude-guard/events.log`（自动截断，还原卸载后不再重建）；所有操作在忙碌中时忽略重复触发 | 重启应用后诊断页仍能看到历史事件；连点托盘开关不会重复执行 |

## 四、工程化与分发

| # | 状态 | 问题 | 位置 | 修复方式 | 如何测试 |
|---|---|---|---|---|---|
| 14 | 🧪 | 版本号写死在三处 | `internal/core/types.go`、`mygo.json`、`scripts/package.sh` | `core.Version` 改为可注入变量；打包时优先取 git tag，否则取 `mygo.json`，统一注入二进制和 Info.plist | 打 tag `v1.0.1` 后打包，系统页与 Finder「显示简介」都显示 1.0.1 |
| 15 | 🧪 | Windows exe 没有内嵌图标和版本信息 | `scripts/package.sh` | 打包时用 go-winres 生成图标、版本信息和 DPI 清单 | 资源管理器中 exe 显示盾牌图标，「属性 → 详细信息」有版本号 |
| 16 | 🧪 | macOS 只做了临时签名，没有公证 | `scripts/package.sh` | 设置 `CODESIGN_IDENTITY` / `NOTARY_PROFILE` 时自动用 Developer ID 签名、公证并装订；否则保持临时签名 | 配置开发者证书后打包，下载到另一台 Mac 可直接双击打开 |
| 17 | ✅ | CI 只在打 tag 时运行；平台层和界面没有测试 | `.github/workflows/` | 新增 push / PR 检查（vet、测试、三平台交叉编译）；补充端口探测、协议识别、配置缓存和界面渲染测试 | GitHub Actions 中 CI 工作流全部通过 |

## 测试时可留意的行为变化

- **自检结果更诚实**：Windows 上第 1 项现在显示 UNVERIFIED（黄色），诊断导航会出现黄色提示点；这是预期结果，不是新故障。macOS 断网时自检也会显示 UNVERIFIED。
- **纯 SOCKS5 端口**：出口探测会走 SOCKS5，桌面端以 `socks5h://` 启动；终端 `claude` 会被拦截并提示改用 mixed / HTTP 端口（退出码 78）。
- **托盘操作会弹通知**：面板关闭时，从托盘开关保护、安全打开 Claude、运行自检都会发系统通知（首次可能需要在系统设置里允许通知）。
- **窗口可调整大小**：最小 720×520，小屏幕上初始尺寸会自动缩小。
- **事件日志落盘**：`~/.claude-guard/events.log`，「还原并卸载」后不会重新创建。
- **状态数据新增字段**：`claude-guard status --json` 多了 `proxyProtocol`、`exitLatencyMs`，`test --json` 多了 `directVerified`。
