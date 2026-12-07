# 优化清单与修复记录

按优先级排列。状态：⏳ 待修复 · ✅ 已修复并在开发环境验证（单元测试 / 实际运行） · 🧪 已修复，需在 macOS / Windows 真机验证。

第一轮 17 项已修复，代码在 macOS（arm64 / amd64）与 Windows（amd64）上编译和 `go vet` 通过；端口探测、协议识别、配置缓存、事件日志与各页面渲染有单元测试覆盖。依赖系统行为的部分（Seatbelt 沙盒、WFP、系统通知、网络事件、打包签名）需要真机确认，测试方法见每行最后一列。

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
| 5 | 🧪 | 看门狗每 2 秒读一次配置文件，并启动 pgrep / scutil / route 等子进程 | `internal/platform/platform.go` `watchdogLoop` | 配置按文件修改时间缓存；macOS 用 sysctl 原生枚举进程；平时只做一次本机端口连通检查，完整检测只在网络变化时或每 30 秒做一次 | 「活动监视器」里看 Furci：Claude 桌面端运行时不再持续出现 pgrep/scutil/route 子进程，CPU 接近 0 |
| 6 | 🧪 | `route -n monitor` 每行输出都触发一次完整刷新和出网探测 | `internal/platform/platform.go` `watchdogLoop` | 网络事件加 400ms 防抖，合并成一次检查 | 切换 Wi-Fi 或开关 TUN，诊断页事件日志里只出现一次状态变化 |
| 7 | ✅ | 未开代理时端口探测串行尝试约 11 个端口，Windows 上最坏约 2.4 秒 | `internal/core/probe.go` `DetectProxyPort` | 所有候选端口并发探测，按原优先级取结果，最长约 300ms | 关闭代理软件后点「刷新」，Windows 上应在 1 秒内完成 |
| 8 | 🧪 | Windows 网络监听每 1.5 秒轮询网卡和注册表 | `internal/platform/guard_windows.go` `WatchNetworkChanges` | 改用 `NotifyRouteChange2` / `NotifyIpInterfaceChange` 和注册表变更通知，注册失败时才回退到轮询 | Windows 上开关代理软件的系统代理或 TUN，状态应即时更新；任务管理器中 CPU 接近 0 |

## 三、功能与体验

| # | 状态 | 问题 | 位置 | 修复方式 | 如何测试 |
|---|---|---|---|---|---|
| 9 | 🧪 | 纯 SOCKS5 端口（如部分客户端的 1080 / 10808）被误报「无法连通海外网络」 | `internal/core/probe.go`、`internal/core/relay.go` | 识别端口协议（HTTP / SOCKS5 / 混合）；纯 SOCKS5 端口用 SOCKS5 探测出口，v1.5.0+ 通过本地防护网关（`127.0.0.1:17890+`）透明桥接 HTTP/CONNECT 至上游 SOCKS5，桌面端与终端 `claude` 均可直接使用（仅网关不可用时回退提示 HTTP / mixed 端口） | 手动指定一个纯 SOCKS5 端口：网络页显示「监听中 · SOCKS5 网关桥接」、出口正常，桌面端与终端 `claude` 均能正常联网 |
| 10 | 🧪 | 窗口关着时从托盘操作，结果用户看不到 | `internal/ui/panel.go` | 窗口不可见时，操作结果用系统通知发出 | 关闭面板，托盘点「安全打开 Claude」（不开代理），应弹出「已阻止启动」通知 |
| 11 | 🧪 | 窗口固定 800×640 不能调整，小屏幕上会超出 | `internal/ui/panel.go` `ensureWindow` | 允许调整大小（最小 720×520），初始高度按屏幕可用区域自适应 | 1366×768、125% 缩放的 Windows 上，窗口完整显示且能拖动边缘调整 |
| 12 | 🧪 | 重新打开面板时可能显示很久以前的状态 | `internal/ui/panel.go` `ShowWindow` | 打开面板时，距上次更新超过 30 秒就自动刷新 | 关闭面板，切换代理节点，30 秒后再打开，状态自动更新 |
| 13 | ✅ | 事件日志只存在内存里；托盘操作不检查「忙碌中」 | `internal/ui/panel.go` | 日志写入 `~/.furci/events.log`（自动截断，还原卸载后不再重建）；所有操作在忙碌中时忽略重复触发 | 重启应用后诊断页仍能看到历史事件；连点托盘开关不会重复执行 |

## 四、工程化与分发

| # | 状态 | 问题 | 位置 | 修复方式 | 如何测试 |
|---|---|---|---|---|---|
| 14 | 🧪 | 版本号写死在三处 | `internal/core/types.go`、`mygo.json`、`scripts/package.sh` | `core.Version` 改为可注入变量；打包时优先取 git tag，否则取 `mygo.json`，统一注入二进制和 Info.plist | 打 tag `v1.0.1` 后打包，系统页与 Finder「显示简介」都显示 1.0.1 |
| 15 | 🧪 | Windows exe 没有内嵌图标和版本信息 | `scripts/package.sh` | 打包时用 go-winres 生成图标、版本信息和 DPI 清单 | 资源管理器中 exe 显示盾牌图标，「属性 → 详细信息」有版本号 |
| 16 | 🧪 | macOS 只做了临时签名，没有公证 | `scripts/package.sh` | 设置 `CODESIGN_IDENTITY` / `NOTARY_PROFILE` 时自动用 Developer ID 签名、公证并装订；否则保持临时签名 | 配置开发者证书后打包，下载到另一台 Mac 可直接双击打开 |
| 17 | ✅ | CI 只在打 tag 时运行；平台层和界面没有测试 | `.github/workflows/` | 新增 push / PR 检查（vet、测试、三平台交叉编译）；补充端口探测、协议识别、配置缓存和界面渲染测试 | GitHub Actions 中 CI 工作流全部通过 |

## 五、常驻运行开销（v1.3.x 第二轮）

专属 IP 中转与急停守护常驻运行时的 CPU、磁盘与延迟开销。基准为 8 核 `go test -bench`，数值越小越好。

| # | 状态 | 问题 | 位置 | 修复方式 | 如何测试 |
|---|---|---|---|---|---|
| 18 | 🧪 | Windows 上 Claude 桌面端运行期间，看门狗每 2 秒启动一次 PowerShell（`Get-CimInstance`）读取进程命令行，每次数百毫秒 CPU 和数十 MB 内存 | `internal/platform/guard_windows.go` `IsClaudeDesktopUnprotected` | 按 Claude.exe 进程号集合缓存判定结果，进程集合不变（即 Claude 未重启）时不再启动 PowerShell；PowerShell 失败时不缓存 | 开启保护并运行 Claude，任务管理器中不再每 2 秒出现 powershell.exe；从开始菜单直接打开 Claude 仍会被接管 |
| 19 | 🧪 | macOS 上同一检查每 2 秒运行一次 `ps -ax` | `internal/platform/guard_darwin.go` `IsClaudeDesktopUnprotected` | 用 sysctl 读取 Claude 主进程号（无子进程），进程号不变时复用上次判定，只在 Claude 重启后才运行 `ps` | 活动监视器中 Furci 不再周期性产生 ps 子进程；从 Dock 直接打开 Claude 仍会被接管 |
| 20 | 🧪 | 专属 IP 中转每建立一条连接，都重新检测本地代理：macOS 启动一次 `scutil --proxy` 子进程并探测约 10 个端口，增加连接延迟 | `internal/core/relay.go` `dialCarrier` | 检测结果缓存 10 秒（未检测到时缓存 3 秒），借道失败或网络变化（看门狗网络事件）时立即作废重测；并发连接共享同一次检测 | 单元测试：20 个并发连接只检测 1 次。真机：专属 IP 模式下打开 Claude，活动监视器中不再持续出现 scutil |
| 21 | ✅ | 流量统计在每次读写时争用全局锁，并在锁内每秒写一次 `traffic.json`，写盘期间所有连接停顿；每条连接关闭、每次拦截还各写一次盘 | `internal/core/traffic.go` | 计数改为无锁原子累加，最多每 10 秒落盘一次，写盘在锁外进行；连接关闭与拦截不再单独写盘，中转停止与退出时补写 | 单元测试：16 协程并发计数无丢失、10 秒内不重复写盘、Flush 后磁盘一致。基准：571 → 90 ns/次 |
| 22 | ✅ | 看门狗每 2 秒重写一次 `relay.json`（无论 Claude 是否运行，约 4.3 万次/天） | `internal/platform/platform.go` `ensureRelayRunning` | 仅在端口或节点变化时写入 | 专属 IP 模式下观察 `~/.furci/relay.json` 修改时间不再每 2 秒变化 |
| 23 | ✅ | 每次解密预置节点都重新做 4096 轮 SHA-256 密钥派生，配置加载、看门狗、界面刷新反复触发 | `internal/core/crypto_token.go` `deriveCryptoKey` | 密钥只依赖固定域名，首次派生后缓存 | 基准：解密 777 µs → 1.6 µs/次；现有激活码与落盘密文测试全部通过 |
| 24 | ✅ | 上游 CONNECT 握手带出多余字节时，连接包装丢失半关闭，客户端关闭后另一方向要等上游超时才释放 | `internal/core/relay.go` `bufferedConn` | 实现 `CloseWrite` 透传 | 现有中转与主备切换测试通过 |

## 六、可靠性（v1.3.x 第三轮）

| # | 状态 | 问题 | 位置 | 修复方式 | 如何测试 |
|---|---|---|---|---|---|
| 25 | 🧪 | Furci 在急停冻结 Claude 桌面端期间崩溃、被强制结束或更新重启，再次启动后不会解冻，Claude 一直卡住 | `internal/platform/platform.go` `recoverFreeze`、`internal/core/config.go` | 冻结时写入 `~/.furci/frozen` 记录，解冻或正常退出时删除；启动时发现记录：保护已关则立即解冻，保护开启则接管冻结状态，由看门狗在出口恢复合规后解冻（不盲目解冻，避免防护空窗） | 单元测试覆盖三种情况。真机：断开代理触发急停后，在活动监视器 / 任务管理器中强制结束 Furci 再打开，恢复代理后 Claude 自动解冻 |
| 26 | ✅ | Claude 运行期间每 30 秒的出口巡检、以及冻结期间每 2 秒的解冻检查，都先请求 ipinfo.io（免费额度有限），被限流时每次多等最长 2.8 秒 | `internal/core/probe.go` `ProbeExitCountryViaProxy`、`internal/platform/platform.go` `watchdogLoop` | 巡检与解冻检查改用不限流的 Cloudflare trace（只取出口 IP 与国家）；手动刷新、启动核验、裸开接管仍用含时区与 ASN 的完整探测 | 现有探测与看门狗测试通过；真机运行 Claude 一段时间，诊断日志不再出现出口探测超时 |
| 27 | ✅ | 面板与终端 `claude` 自带的中转（面板未运行时）各自计数并整份写入 `traffic.json`，后写的覆盖先写的，流量少算 | `internal/core/traffic.go` | 每个进程只记录自己未保存的增量，保存时读取文件当前值再加上增量；面板发现文件被其他进程更新时重新读取；临时文件名带进程号避免互相覆盖 | 单元测试：两个计量器交替保存，总数相加无丢失，面板能看到另一进程保存的计数 |
| 28 | ✅ | 中转启动的服务协程读取共享字段 `r.srv`，启动后立即停止（切换通道、订阅换节点）时可能读到空值导致程序崩溃 | `internal/core/relay.go` `Start` | 协程使用启动时的局部变量 | `go test -race` 下订阅换节点测试连续 5 次无竞态 |
| 29 | 🧪 | Windows 非管理员运行时 WFP 内核拦截静默失败，自检第 1、2 项一直「未验证」，界面没有入口 | `internal/platform/elevate_windows.go`、「防护」页 | 普通权限运行且保护开启时，「防护」页出现「内核级拦截 → 以管理员身份启用」。点击后经 UAC 授权启动一个只挂载 WFP 规则的管理员助手进程；Guard 与 Claude 仍以普通权限运行（避免 Claude 被以管理员身份启动）。关闭保护时通知助手撤销规则，Guard 退出时助手随之退出、规则自动撤销 | Windows CI 校验结构体布局与助手异常退出码。真机：普通用户开启保护 → 点按钮并同意 UAC → 任务管理器出现第二个 furci 进程（管理员）→ 诊断自检第 1 项变为通过；关闭保护后该进程消失 |

## 七、体验与分发能力升级（v1.4.0 第四轮）

| # | 状态 | 问题 | 位置 | 修复方式 | 如何测试 |
|---|---|---|---|---|---|
| 30 | ✅ | 终端每次执行 `claude` 都要等待远端出口探测（约 300ms–2s），连续运行命令体感慢 | `internal/core/fastcheck.go`、`internal/platform/platform.go`、「防护」页 | 新增 `~/.furci/verified_exit.json`（`0600`）：60 秒内通道与节点指纹未变、未处于急停冻结且 `127.0.0.1:<port>` 在 `40ms` 内可连通时直接复用合规出口缓存（启动 `<10ms`）；关闭代理、切换网络/节点或关闭开关时立即清空缓存重检 | 单元测试验证 60s 命中、关端口 `<5ms` 即刻失效、换节点失效及卸载后不重建目录；「防护」页可开关「终端快速启动」 |
| 31 | 🧪 | Windows 开启开机自启后，每次重启登录仍需手动点击「以管理员身份启用」并同意 UAC 才能挂载 WFP | `internal/platform/wfp_task.go`、`elevate_windows.go`、「防护」页 | 新增当前用户登录计划任务 `FurciWFPHelper`（运行 `furci.exe __wfp-daemon`）：首次 UAC 提权时一并注册，登录后后台静默按 `wfp_desired.json` 挂载/撤销动态 WFP 规则，Guard 与 Claude 全程保持普通权限；卸载或关闭开关时自动删除任务 | 单元测试校验 UTF-16LE XML 转义与路径白名单（拒绝 UNC / 相对路径 / 非 `.exe`）；Windows 真机重启登录后验证免 UAC 自动生效 |
| 32 | ✅ | 私有分发场景下客户端缺少安全的在线升级能力 | `internal/core/updater.go`、`scripts/sign-release.sh`、「系统」页 | 实现 Ed25519 数字签名清单（`latest.json`）与安装包 SHA-256 + 大小校验下载，拒绝未签名或篡改包；支持本地代理优先与直连回退，macOS `.app` 退出后原子替换、Windows `.exe` 在线改名替换；提供 `gen-update-key` 与 `sign-release` 命令 | 单元测试覆盖密钥生成、篡改版本号/哈希拦截、错钥拒绝及 `httptest` 下载校验清理 |
| 33 | ✅ | 拥有多个静态住宅 IP 时需逐一手动测试，频繁因微小延迟波动换节点反而容易触发风控 | `internal/core/nodepool.go`、`internal/platform/platform.go`、「网络」页 | 支持配置多节点候选池（静态 IP 或 `cg1://`，预置节点全部 `enc1:` 加密落盘），最多 4 路并发探测计算综合分（70% 纯净度 + 30% 延迟）；仅当当前主节点异常或新节点领先 `>=18` 分时才切换主节点，并优先配对同国家合规节点作为备用 | 单元测试验证受限地区归零、粘性阈值防跳变、同国备用优先与主节点未变时不中断中转 |
| 34 | ✅ | 新版 Claude 桌面客户端（`18.19841.1+`）新增命令行网络覆盖参数黑名单导致桌面端启动立即以退出码 1 拒绝运行；macOS 已受保护运行时点击「打开 Claude」重复传入启动参数 | `internal/platform/desktop_args.go`、`guard_darwin.go`、`guard_windows.go`、`profiles_darwin.go`、`profiles_windows.go` | 双端主程序与独立分身统一改为 `--proxy-server` + `--proxy-bypass-list=localhost;127.0.0.1;[::1]` + `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`；macOS 已在同端口受保护运行时直接调用 `open -a` 置顶激活窗口，全新拉起时在 `1.2s` 内校验进程存活 | 跨平台参数回归测试与 macOS 启动/置顶/拒起探测单测全部通过 |

## 八、自动更新（v1.4.3）

| # | 状态 | 问题 | 位置 | 修复方式 | 如何测试 |
|---|---|---|---|---|---|
| 35 | 🧪 | 第 32 项只有手动检查与下载：没有后台检查，下载后不能一键重启，发版流程也不签名、不上传，正式版没有内置更新源与公钥；未配置公钥时会安装未经签名验证的包，激活码还能替换签名公钥；Windows 同一次运行中第二次更新会失败；下载包一直留在 `~/.furci/updates/` | `internal/platform/autoupdate.go`、`internal/core/updater.go`、`cmd/sign-release`、`.github/workflows/build.yml`、`scripts/package.sh`、「系统」页与托盘 | 启动 2 分钟后、之后每 6 小时检查（失败 30 分钟后重试），新版本自动下载、验证并安装，发通知，「系统」页与托盘提供「重启并更新」（macOS 由替换助手在换好应用后重新打开，Windows 直接重启新 exe），重启后通知「已更新」；「系统」页可关闭自动更新；没有公钥一律拒绝，正式版内置公钥优先于配置；下载优先走本地代理，没有本地代理时走专属 IP（不受「只放行 Claude 域名」限制，只用于 Guard 自己的更新），都失败再直连；装好后删除下载包，启动时清理旧版本下载与残留；发版时内置更新源与公钥，单独的发布任务签名并上传到 GitHub 公开仓库或 S3 / R2（清单最后上传），私钥与公钥不匹配时停止。配置方法见 `docs/UPDATES.md` | 单元测试覆盖：内置公钥优先、无公钥拒绝、他钥签名拒绝、无本地代理时经专属 IP 检查更新（其他软件经中转访问更新源仍被拦）、专属 IP 失败后直连、更新线路的选择、安装后删除下载、清理旧下载、版本变化检测、macOS 替换助手（换好后重新打开、失败时保留旧版、新暂存替换旧暂存）、后台循环（只下载与通知一次、关闭自动更新只通知、未配置不请求、失败后提前重试、立即检查）；发布流程的脚本逻辑用替身命令验证。真机：配置发布位置后推送两个 tag，旧版本在「系统」页点「检查更新」后自动下载，点「重启并更新」后 macOS 与 Windows 都以新版本重新打开 |

## 九、借道兼容与更新入口（v1.4.5）

| # | 状态 | 问题 | 位置 | 修复方式 | 如何测试 |
|---|---|---|---|---|---|
| 36 | 🧪 | 「智能」连接方式下本机开着 FlClash / Clash Verge 等 Clash 内核的代理时（关闭虚拟网卡也一样，混合端口 7890 仍在监听），到专属 IP 的连接全部交给它转发；它当前线路到不了节点时，节点测试和 Claude 连接时通时不通，也从不改走直连：Clash 内核先回「已连接」再去连节点，Guard 以为借道已经成功 | `internal/core/relay.go` | 按线路依次尝试：先借道（单独 5 秒上限，调用方提前放弃时也继续，以判断这条线路是否可用），连不上节点再直连；借道失败后 5 分钟内先走直连，直连失败再借道，借道恢复后改回借道优先；「借道梯子」模式仍只借道；两条线路都失败时错误里分别列出原因 | 单元测试用模拟的 Clash 混合端口（先回 200 再断开 / 不应答 / 正常转发）验证：断开和不应答时改走直连并记住、调用方提前放弃仍记下线路故障、借道正常时不直连、直连失败回到借道、5 分钟后重试借道、「借道梯子」不直连；按「测试」按钮的 10 秒预算端到端复现：断开时立即直连，不应答时约 6 秒直连。真机：FlClash 开启（虚拟网卡开 / 关）时测试节点 |
| 37 | ✅ | 未写协议的节点（`host:port:账号:密码`）自动识别协议时，错误文字里的端口号含「407」（如 `127.0.0.1:54072`）会被当成 HTTP 407 鉴权失败，不再尝试 SOCKS5：纯 SOCKS5 节点约 1/90 的连接失败 | `internal/core/relay.go`、`internal/platform/platform.go` | 鉴权失败改按错误值判断，不再在错误文字里找「407」；节点测试的提示只按「账号或密码」判断 | 单元测试：错误文字含「407」时仍改试 SOCKS5，真正的 407 不改试；对纯 SOCKS5 节点循环连接 3000 次，修复前失败 33 次，修复后 0 次 |
| 38 | ✅ | 有新版本时只能到「系统」页查看和操作，「系统」页的软件更新内容过多 | `internal/ui/panel.go`、`internal/ui/pages.go`、`internal/ui/components.go` | 有新版本时页面右上角（概览、网络页在刷新按钮旁）显示「更新到 vX」，下载好后变为「重启并更新 vX」，悬停显示更新内容；「系统」页只留当前版本与检查结果、检查更新、自动更新开关，正式版不再显示更新源地址（开发版保留），「关于」去掉重复的版本，导航不再为更新显示圆点 | 单元测试覆盖按钮文字与状态行；各页面在浅色 / 深色及最小窗口 720×520 下渲染 |

## 测试时可留意的行为变化

- **自检结果更诚实**：Windows 上第 1 项现在显示 UNVERIFIED（黄色），诊断导航会出现黄色提示点；这是预期结果，不是新故障。macOS 断网时自检也会显示 UNVERIFIED。
- **纯 SOCKS5 端口**：出口探测会走 SOCKS5；v1.5.0+ 通过本地防护网关（`127.0.0.1:17890+`）将 HTTP/CONNECT 透明桥接至上游 SOCKS5，桌面端与终端 `claude` 均可直接使用（仅在本地网关未启用或不可用时，终端 `claude` 才会回退拦截并提示改用 mixed / HTTP 端口）。
- **托盘操作会弹通知**：面板关闭时，从托盘开关保护、安全打开 Claude、运行自检都会发系统通知（首次可能需要在系统设置里允许通知）。
- **窗口可调整大小**：最小 720×520，小屏幕上初始尺寸会自动缩小。
- **事件日志落盘**：`~/.furci/events.log`，「还原并卸载」后不会重新创建。
- **状态数据新增字段**：`furci status --json` 多了 `proxyProtocol`、`exitLatencyMs`，`test --json` 多了 `directVerified`。
- **流量统计落盘频率降低**：`traffic.json` 最多每 10 秒更新一次（面板显示的是内存中的实时数值，不受影响）；进程被强制结束时最多丢失最后 10 秒的计数。
- **自动更新默认开启**：有内置更新源的版本会在后台下载新版本并发通知，不会自己重启；「系统 → 自动更新」可关闭。没有签名公钥的更新源一律拒绝（开发版只填更新源地址时会提示「未配置更新签名公钥」）。
- **借道连不上节点时会改走直连**：「智能」连接方式下，本地代理（如 FlClash）当前线路到不了专属 IP 时，连接改走直连（概览显示「独立直连」，节点测试显示「（直连）」），5 分钟后再优先试借道。只想借道时选「借道梯子」。
- **更新入口移到右上角**：有新版本时页面右上角显示「更新到 vX」，下载好后变为「重启并更新 vX」；「系统」页只保留检查更新与自动更新开关，导航上不再为更新显示圆点。
