# 开发交接（给下一个会话）

新会话请先读完本文件。完整的历史对话可以用会话 ID `session_01Dt4yJXtL2SRY8eUSHA5JP6` 读取（`list_events` 工具）。

## 项目一句话

Claude Guard：Go + mygo（自绘 GPU 界面，无 WebView）的 macOS / Windows 托盘应用，只对 Claude（终端 `claude`、桌面端、编辑器插件）生效的防直连与专属静态 IP 中转工具。同一个二进制也作为终端 `claude` 的包装器运行（`__shim` / `__wrap`），所以**不要在 `init()` 里做任何耗时工作**。

## 已完成

| 内容 | 位置 |
|---|---|
| 界面减负：去掉英文标签 / 面包屑 / 说明卡，诊断改清单，底部状态栏改浮动提示，页面动效，分身删除确认 | PR #1（已 squash 合并到 `main`） |
| 字体：中文用系统字体（苹方 / 微软雅黑），英文数字用内置圆体 Guard Rounded（约 75 KB，`internal/ui/fonts/`，`scripts/build-ui-font.py` 生成） | PR #1 |
| 常驻开销优化（Windows PowerShell / macOS ps 轮询、中转每连接探测代理、流量计量锁、relay.json 频繁写、密钥派生缓存） | PR #1，`docs/OPTIMIZATION.md` 第 18–24 项 |
| 可靠性：崩溃后遗留冻结的恢复、巡检改用 Cloudflare、多进程流量合并 | PR #2，`docs/OPTIMIZATION.md` 第 25–27 项 |
| 订阅自动续期（每天一次，临期每 3 小时）+ 到期前 3 天每日通知；续期不重启中转；修复中转启动竞态（第 28 项） | PR #2，`internal/platform/subscription.go` |
| Windows 普通用户一键启用 WFP 内核拦截：UAC 启动只挂规则的管理员助手进程，Guard 与 Claude 仍为普通权限（第 29 项，需真机验证） | PR #2，`internal/platform/elevate_windows.go` |
| 诊断页自检历史（最近 30 条存于 `~/.claude-guard/selftests.jsonl`，显示 7 条） | PR #2 |

## 候选待办（按建议顺序）

1. **真机验证**：`docs/OPTIMIZATION.md` 中标 🧪 的项，尤其第 25 项（崩溃后自动解冻）与第 29 项（Windows 一键提权）。
2. **终端 `claude` 启动提速**：复用面板最近 60 秒内的出口核验。会放宽启动前检查，**需要负责人确认后再做**。
3. **Windows 开机自启时自动提权**：目前每次启动 Guard 都要点一次「以管理员身份启用」；可改为用计划任务（最高权限）在登录时启动助手进程。
4. **自动更新**：mygo 自带签名更新（mygo 的 `docs/updates.md`），仓库私有，需要自有 HTTPS / S3 存放更新包与签名密钥。
5. 多节点池按延迟 / 纯净度自动选择。

## 开发环境要点

- 云端环境：用名为 **claude-guard** 的环境（全网络，启动脚本自动 `go mod download`）。
- 应用不支持 Linux，但 `scripts/dev/linux.sh` 会临时替换一个平台层桩：
  - `scripts/dev/linux.sh test`：跑 core / platform / UI 测试；
  - `scripts/dev/linux.sh preview`：把各页面渲染成 PNG 到 `dist/preview/`，改界面后用它截图核对。
- 发布前检查（与 CI 相同）：`gofmt -l cmd internal` 为空；`darwin/arm64`、`darwin/amd64`、`windows/amd64` 下 `go vet ./...` 与 `go build ./cmd/claude-guard`；`go test -race ./internal/core/...`。
- 平台相关行为（Seatbelt、WFP、急停冻结、系统通知）只能在真机验证，`docs/OPTIMIZATION.md` 每项都写了测试方法。

## 其他已知情况

- **GitGuardian 报警（11-29，8 个）**：人工核查 `2d3df45`、`d41a683`、`9a68195`、`b1ace34`，命中的都是测试数据和文档占位符（如 `buyer1/pw1`、`<账号>:<密码>`），当前代码已无真实服务商域名。需要负责人在 GitGuardian 中逐个确认并标记误报；若有真实凭证，先在服务商处轮换再清理历史。
- **`cg1://` 激活码与 `enc1:` 密文**的解密密钥由代码中的常量派生，拿到程序文件即可解出代理账号密码。这是客户端必须持有明文凭证的固有限制，缓解方式是每个买家独立子账号并限流。
- `fd4102b` 曾包含 4.7 MB 字体文件；PR #1 是 squash 合并，`main` 历史中没有它们。但分支 `claude/epic-einstein-elmnkz` 的历史里仍有这个提交，**以后从这个分支合并到 `main` 必须用 Squash and merge**。
