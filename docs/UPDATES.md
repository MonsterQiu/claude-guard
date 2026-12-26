# 自动更新

Furci 在后台检查新版本，默认由用户查看更新内容后决定是否下载。下载并验证成功后，新版本在下次启动时生效。

## 用户看到的

- 启动约 2 分钟后检查一次，之后每 6 小时一次，检查失败通常在 30 分钟后重试。
- 点窗口右上角或托盘的「更新到 vX」，或在「系统」页手动检查到新版后，可以先看签名清单中的说明、发布时间、本机对应的安装包和大小。选「下载更新」或「重试下载」后会再次核对清单。即使版本号相同，只要签名清单变了，就需要重新查看并确认。
- 「系统 → 自动更新」默认关闭，保留用户之前的选择。开启后，定时检查可自动下载安装包。手动检查仍会等用户确认。选「稍后再说」后，本次运行期间不会自动下载刚查看的清单。
- 「跳过此版本」按版本号生效。「明天提醒」按本地时区计算次日上午 9 点，届时成功检查到同一版本会先提醒用户决定。两种设置均保存在 `~/.furci/update-reminder.json`，重启后仍生效。等待期间可以手动检查找回版本，其他版本照常检查。
- 下载窗口显示进度、传输大小和速度。点「后台下载」或关闭窗口后，可通过右上角或托盘查看进度。点「取消下载」会清理临时文件，本次运行期间不会自动重下同一清单。进入校验和安装阶段后不再接受取消。
- 「系统 → 更新日志」离线展示构建时打包的 `docs/releases/v*.md`，按版本从新到旧排列，只显示当前版本及以前的说明。
- 更新就绪后，点「重启并更新 vX」会先显示该版本的说明。如果重启会中断 Claude 联网，窗口也会提示。用户可以立即重启或等下次启动时生效。
- 重启后发一条通知「已从 vX 更新到 vY」，诊断页事件日志里也有记录。

## 安全设计

- 每个更新有两层 Ed25519 签名：清单 `latest.json` 一层，每个平台的安装包一层。下载后还要核对 SHA-256 和文件大小。
- **验证不了签名就不安装**：没有公钥、签名不对、清单被改过，都会直接拒绝。
- 正式版的公钥在构建时写进程序，配置文件和激活码都改不了它。更新源地址可以改（比如换成镜像），但只会接受同一把私钥签过的版本。
- 只接受比当前版本新的版本，所以更新源被攻破也没法把用户降级到有漏洞的旧版本。
- 签名私钥只出现在 GitHub Actions 的发布任务里，跑测试和构建的任务拿不到。
- 下载优先走用户的本地代理（Clash 等）。没有本地代理时走专属 IP：「只放行 Claude 域名」只拦其他软件，不拦 Guard 自己的更新，每次更新用掉专属 IP 约 7 MB（Windows）或 13 MB（macOS）流量。两者都没有时直连。走代理或专属 IP 失败时，也会再直连试一次。

各平台的安装方式：

| 平台 | 怎么装 | 什么时候生效 |
|---|---|---|
| macOS | 在 `.app` 旁边解压新版本并验证代码签名，等 Furci 退出后再替换。点「重启并更新」时，替换完会自动重新打开 | 下次启动 |
| Windows | 把正在运行的 `.exe` 改名放到一边，新 `.exe` 放回原位置。改名留下的旧文件在下次启动时清理 | 下次启动 |

如果应用所在目录不可写（macOS 的 `/Applications` 而用户不是管理员，或 Windows 的 `Program Files`），就没法自动替换。这时安装包会留在 `~/.furci/updates/` 里，并通知用户手动安装。点「查看安装包 → 打开所在文件夹」会重新核对大小和 SHA-256，匹配后才定位到文件。建议把应用放在用户可写的目录。

> 这里说的签名是 Furci 自己核对更新用的。让 macOS 和 Windows 第一次打开时不再拦的那种签名，见 [`SIGNING.md`](SIGNING.md)。

## 一次性准备（负责人）

### 1. 生成签名密钥

在自己的 Mac 上，在仓库目录里运行：

```zsh
go run ./cmd/furci gen-update-key
```

会输出两行：

- `FURCI_UPDATE_PUBKEY=...`：公钥，可以公开。
- `FURCI_UPDATE_PRIVKEY=...`：私钥。

私钥要存进密码管理器，**不要提交到仓库，也不要发到聊天或云端会话里**。

- **丢了私钥**：已安装的应用再也收不到更新，只能让用户手动重装。
- **私钥泄露**：任何人都能给所有用户推送程序。

然后把两把钥匙存到 GitHub（仓库 Settings → Secrets and variables → Actions），也可以用命令：

```zsh
gh secret set UPDATE_PRIVATE_KEY --repo MonsterQiu/claude-guard     # 运行后粘贴私钥
gh variable set UPDATE_PUBLIC_KEY --repo MonsterQiu/claude-guard --body '<公钥>'
```

### 2. 选一个发布位置（二选一）

更新包必须放在用户不登录就能下载的地址。`furci` 是私有仓库，它自己的 Release 用户下载不了。

**方案 A：GitHub 公开仓库（推荐，免费，步骤最少）**

1. 新建一个公开仓库，例如 `MonsterQiu/claude-guard-releases`。创建时勾选「Add a README」，仓库里至少要有一个提交才能建 tag。
2. 创建一个 [fine-grained token](https://github.com/settings/personal-access-tokens/new)：
   - Repository access 只选这个公开仓库；
   - Permissions 里把 Contents 设为 Read and write。
3. 在 `furci` 仓库里设置：
   - 变量 `UPDATE_GITHUB_REPO`，值为 `MonsterQiu/claude-guard-releases`；
   - 密钥 `UPDATE_GITHUB_TOKEN`，值为上一步的 token。

应用内置的更新地址是 `https://github.com/<公开仓库>/releases/latest/download/latest.json`。

注意：公开仓库里的安装包任何人都能下载。安装包里没有节点和账号信息，这些都在激活码和用户本地配置里。

**方案 B：S3 兼容存储（Cloudflare R2、AWS S3 等）**

适合不想公开安装包，或者想用国内访问更快的存储。

1. 建一个存储桶，开启公开读（或绑定自定义域名），拿到它对外的 `https://` 地址。
2. 在 `furci` 仓库里设置变量：

| 变量 | 说明 |
|---|---|
| `UPDATE_S3_BUCKET` | 存储桶名 |
| `UPDATE_PUBLIC_BASE_URL` | 对外地址，指向 `UPDATE_S3_PREFIX` 那一层目录，例如 `https://dl.example.com/furci` |
| `UPDATE_S3_ENDPOINT` | R2 填 `https://<账号 ID>.r2.cloudflarestorage.com`，其他服务按服务商文档填，AWS S3 不填 |
| `UPDATE_S3_PREFIX` | 可选，桶里的目录，例如 `furci` |
| `UPDATE_S3_REGION` | 可选，R2 不填（默认 `auto`），AWS S3 填区域 |

3. 设置密钥 `UPDATE_S3_ACCESS_KEY_ID` 和 `UPDATE_S3_SECRET_ACCESS_KEY`。权限只给这个桶的写入。

上传后的文件布局：`<前缀>/latest.json`、`<前缀>/releases/v1.4.3/Furci-*.zip`。

## 发版

1. 写好代码，把 `mygo.json` 和 `internal/core/types.go` 里的版本号改成新版本，再写好 `docs/releases/v<版本号>.md`：它就是应用里显示的「更新内容」，第一行是标题。
2. 合并到 main。CI 通过后，GitHub Actions 的「Tag Release」给 CI 测过的那个提交打上 `v<版本号>` 的 tag（说明取自上面的文件，没有这个文件时用提交标题），并启动「Build Desktop Releases」。tag 已存在时什么也不做；版本号不比已有的 tag 新时报错，不发布。

   也可以像以前一样手动打 tag 并推送，推送后同样会自动构建发布：

   ```zsh
   git tag -a v1.4.6 -F docs/releases/v1.4.6.md
   git push origin v1.4.6
   ```

3. GitHub Actions 的「Build Desktop Releases」会自动完成：
   1. 构建（把更新地址和公钥写进程序）；
   2. 测试；
   3. 发布到私有仓库的 Release；
   4. 签名 `latest.json`，签名前先核对私钥和公钥是否匹配，不匹配就停止；
   5. 上传到发布位置。清单最后上传，用户不会看到「清单在、安装包还没传完」的版本。
4. 正在运行的应用会在 6 小时内（或重新打开后约 2 分钟）检查新版本，根据用户设置提醒或自动下载。

还没配置发布位置时，构建和 Release 跟以前一样，只是程序里没有内置更新源，也不会发布更新。

## 老版本用户怎么过渡

v1.4.2 及更早的版本没有内置更新源，不会自己发现新版本。每个用户需要手动更新一次：

- 直接下载新版安装包覆盖安装；
- 或者（仅 v1.4.0–v1.4.2）：
  1. 在「系统 → 更新源地址」粘贴清单地址；
  2. 点「检查更新」，再点「下载更新」；
  3. 退出并重新打开应用。

  这几个旧版本只核对 SHA-256，不验证签名，这是旧版本本身的限制。

装上第一个带内置更新源的版本之后，Furci 会定期检查更新，是否自动下载取决于「系统 → 自动更新」的设置。

## 手动签名（备用）

通常不需要。比如要在本机验证一次发布包时：

```zsh
FURCI_UPDATE_PRIVKEY='<私钥>' ./scripts/sign-release.sh \
  --version 1.4.3 \
  --base-url "https://github.com/MonsterQiu/claude-guard-releases/releases/download/v1.4.3" \
  --pubkey '<公钥>'
```

**更换密钥**：先发一个过渡版本，用旧私钥签名，但程序里写入新公钥。做法是把仓库变量 `UPDATE_PUBLIC_KEY` 改成新公钥后构建，再用上面的脚本以旧私钥签名、不带 `--pubkey`，手动上传。之后的版本就全部用新私钥。

## 排查

「系统」页「当前版本」下面显示最近一次检查或下载的结果。

| 提示 | 原因 |
|---|---|
| 未配置更新源，无法自动更新 | 这个安装包构建时没设置更新变量，比如本地 `./scripts/package.sh` 没设 `UPDATE_MANIFEST_URL` / `UPDATE_PUBLIC_KEY` |
| 未配置更新签名公钥 | 只填了更新源地址，没有公钥（开发版或 v1.4.x 才会出现） |
| 签名校验失败 | 清单或安装包被改过，或者不是用这把私钥签的 |
| 查看安装包 | 当前安装方式或目录权限不支持自动替换，请打开所在文件夹手动安装 |
| 更新失败 · 重试 | 点击查看原因。网络恢复或更新源修正后，选「重试下载」重新核对清单和安装包 |
| 检查更新失败 | 网络问题，30 分钟后自动重试；也可以手动点「检查更新」 |
