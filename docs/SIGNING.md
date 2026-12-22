# 给安装包签名

签名是在安装包里写明「这是谁做的」，系统还能查出它有没有被人改过。现在的安装包没有正式的签名，用户第一次打开 Furci 会被系统拦下。

打包流程已经准备好了。办好账号和证书，把几样东西填进 GitHub，以后每次发版都会自动签名。

- macOS 和 Windows 是两件事，可以只办一个。没办的那一半，打包和现在完全一样。
- 价格和规定都是 2026-12-22 查的，出处写在旁边，括号里是那个页面自己的日期。它们会变，付款前再看一眼官网。

## 用户会看到什么变化

| | 现在 | 签名以后 |
|---|---|---|
| macOS 第一次打开 | 不让打开。要去「系统设置 → 隐私与安全性」点「仍要打开」，再输入登录密码 | 只问一次要不要打开，点「打开」就行（[Apple](https://support.apple.com/zh-cn/102445)，2026-06-01） |
| Windows 第一次打开 | 弹出「Windows 已保护你的电脑」，未知发布者。要点「更多信息 → 仍要运行」 | 写着你的名字。**刚开始还是会弹**，用的人多了才会消失（[微软](https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation)，2026-08-17） |
| Windows 请求管理员权限时 | 未知发布者 | 写着你的名字（[微软](https://learn.microsoft.com/zh-cn/windows/security/application-security/application-control/user-account-control/how-it-works)，2026-10-17） |
| 已经装好的用户 | 自动更新 | 照常自动更新，不用做什么 |

Windows 的提醒没法花钱马上去掉。微软看的是有多少人正常用过，一般要几周、几百次安装。最贵的那种证书（EV）以前可以跳过，2024 年起也不行了。

## 先知道这几件事

1. **真实姓名会公开。** 个人证书上写的是证件上的名字，谁都能从安装包里看到。Windows 的证书上还会有地址的一部分，比如城市。发出去就收不回来。不想公开，只能用公司的名义办。
2. **每年都要续。** 证书一年左右到期，到期前要换一张，重新填进 GitHub。
3. **开始签名以后，每个版本都要签。** 中途发一个没签名的，系统的提醒又会回来。
4. **留出时间。** 估计 macOS 要一周，Windows 要一到两周。不要等到发版那天才开始。

## macOS

- 费用：每年 ¥688，付给 Apple。
- 要准备：身份证；一部设了锁屏密码的 iPhone 或 iPad，或者一台带 T2 芯片或 Apple 芯片的 Mac。

### 第 1 步：注册 Apple 开发者

在「Apple Developer」这个 App 里做，从头到尾用同一台设备。（[Apple 的说明](https://developer.apple.com/cn/help/account/membership/enrolling-in-the-app/)）

1. 登录 Apple 账户。它要先打开「双重认证」。
2. 点「账户 → 现在注册」，填姓名、身份证号和电话，拍一张自拍，再用拼音填一遍姓名和地址。姓名要和身份证上的一样。
3. 类型选「个人」，同意协议，付款。
4. 等确认邮件。付款 24 小时后还没收到，就联系 Apple。（[Apple 的说明](https://developer.apple.com/cn/support/enrollment/)）

### 第 2 步：做一张签名证书

在 Mac 上做。

1. 打开「钥匙串访问」，点菜单「钥匙串访问 → 证书助理 → 从证书颁发机构请求证书」。填邮箱，「常用名称」写 `Furci`，「CA 电子邮件地址」空着，选「存储到磁盘」。会得到一个 `.certSigningRequest` 文件。（[Apple 的说明](https://developer.apple.com/cn/help/account/certificates/create-a-certificate-signing-request)）
2. 打开 <https://developer.apple.com/account/resources/certificates>，点「+」，在 Software 下面选 **Developer ID Application**，上传刚才的文件，下载证书。（[Apple 的说明](https://developer.apple.com/cn/help/account/certificates/create-developer-id-certificates/)）中间如果要你选「中介机构」，选 **G2 Sub-CA**，另一个到 2027 年 2 月 1 日就作废。（[Apple 的说明](https://developer.apple.com/cn/help/account/certificates/replace-developer-id-certificates/)）
3. 双击下载的证书，装进钥匙串。
4. 在「钥匙串访问 → 我的证书」里选中「Developer ID Application: 你的名字」，点「文件 → 导出项目」，格式选「个人信息交换 (.p12)」，在桌面上存成 `furci.p12`。这时要设一个密码，记住它，第 4 步要用。（[Apple 的说明](https://support.apple.com/zh-cn/guide/keychain-access/kyca35961/mac)）

### 第 3 步：做一把公证用的钥匙

「公证」是把安装包传给 Apple，由机器检查有没有恶意软件。每次发版会自动做，但要一把钥匙来登录。（[Apple 的说明](https://developer.apple.com/cn/help/app-store-connect/get-started/app-store-connect-api/)）

1. 打开 <https://appstoreconnect.apple.com>，点「用户和访问 → 集成 → App Store Connect API」。第一次要点「请求访问权限」，勾选同意，提交，等 Apple 批准。
2. 点「团队密钥 → 生成 API 密钥」。名称随便写，「访问」选「开发者」（[够用](https://developer.apple.com/forums/thread/133063)）。不要用「个人密钥」，它[不能用来公证](https://developer.apple.com/documentation/appstoreconnectapi/creating-api-keys-for-app-store-connect-api)。
3. 下载钥匙，得到 `AuthKey_XXXXXXXXXX.p8`。**只能下载这一次。**
4. 抄下页面上的 Issuer ID，和这把钥匙的「密钥 ID」。

有的教程用「App 专用密码」来公证。我们不用：它还能读 iCloud 里的邮件、通讯录和日历，一改 Apple 账户的密码它就失效（[Apple](https://support.apple.com/zh-cn/102654)，2025-10-22）。上面这把钥匙只管开发者后台，不想要了可以单独作废。

### 第 4 步：填进 GitHub

在仓库页面点「Settings → Secrets and variables → Actions → Secrets → New repository secret」，一个一个加。（[GitHub 的说明](https://docs.github.com/zh/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets)）五样要一起填好，缺了哪样，打包会停下来告诉你。

| 名字 | 填什么 |
|---|---|
| `MACOS_CERTIFICATE` | 在「终端」里运行 `base64 -i ~/Desktop/furci.p12 \| pbcopy`，回来直接粘贴（[GitHub 的说明](https://docs.github.com/zh/actions/how-tos/deploy/deploy-to-third-party-platforms/sign-xcode-applications)） |
| `MACOS_CERTIFICATE_PASSWORD` | 导出 `furci.p12` 时设的密码 |
| `MACOS_NOTARY_KEY` | 在「终端」里运行 `pbcopy < ~/Downloads/AuthKey_XXXXXXXXXX.p8`，回来直接粘贴。文件名换成你的 |
| `MACOS_NOTARY_KEY_ID` | 密钥 ID |
| `MACOS_NOTARY_ISSUER_ID` | Issuer ID |

然后照[「先试一次」](#先试一次)做。

## Windows

### 选哪一家

从 2023 年 6 月起，签名的钥匙必须锁在专门的硬件里，不能再存成文件。所以要找一家把钥匙放在云上、又能让 GitHub 自动去签名的。

| | 一年多少钱 | 在中国的个人能不能办 | 能不能自动签名 |
|---|---|---|---|
| **Certum**（推荐） | [€209 起](https://shop.certum.eu/code-signing.html) | [能](https://www.certum.eu/en/cert_offer_code_signing/)，[认中国护照](https://files.certum.eu/documents/manual_en/ARIADNEXT_IDnow_Document_Coverage_Release_23.04_PUBLIC.pdf)（2023-03-31） | 能，但不是官方支持的，见下 |
| **SSL.com**（备选） | [证书 $129](https://www.ssl.com/products/software-integrity/code-signing/iv/)，加[云签名 $180](https://www.ssl.com/guide/esigner-pricing-for-code-signing/)（2026-12-11） | 能，中国不在[限制名单](https://www.ssl.com/country_codes/)里 | 能，官方支持 |
| 微软 Artifact Signing | 约 $120 | **不能**，个人[只限美国和加拿大](https://learn.microsoft.com/azure/artifact-signing/quickstart)（2026-11-20） | 能 |
| SignPath 开源计划 | 免费 | [项目要用开源许可证](https://signpath.org/terms)，我们的仓库没有。签名上写的是 SignPath | 每次发版都要人去点批准 |
| 国内的 CA，如沃通 | [¥3588 起](https://buy.wosign.com/ApplyForCodeSign.html) | 证书上写的是单位名称 | **不能**，钥匙在寄来的 U 盘里 |
| 微软商店 | [免费](https://learn.microsoft.com/windows/apps/publish/partner-center/open-a-developer-account)（2026-10-29），也不用证书 | 能 | 要把 Furci 改成商店的格式，还要审核。内核拦截、开机启动在商店版里能不能用，没有试过 |

各家的签名在 Windows 上效果一样，买贵的，提醒也不会消失得更快。（[微软](https://learn.microsoft.com/windows/apps/package-and-deploy/code-signing-options)，2026-11-10）

个人能办、又能自动签名的只有前两家，Certum 更便宜，所以推荐它。要知道一点：Certum 自己[还没有支持](https://www.sslmentor.com/certum/certumcodecloudindividual)自动签名。我们用的签名工具 jsign 从 [7.7 版](https://github.com/ebourg/jsign/releases/tag/7.7)（2026-12-15）开始支持它，走的是 Certum 桌面软件的接口。哪天接口变了，打包会停下来报错，不会发出没签名的版本。那时换成 SSL.com，只要改几个值。

### 办 Certum（推荐）

- 时间：官网写 1～5 天。
- 要准备：护照；一张写着你名字和住址的水、电、燃气或电话账单；一部手机。没有护照，可以上传手持身份证的照片。（[要的材料](https://support.certum.eu/en/code-signing-required-documents/)）

前 4 步照 [Certum 的说明](https://files.certum.eu/documents/manual_en/CS-Code_Signing_in_the_Cloud_Certificate_activation.pdf)：

1. 打开 <https://shop.certum.eu>，注册，买 **Standard Code Signing in the Cloud**，选 1 年。
2. 打开「My account → Data security products」，给它填资料。类型选 **Individual**，姓名照证件上的写。验证身份选「Automatic identity verification」，按邮件里的链接拍证件和脸；用身份证的选「Attaching a document」。再上传账单。
3. 审核通过后点「Activate certificate」。钥匙选「Certificate stored in the cloud」。**算法选 RSA**，不要选 EC，我们用的工具不支持。
4. 填一个邮箱，它是登录 SimplySign 用的，记住它。
5. 在手机上装「SimplySign」这个 App。你会收到两封邮件，一封里有激活链接，一封里有激活码，[24 小时内有效](https://www.cnblogs.com/2649241533qq/p/23298853)（2026-10-14，代理商写的）。用电脑打开链接，填激活码，网页上会出现一个二维码。（[Certum 的说明](https://support.certum.eu/en/how-to-activate-access-to-simply-sign-application/)）
6. **先截图**，在桌面上存成 `qr.png`。再用手机 App 里的 QR code 方式扫它，完成激活。
7. 在 Mac 的「终端」里把截图读成文字。没有 `brew`，先到 <https://brew.sh> 装一个。不要把截图传到识别二维码的网站。

   ```zsh
   brew install zbar
   zbarimg --raw -q ~/Desktop/qr.png
   ```

   会显示 `otpauth://totp/…?secret=ABCDEFGH…&…`。`secret=` 后面、`&` 前面的那一串叫「种子」。（[jsign 的说明](https://ebourg.github.io/jsign/)）
8. 填进 GitHub，然后删掉截图：

   | 在哪里加 | 名字 | 填什么 |
   |---|---|---|
   | Variables 页，New repository variable | `WINDOWS_SIGN_STORETYPE` | `CERTUMCLOUD` |
   | Secrets 页，New repository secret | `WINDOWS_SIGN_STOREPASS` | `邮箱\|种子`：第 4 步的邮箱，一条竖线，再接种子，中间没有空格 |

9. 照[「先试一次」](#先试一次)做。

如果愿意给仓库加上开源许可证，可以买 [Open Source Code Signing in the Cloud](https://shop.certum.eu/open-source-code-signing-on-simplysign.html)，只要 €49，用法一样。证书上的名字前面会写「Open Source Developer」。

### 办 SSL.com（备选）

- 时间：官网写 3～5 天。云签名也可以按月付，每月 $20。最低一档每月签 20 次，打包一次用 1 次。
- 要准备：带照片的证件，一部手机。

1. 打开 <https://www.ssl.com>，注册，买 **Individual Validation (IV) Code Signing** 证书 1 年，签名方式选 eSigner。
2. 在 Dashboard 点「perform identity verification」，用手机拍证件和自拍。（[SSL.com 的说明](https://www.ssl.com/guide/identity-validation-for-ssl-com-certificates-a-complete-guide/)，2026-05-05）
3. 证书发下来以后，把它加进 eSigner，设一个 PIN。页面会显示二维码和一串 secret code，抄下 secret code。（[SSL.com 的说明](https://www.ssl.com/how-to/automate-esigner-ev-code-signing/)）
4. 在证书的 SIGNING CREDENTIALS 那里，把 malware blocker 选成 disabled，我们用的工具不支持它。（[SSL.com 的说明](https://www.ssl.com/guide/how-to-use-pre-signing-malware-scan-with-ssl-com-esigner/)）
5. 填进 GitHub：

   | 在哪里加 | 名字 | 填什么 |
   |---|---|---|
   | Variables 页 | `WINDOWS_SIGN_STORETYPE` | `ESIGNER` |
   | Secrets 页 | `WINDOWS_SIGN_STOREPASS` | `用户名\|密码`，登录 ssl.com 用的，中间一条竖线 |
   | Secrets 页 | `WINDOWS_SIGN_KEYPASS` | secret code |

6. 照[「先试一次」](#先试一次)做。

## 全部名字

| 名字 | 放在哪里 | 要不要保密 |
|---|---|---|
| `MACOS_CERTIFICATE` | Secrets | **要**。拿到它和密码，就能冒充你签名 |
| `MACOS_CERTIFICATE_PASSWORD` | Secrets | **要** |
| `MACOS_NOTARY_KEY` | Secrets | **要** |
| `MACOS_NOTARY_KEY_ID`、`MACOS_NOTARY_ISSUER_ID` | Secrets | 不用。放在 Secrets 里，是为了不出现在公开的打包日志里 |
| `WINDOWS_SIGN_STORETYPE` | **Variables** | 不用 |
| `WINDOWS_SIGN_STOREPASS` | Secrets | **要**。拿到它，就能冒充你签名 |
| `WINDOWS_SIGN_KEYPASS` | Secrets | **要**。只有 SSL.com 要填 |
| `WINDOWS_SIGN_ALIAS` | Secrets | 不用。账号里同时有几张证书时才填：Certum 填证书编号的前 8 位，SSL.com 填 [eSigner credential ID](https://www.ssl.com/guide/esigner-signing-credential-guide/) |
| `WINDOWS_SIGN_KEYSTORE` | Secrets | 不用。Certum 账号里有几张云卡时才填，填卡号 |

- **保密的东西只填进 GitHub 的 Secrets 页。** 不要写进代码，不要发到聊天里，不要传到别的网站，也不要放进 Variables 页。
- `furci.p12` 和 `.p8` 文件留在你自己的电脑上。
- 不想签名了，就把那一半的名字全部删掉。只删一部分，打包会报错。

## 先试一次

1. 打开 GitHub 的「Actions」，左边选「Build Desktop Releases」，点「Run workflow」，分支选 `main`。（[GitHub 的说明](https://docs.github.com/zh/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)）这样只打包，**不会发布**。
2. 等它变绿。Apple 的新账号，第一次公证[可能要等很久](https://developer.apple.com/forums/thread/821858)（2026 年 4 月）。一小时没有结果，打包就会停下来报错。过一天点「Re-run jobs」再来一次。
3. 点进这次运行，在页面最下面下载 `furci-packages`，照下一节检查。

有几件事没有证书就没法试，请在真机上看一看：

- **发布以前**，用刚下载的安装包装一遍。能打开，终端里的 `claude` 能用，急停能冻结也能恢复。
- **第一次发布签名版以后**，马上在自己的 Mac 和 Windows 电脑上点「系统 → 检查更新」，看原来的版本能不能更新过去。
- **再下一次发布以后**，在 Mac 上再看一次更新。如果系统弹出通知，说 Furci 被阻止修改 App，就告诉写代码的人。

## 怎么检查一个版本签好了

**macOS**：打开 `.dmg`，把 Furci 拖进「应用程序」，在「终端」里运行：

```zsh
spctl -a -v /Applications/Furci.app
```

看到 `accepted` 和 `source=Notarized Developer ID` 就是好了，别的结果都不对。（[Apple 的说明](https://help.apple.com/xcode/mac/current/en.lproj/dev1cc22a95c.html)）

**Windows**：解压后，在 `Furci.exe` 上点右键，选「属性」。要有「数字签名」这一页，里面有你的名字和时间戳。再打开 PowerShell，运行：

```powershell
Get-AuthenticodeSignature "$HOME\Downloads\Furci.exe"
```

`Status` 是 `Valid` 就是好了。文件位置换成你的。（[MongoDB 的说明](https://www.mongodb.com/zh-cn/docs/compass/install/verify-signatures/windows/)，方法一样）

## 什么时候过期

| 什么 | 多久 | 到期前要做什么 |
|---|---|---|
| Apple 开发者会员 | 1 年，自动续订 | 保证能扣款 |
| macOS 证书 | [1 年](https://developer.apple.com/cn/help/account/certificates/replace-developer-id-certificates/) | 提前一个月重做 macOS 第 2 步，更新 `MACOS_CERTIFICATE` 和 `MACOS_CERTIFICATE_PASSWORD` |
| 公证用的钥匙 | Apple 没有写期限 | 不用管 |
| Certum、SSL.com 的证书 | [最长 460 天](https://cabforum.org/2025/11/17/ballot-csc-31-maximum-validity-reduction)（2025-11-17） | 提前一个月续。Certum 选原来的 SimplySign 账号，GitHub 里不用改；SSL.com 重做第 3～5 步。换证书后，Windows 的提醒可能又会出现一阵子 |
| SSL.com 的云签名 | 按月或按年 | 保证能扣款 |

- **已经发出去的版本不受影响**，证书过期后照样能装、能用。（[Apple](https://developer.apple.com/cn/help/account/certificates/create-developer-id-certificates/)；[微软](https://learn.microsoft.com/windows/win32/seccrypto/time-stamping-authenticode-signatures)，2026-07-17）
- 证书过期后，打包会停下来报错，不会发出没签好的版本。
- 办好以后，马上在日历上设一个提醒。

## 打包报错了

点进那次运行，看红色的那一步。

| 日志里写着 | 怎么办 |
|---|---|
| 缺少、没有设置完整、不是完整的 Base64、打不开证书 | 照它说的补上，或者重新填。`WINDOWS_SIGN_STORETYPE` 在 Variables 页，其余的在 Secrets 页 |
| 没有可用的 Developer ID Application 证书 | 重做 macOS 第 2 步 |
| Apple 不接受公证用的 API 密钥 | 看它上面 Apple 的话。有 `agreement`：登录 <https://developer.apple.com/account>，同意新的协议，再点「Re-run jobs」。没有：核对三个值，确认用的是「团队密钥」 |
| 公证没有通过，或者一小时内没有结果 | 看它上面 Apple 的话。有 `Invalid`：把日志交给写代码的人。没有：过一天点「Re-run jobs」 |
| Furci.exe 的签名证书不能用 | 看证书有没有过期，过期了就换新的。没有过期就再运行一次，可能是没取到发证机构的资料 |
| Furci.exe 签名失败 | 看它上面 `jsign` 的话，对照下面几行 |
| Certum authentication failed | 邮箱或种子不对。重新激活过 SimplySign，就要填新二维码里的种子。30 秒内打包两次也会这样，再运行一次 |
| alias option must be set | 账号里有几张能用的证书，续期时会这样。括号里是它们的编号，把新证书的填进 `WINDOWS_SIGN_ALIAS` |
| Invalid OTP、Empty key | SSL.com 的 secret code 不对或者没填，重新填 `WINDOWS_SIGN_KEYPASS` |
| Unable to complete the timestamping | 盖时间戳的服务器没有回应，过一会儿再运行一次 |
| 别的 | 先再运行一次。还不行，把日志交给写代码的人 |

## 万一泄露了

- **macOS 证书**：撤销以后，用它签的版本都打不开，[已经装好的也一样](https://developer.apple.com/cn/help/account/certificates/create-developer-id-certificates/)。所以先换新证书，发一个新版本，等用户更新了，再[写信请 Apple 撤销旧的](https://developer.apple.com/support/certificates/)。发现有人在冒用，就不要等。
- **公证用的钥匙**：在「用户和访问 → 集成 → 团队密钥」里点「编辑」，选中它，点「撤销密钥」，再做一把。
- **Certum、SSL.com**：改掉密码，联系它们把证书作废，再办一张。

换好以后，到 GitHub 重新填一遍。

## 预置 IP 的安装包

用 `scripts/bundle-ip.sh` 做的安装包没有签名，用户看到的提醒和今天一样。拿签好的文件来做也不行：它会改动文件，签名就失效了。想让客户也用上签名的版本，就发正式的安装包，另外发一个激活码。
