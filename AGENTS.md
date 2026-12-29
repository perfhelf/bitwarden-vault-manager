# Bitwarden Vault Manager（GoVault Plus 个人增强版）项目长期记忆

> **唯一真值文件**：本文件为 `/Users/User/Documents/tools/bitwarden` 的长期架构记忆与开发纪律真值；`CLAUDE.md` 与 `GEMINI.md` 均指向本文件。

---

## 1. 项目定位、独立身份与演进背景

- **本地路径**：`/Users/User/Documents/tools/bitwarden`
- **GitHub 远端（`origin`）**：`https://github.com/perfhelf/bitwarden-vault-manager.git`（主分支：`main`）
- **上游跟踪远端（`upstream`）**：`https://github.com/txchen/govault.git`（MIT License，完整保留原 `LICENSE` 与原作者版权归属）
- **本地全量备份**：`/Volumes/大容量储存/github/bitwarden.git`（通过 `lgit push` 维护双端一致）
- **独立应用身份与禁自动更新铁律**：
  - **应用名称**：`GoVault Plus`（安装路径：`/Applications/GoVault Plus.app`）
  - **Bundle ID**：`dev.perfhelf.govault`（完全独立于上游 `dev.txchen.govault`，数据/缓存目录隔离至 `~/Library/Application Support/dev.perfhelf.govault`）
  - **Keychain 服务隔离**：`GoVault Plus Biometric Unlock`、`GoVault Plus Local Unlock`
  - **macOS 固定签名**：`Apple Development: perfhelf@gmail.com (QTUGSL77JN)`（TeamIdentifier / `clitool.TeamID = "DX2P24R6XF"`，兼容 Apple Development / Developer ID）
  - **彻底移除上游自动更新**：`cmd/govault/nsgo.yaml` 删除 `release:` 与 `updates:` 配置；`cmd/govault/` 与 `cmd/govault/ui/` 零 `github.com/nsgo-dev/nsgo/updater` 导入，彻底移除菜单栏、托盘与设置页的 `Check for Updates` 入口，杜绝任何上游自动更新覆盖个人增强版。
  - **Go Module 路径**：保持 `module github.com/txchen/govault`，避免百处 import 改写，方便后续 `/bitwarden 合并更新` 增量吸收上游更新。
- **演进记录**：
  1. **旧版（Web 版，已退役）**：原为 Vite/JS 前端 + Cloudflare Pages Functions（`archive/web-v1` / `bb8ffa2`），已于 `2026-11-22` 下线。
  2. **v0.3.1 个人增强版（归档标签 `archive/personal-v0.3-pre-merge`）**：`2026-11-22` 基于上游 `277686dc` 迁入 8 大增强模块与 6 语言/RTL。
  3. **现役版（GoVault Plus v1.0.0 · 个人增强版）**：`2026-12-29` 起启用独立 `1.0.0` 版本号，继续锚定 MIT 许可的上游 `txchen/govault` `v0.9.5`（NSGo `v0.5.0`、Go `1.27.4`，严格排除 `0723d8c` 起的 `LicenseRef-MITNC-1.0` 提交），干净合入 MIT 提交 `4009342`（SSH 锁屏签名自动生物识别解锁）与 `506a709`（详情操作按钮 Tooltip 与动态收藏文案），补齐 4 处 `@zombie-exempt` 豁免及官方 Bitwarden `/core` 协议雷达；此前于 `2026-12-07` 完成合并至 `v0.9.5` 并完整保留全部个人独占增强与安全回退修复。
- **日常维护技能**：使用 `/bitwarden`（`/bitwarden status`、`/bitwarden 合并更新`、`/bitwarden snapshot`、`/bitwarden install`）按自适应退让/保留策略跟踪上游更新。

---

## 2. 自适应功能矩阵（保留个人独占 vs 采纳上游原生）

### 保留并维护的 10 项个人独占优势
1. **Personal API Key GUI 登录**：基于上游 `api.Client.LoginAPIKey` 补齐 `state.Service.LoginWithAPIKey` 与登录页 Password/API Key 双模式切换（Master Password 仅本地派生验证，绝不外发）。
2. **`.bwcred` 直接拖拽一键登录 + 加密便携 `.gvprofile` 登录配置**：`internal/vaultcore/loginprofile`（`bwcred.go` 完整兼容 `archive/web-v1` PBKDF2-HMAC-SHA256 + AES-256-GCM Base64/原始二进制格式，空 `serverUrl` 自动映射 Bitwarden US 官方云，拖入即自动切换 API Key 模式并一键登录、绝不落盘明文；`profile.go` 保留 `.gvprofile` AES-GCM + Argon2id/PBKDF2 口令加密容器与设置页导出），登录页全窗与虚线拖拽区及文件选择器统一自动识别两种格式。
3. **macOS 原生满屏双栏登录界面 + 10 语言 `GoVault Plus` 品牌**：`cmd/govault/ui/login.go`（`desktopLoginScreen`、`desktopLoginSidebarWidth`、`loginLeftPanel`、`loginDropZone`、`loginRightFormPanel`）采用无悬浮卡片、无外侧灰边的全窗口满屏分栏布局（左侧全高 `bg-gv-sidebar` 品牌+虚线拖拽区+快捷操作+底部加密声明，全高 1px 分隔线，右侧全高 `bg-gv-list` 居中表单，含 `<740px` 窄窗自适应，覆盖 `1100×720`/`900×560`/`932×1058` 零裁切验收），并全量更新 10 语言用户可见文案为 `GoVault Plus`。
4. **增强本地 Vault Health（0–100 评分 + 10 项检查 + 无法解密修复）**：在保留上游 5 项检查（复用/弱密码/过期卡片/HTTP/重复分组）基础上，叠加 0–100 加权评分与高中低风险分布、空密码、超 1 年未换密码、缺 URL、缺标题、活跃登录 Passkey 损坏检测（`Fido2Credentials[i].Unreadable`）、诊断弹窗（`health-unreadable-dialog`）、单条 `RefetchCipher` 重拉恢复与个人无法解密条目软删入回收站，并在重复分组提供直达智能去重入口。
5. **智能登录去重与安全合并（`RouteDedup`）**：`internal/vaultcore/dedup` + `cmd/govault/ui/dedup.go` — 100% 本地纯内存分析，Exact / Same-Site 分组、Same-Site 按用户名子分组与条目级勾选（未勾选标记 `Untouched`）、页内搜索、反选、自定义标题、URI 简化、Path A 纯删 / Path B 安全合并（保留 Passkey/TOTP/附件/备注），冗余条目一律软删至回收站，并联动批量移入文件夹与批量移入回收站。
6. **可选本地网站可达性扫描（`RouteURLCheck`）**：`internal/vaultcore/urlcheck` + `cmd/govault/ui/urlcheck.go` — 严格手动触发，仅探测 origin（`scheme://host[:port]/`），跳过主流大站与内网/环回地址，支持单条/批量移入文件夹与移入回收站，锁屏/登出立即清空结果。
7. **非机密扩展搜索安全加固**：修正上游 `v0.9.5` `internal/vaultcore/state/search.go` 的安全回退——严禁索引隐藏自定义字段、完整卡号、CVV、SSN/护照/驾照号或 SSH 私钥；仅索引非隐藏字段、卡品牌/持卡人/卡号后 4 位、非机密身份字段与 SSH 公钥/指纹。
8. **7 项可折叠 AND 快捷筛选胶囊**：`Has Passkey`、`Has TOTP`、`No URL`、`No Folder`、`HTTP`、`Weak PW`、`Empty PW`（`weak-pw`/`empty-pw` 严格遵守 `effectiveHidePasswordLocked`）。
9. **登录页独立 Demo 体验窗**：`DesktopShell.OpenDemoWindow()` + `PlatformHooks.OpenDemo` + 登录页 `Try Demo Vault` 入口。
10. **永久安全与架构守卫（`M0`/`M6`/`M9`/`M10`）**：`/bitwarden` 技能 `module_manifest.json` 与 `bitwarden_upgrade.py audit-identity` 永久守卫独立身份/禁自动更新、非机密搜索、`.bwcred` 拖拽登录与 macOS 满屏双栏登录 UI。

### 已由上游 v0.9.5 完整吸收并平滑退让采纳的原生能力
- 官方服务器预设（US / EU / Self-hosted，`login.go`）
- 主列表与回收站多选批量操作（`selection.go`，`dedup.go`/`urlcheck.go` 通过共享 `toolfolder.go` 复用 `MoveCiphers`/`SoftDeleteCipher`）
- NSGo 原生 10 语言 ICU YAML 本地化（`cmd/govault/locales/{en,de,es,fr,ja,ko,pt-BR,ru,zh-Hans,zh-Hant}.yaml`）
- 列表 4 种排序（`listsort.go`）、列表行 Passkey 徽标、外观主题覆盖（`system`/`light`/`dark`）

---

## 3. 架构与安全不变量（开发铁律）

改动任何代码必须严格遵守以下红线：

1. **零 CGO & 零多余依赖**：所有测试、检查与构建统一 `CGO_ENABLED=0`；无必要不新增 `go.mod` 依赖。
2. **包边界隔离**：
   - `internal/vaultcore/...` **严禁**引入 `nsgo` 或任何 GUI 包。
   - `internal/vaultcore/health` 与 `internal/vaultcore/dedup` **严禁**发起任何网络请求（保持 100% 本地纯内存执行）。
3. **机密与权限边界**：
   - 扩展搜索**严禁**索引隐藏自定义字段、完整卡号、CVV、SSN/护照/驾照号或 SSH 私钥。
   - `weak-pw` / `empty-pw` 筛选**必须**尊重 `HidePassword`（`effectiveHidePasswordLocked`），杜绝组织隐藏密码的旁路探测。
   - 只读组织条目（`ReadOnly`）与 `HidePassword` 条目禁止批量修改或去重合并；去重冗余条目一律软删至回收站（`SoftDeleteCipher`），严禁硬删。
   - 所有网络/后台异步任务必须受 `SessionContext`、`LockGeneration()`、`SyncOffline`、`LocalOnly` 守卫，锁屏/登出/休眠时清空临时状态与勾选集。
4. **身份与自动更新禁令**：
   - 严禁重新引入 `github.com/nsgo-dev/nsgo/updater`、`dev.txchen.govault`、`release.github: txchen/govault` 或 `updates.automatic: true`。
5. **10 语言 i18n 硬约束**：
   - 任何新增用户可见文案必须写入 `cmd/govault/locales/en.yaml` 及全部 9 份翻译 YAML（`de`, `es`, `fr`, `ja`, `ko`, `pt-BR`, `ru`, `zh-Hans`, `zh-Hant`），运行 `CGO_ENABLED=0 go tool nsgo i18n ./cmd/govault` 重新生成 `catalog_gen.go`，并确保 `go test ./cmd/govault/locales/...`（含 `TestEveryMessageIsUsed`）100% 通过。
   - 禁止破坏既有 `TestID`，避免现有 UI 自动化测试失效。

---

## 4. 常用开发、校验与自用打包命令

```bash
export PATH="/opt/homebrew/bin:$PATH"

# 1. 格式化检查
test -z "$(gofmt -l .)"

# 2. 重新生成 10 语言 catalog（修改 locales/*.yaml 后运行）
CGO_ENABLED=0 go tool nsgo i18n ./cmd/govault

# 3. NSGo 配置与目录检查
CGO_ENABLED=0 go tool nsgo check ./cmd/govault

# 4. 全量竞态测试（含 i18n / 安全 / UI 自动化测试）
CGO_ENABLED=0 go test -race -count=1 ./...

# 5. 三端静态检查
CGO_ENABLED=0 go vet ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...

# 6. 构建 macOS ARM64 应用包并固定签名安装到 /Applications/GoVault Plus.app
./scripts/build-release.sh -target macos_arm64
APP="dist/GoVault Plus-1.0.0-macos_arm64/GoVault Plus.app"
codesign --force --options runtime --sign "465729F023567E4D0089477C3D5B9EF0F039EBE9" "$APP/Contents/MacOS/gv"
codesign --force --deep --options runtime --sign "465729F023567E4D0089477C3D5B9EF0F039EBE9" "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"
```

---

## 5. Git 与推送纪律

- **双推要求**：推送前先核对 `git remote -v` 确认为 `perfhelf/bitwarden-vault-manager`，先云端保护性推送 `git push origin main`，再同步执行本地外置盘全量推送：
  `python3 ~/.claude/hooks/local_github_push.py push /Users/User/Documents/tools/bitwarden -m "<提交说明>"`
- **提交安全红线**：严禁将 `.env*`、个人密钥、`*.bwcred` / `*.gvprofile` 实盘文件或 `.claude-guardian/` 提交至 Git（均已加入 `.gitignore`）。
