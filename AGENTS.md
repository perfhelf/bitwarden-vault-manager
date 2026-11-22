# Bitwarden Vault Manager（GoVault 个人增强版）项目长期记忆

> **唯一真值文件**：本文件为 `/Users/User/Documents/tools/bitwarden` 的长期架构记忆与开发纪律真值；`CLAUDE.md` 与 `GEMINI.md` 均指向本文件。

---

## 1. 项目定位与演进背景

- **本地路径**：`/Users/User/Documents/tools/bitwarden`
- **GitHub 远端（`origin`）**：`https://github.com/perfhelf/bitwarden-vault-manager.git`（主分支：`main`）
- **本地全量备份**：`/Volumes/大容量储存/github/bitwarden.git`（通过 `lgit push` 维护双端一致）
- **上游项目**：[`txchen/govault`](https://github.com/txchen/govault)（MIT License，完整保留原 `LICENSE` 与原作者版权归属）
- **演进记录**：
  1. **旧版（Web 版，已退役）**：原为 Vite/JS 前端 + Cloudflare Pages Functions，曾托管于 `https://bitwarden.xuebz.com`。已于 `2026-11-22` 彻底下线并清空 Cloudflare Pages 项目 `bitwarden-vault-manager`、自定义域与 DNS CNAME；最后一版源码保留在只读标签 `archive/web-v1`（`bb8ffa2`）。
  2. **现役版（原生 Go 桌面端，独立维护）**：`2026-11-22` 基于上游 `txchen/govault`（基线 `277686dc`）完整迁入 8 大增强模块与 6 语言/RTL 集成版（合入提交 `9096df9`）。
  3. **上游沟通结论**：
     - [`txchen/govault#1`](https://github.com/txchen/govault/issues/1)：上游作者认可代码规范与安全不变量，但出于密码管理器逐行代码审计成本，现阶段不接收外部功能 PR；作者表示 `API Key 登录` 与 `i18n` 已在其官方 Roadmap 中并将参考 `perfhelf/govault` 分支自行实现。
     - [`txchen/govault#3`](https://github.com/txchen/govault/issues/3)：已提交统一 Feature Request Issue，完整陈述大密码库日常治理工作流需求并附本仓与参考 Fork 链接。
     - 公开 Fork `https://github.com/perfhelf/govault` 保留不动，方便上游参考与后续比对。
  4. **当前维护方针**：以**自用与独立维护个人增强版**为主；未来如需吸收上游 `txchen/govault` 的安全修复或底层改进，应按需 cherry-pick / 审慎合并，严禁粗暴覆盖本仓已有增强特性。

---

## 2. 已集成的 8 大增强能力（详见 `docs/PR-ROADMAP.md`）

1. **Personal API Key 登录 + 官方服务器预设**：支持 `grant_type=client_credentials`（Master Password 仅本地派生验证），登录页提供 `bitwarden.com` / `bitwarden.eu` 快捷填充（遵循 `ReSignInServer` 锁定）。
2. **加密便携 `.gvprofile` 登录配置**：AES-GCM + Argon2id/PBKDF2 容器，支持拖拽与文件选择器导入导出，严禁存放 Master Password，`DisallowUnknownFields`，导出权限 `0600`。
3. **多选与批量操作**：覆盖主 Vault 列表、回收站、Dead URLs 与 Duplicates 视图，支持批量移入文件夹（共享 `batch-folder-dialog`）、批量移入回收站、恢复与确认后永久删除。
4. **增强本地 Vault Health 与无法解密条目修复**：100% 本地加权 0–100 分、9 项检查、活跃登录 Passkey（`Fido2Credentials[i].Unreadable`）损坏检测、无法解密条目诊断弹窗（`health-unreadable-dialog`）、单条服务端 `RefetchCipher` 重拉恢复、个人无法解密条目直接移入回收站（自动忽略回收站中无法解密条目）。
5. **智能登录去重与安全合并**：Exact / Same-Site 本地分析、Same-Site 按用户名子分组 + 条目级复选框（未勾选保留条目显示 `Untouched`）、页内搜索、反选、单组合并（`Merge Group`）、合并后自定义标题、可选基础域名 URI 简化，并与 Batch Ops 联动。
6. **可选本地网站可达性扫描（`Website Check`）**：严格手动触发，仅探测 origin（`scheme://host[:port]/`），跳过主流域名与内网/环回地址，支持勾选后批量移动/移入回收站。
7. **6 语言本地化与完整逻辑 RTL**：内置 `en`、`zh-CN`、`fr`、`de`、`es`、`ar`（`internal/vaultcore/i18n/locales/*.json`，当前共 **854** 键全对齐），运行时无重启切换，阿拉伯语完整 RTL 镜像。
8. **列表排序、快捷筛选、非机密扩展搜索与外观/Demo**：
   - 4 种排序（名称 A–Z / Z–A、最近/最早修改）；
   - 7 项 AND 快捷筛选胶囊（`Has Passkey`、`Has TOTP`、`No URL`、`No Folder`、`HTTP`、`Weak PW`、`Empty PW`）；
   - 非机密扩展搜索（非隐藏 Custom Fields、Card 品牌/持卡人/卡号后 4 位、排除 SSN/Passport/License 的 Identity 字段、SSH Fingerprint/PublicKey）；
   - 列表行 Passkey 图标、Settings/登录页主题覆盖（`system` / `light` / `dark`）、独立 Demo 体验窗（`OpenDemoWindow()`）。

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
   - 所有网络/后台异步任务必须受 `SessionContext`、`LockGeneration()`、`SyncOffline`、`LocalOnly` 守卫，锁屏/登出/切路由时清空临时状态与勾选集。
4. **i18n 与 RTL 硬约束**：
   - 任何新增用户可见文案必须使用 `m.T` / `m.Tf`，并同步补齐 `internal/vaultcore/i18n/locales/{en,zh-CN,fr,de,es,ar}.json` 全部 6 个文件，保持键名与 `fmt` 占位符完全一致。
   - UI 布局**严禁**使用物理方向 Tailwind 类（`pl-`、`pr-`、`ml-`、`mr-`、`left-`、`right-`、`text-left`、`text-right`），统一使用逻辑类（`ps-`、`pe-`、`ms-`、`me-`、`start-`、`end-`、`text-start`、`text-end`）及 `rtlSVG` / `rtlIcon`。
   - 禁止破坏既有 `TestID`，避免现有 UI 自动化测试失效。

---

## 4. 常用开发、校验与自用打包注意事项

```bash
export PATH="/opt/homebrew/bin:$PATH"

# 格式化检查
test -z "$(gofmt -l .)"

# 全量竞态测试（含 i18n 键/占位符一致性测试）
CGO_ENABLED=0 go test -race -count=1 ./...

# 三端静态检查
CGO_ENABLED=0 go vet ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...

# 快速构建验证
CGO_ENABLED=0 go build -o /tmp/govault ./cmd/govault && rm -f /tmp/govault
```

### ⚠️ 独立自用打包特别提醒（`cmd/govault/nsgo.yaml`）
- 当前 `cmd/govault/nsgo.yaml` 仍沿用上游配置：`id: dev.txchen.govault`、`release.github: txchen/govault`、`updates.automatic: true`。
- 在构建长期自用的 macOS / Windows 安装包前，**务必确认调整 `updates.automatic: false` 或更换独立应用标识与发布源**，防止内置自动更新机制用上游官方原版覆盖我们的个人增强版。

---

## 5. Git 与推送纪律

- **双推要求**：推送前先核对 `git remote -v` 确认为 `perfhelf/bitwarden-vault-manager`，先云端保护性推送 `git push origin main`，再同步执行本地外置盘全量推送：
  `python3 ~/.claude/hooks/local_github_push.py push /Users/User/Documents/tools/bitwarden -m "<提交说明>"`
- **提交安全红线**：严禁将 `.env*`、个人密钥、`.gvprofile` 实盘文件或 `.claude-guardian/` 提交至 Git。
