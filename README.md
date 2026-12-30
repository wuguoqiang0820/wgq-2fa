# `@wgq/dsh-2fa`

DeepSeek Harness (DSH) 本地强加密双因素认证（2FA）令牌管理与验证器插件（零运行时外部依赖、零启动开销）。

## 核心能力

- **全标准 2FA 动态码引擎（零依赖）**：
  - 完整实现 **RFC 4648 Base32**、**RFC 4226 HOTP** 与 **RFC 6238 TOTP**（支持 `SHA1` / `SHA256` / `SHA512`、6/7/8 位验证码与 5–300 秒自定义周期）；
  - 原生支持 **Steam Guard 5 位字母数字令牌**；
  - 实时倒计时圆环、点击一键复制、下一周期验证码预览、隐私防窥遮罩、星标置顶、分组与搜索过滤、时钟偏移自校验。
- **二维码识图、批量导入与恢复码追踪**：
  - 新增弹窗与导入页支持**上传二维码图片、拖拽图片、以及直接 `Ctrl+V` 粘贴截图**（纯本地解码，支持 PNG/JPG/WebP 及透明背景/暗色反色二维码，无需外部依赖）；
  - 新增弹窗粘贴 `otpauth://` 自动解析填充；
  - 原生支持多行 `otpauth://` 与 **Google Authenticator `otpauth-migration://offline?data=...`**（内置轻量 Protobuf 解析器）Dry-Run 预览与去重批量导入；
  - 每条令牌支持独立保存备用恢复码，支持逐条复制并标记「已用 / 恢复可用」。
- **凭据中心 (`wgq-auth`) 独立加密分片同步与可选二次口令**：
  - 自动发现已安装的 `@wgq/dsh-auth`（`wgqAuth` Cordis 服务），复用已配置的 GitHub 私有仓库、PAT 与私库强制门禁，将 2FA 密钥同步至独立分片 **`dsh-2fa.enc.json`**（与 `vault.enc.json` 物理隔离，且 AAD 强绑定 `shard:2fa` 命名空间）；
  - 支持两种云端保护模式：**共享私库口令（单层强加密，新电脑安装插件后打开即自动恢复）** 与 **独立 2FA 二次口令（真双层 `scrypt + HKDF-SHA256 + AES-256-GCM` 加密，防止与密码库单点失守）**；
  - 多机冲突自动合并：基于条目 `updatedAt`、删除墓碑（`deletedIds`）、HOTP 计数器单调递增及恢复码已用状态黏性保留，增删改自动推送、打开面板自动拉取。
- **本地强加密存储与便携加密备份**：
  - 默认采用本机 `0600` 封装密钥 + `HKDF-SHA256` + `AES-256-GCM`（完整头部 AAD 完整性校验），**免登录直入**；
  - 可随时在「安全与策略」中开启 **主加密口令保护**（`scrypt N=65536, r=8, p=1` + `HKDF-SHA256` + `AES-256-GCM`）及空闲自动锁定，锁定或插件卸载时自动清零内存密钥；
  - 支持用独立口令导出/恢复 `.enc.json` 便携强加密备份文件，安全跨机迁移。
- **零耦合 Cordis 服务注入 (`wgq2fa` v1) 与安全治理**：
  - 通过 `ctx.provide('wgq2fa', service)` 向消费插件提供 `getStatus()`、`listEntries()`、`generateCode()`、`verifyCode()`；
  - 完整保留 DSH 官方 Web 准入保护（`ctx.connection.admit` fail-closed）；列表与实时取码接口永不泄露原始 Base32 密钥或恢复码；默认拦截 `origin: 'agent'` 的动态取码请求；敏感查看与跨插件取码全量写入脱敏审计日志 (`~/.dsh-2fa/audit.jsonl`)。

## 目录结构

```text
wgq-2fa/
├── index.js                 # DSH Host 插件入口（挂载 wgq2fa 服务与 /2fa/api）
├── client.js                # DSH Web 前端面板（基于 @wgq/workbench-ui）
├── cordis.patch.yml         # DSH Bundle 延迟挂载补丁
├── icon.svg                 # 插件图标
├── locale/{zh,en}.json      # 多语言元信息
├── lib/
│   ├── otp.js               # RFC 4648/4226/6238 + Steam + otpauth + Google Migration 解析
│   ├── qr-decode.js         # 纯本地二维码解码器（内置 Apache-2.0 jsQR）
│   ├── crypto.js            # scrypt + HKDF-SHA256 + AES-256-GCM 信封与便携加密备份
│   ├── vault-store.js       # 规范化、去重指纹、原子落盘与本地封装密钥解析
│   ├── session-manager.js   # 会话锁定/解锁、主口令切换、CRUD、批量导入、备份恢复与云分片同步
│   ├── auth-bridge.js       # 零耦合 wgqAuth Cordis 服务探测与状态订阅桥接
│   ├── service.js           # Cordis wgq2fa v1 跨插件受控服务
│   ├── api-router.js        # /2fa/api HTTP 路由（fail-closed 准入）
│   ├── admission.js         # DSH ctx.connection.admit 适配器
│   ├── audit-log.js         # 0600 脱敏 JSONL 审计日志
│   └── paths.js             # ~/.dsh-2fa 数据目录路径解析（支持 DSH_2FA_DIR）
├── scripts/
│   ├── sync-ui.mjs          # 同步 @wgq/workbench-ui 样式至 client.js (.tfa-*)
│   ├── lint-ui.mjs          # workbench-ui-lint 机械检查入口
│   └── preview-server.mjs   # 127.0.0.1 本地独立预览服务器
└── tests/                   # Node 原生自动化测试套件
```

## 安装到 DSH Web Profile

```bash
# 从 GitHub 安装（新电脑或凭据中心自动恢复使用此便携地址）
dsh plugin --profile web add github:wuguoqiang0820/wgq-2fa

# 本地开发链接安装
dsh plugin --profile web add link:/home/wuguoqiang/orca/projects/wgq-2fa
```

## 测试、UI 校验与本地预览

```bash
# 同步 @wgq/workbench-ui 样式（仅在升级 UI kit 后需要）
npm run sync:ui

# UI 规范检查
npm run lint:ui

# 运行完整测试套件（含 UI 校验）
npm test

# 启动本地独立预览（默认 http://127.0.0.1:4280）
npm run preview
```
