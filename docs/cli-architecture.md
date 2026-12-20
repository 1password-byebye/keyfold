# Keyfold CLI (`kf`) 安全与交互架构规范

> **核心定位**：`kf` 是 Keyfold 的本地命令行客户端，用法类比 1Password `op`，并针对 **AI Agent（Claude Code / Codex / Cursor 等）** 的安全威胁模型专门加固。
> 与浏览器扩展一样，`kf` **绝不直接打开密文库或接触 `Secret Key` / `VaultRootKey`**，本质上是与本机运行中的 Keyfold 桌面宿主通信的加密客户端。

---

## 1. 安全不变量

1. **零直接开库**：`kf` 二进制不包含开库逻辑，不读写 `root-key.kfwrap` 或 `.kfobj`。所有解密与密钥生命周期严格留在桌面宿主内存内。
2. **主密码永不经过终端或 Agent**：所有生物识别（Touch ID / Windows Hello）与主密码兜底验证均在**桌面宿主原生界面**完成；即使在无 TTY 的 Agent 子进程中运行，也能直接弹窗确认，且 Agent 无法截获主密码。
3. **与浏览器桥接严格域隔离（`KFCLI1` vs `KFNM1`）**：
   - 独立本地传输端点（独立 Unix Socket / Windows Named Pipe）。
   - 独立密码学域前缀（`KFCLI1` 握手转录、HKDF info、AEAD AAD）。
   - 独立开关（默认关闭，需用户主动开启）与独立授权状态。
4. **默认零明文发现 + 注入运行优先**：
   - `kf item list` / `kf item get` 默认脱敏，仅返回结构化元数据与 `kf://` 引用。
   - `kf run -- <cmd>` 将凭据仅注入子进程环境变量，并对 `stdout`/`stderr` 实施流式秘密脱敏（原值 + Base64 + URL 编码变体替换为 `<concealed by keyfold>`），同时默认剥离 `KEYFOLD_SESSION` 防止子进程越权二次调用。
5. **Fail-Closed 歧义阻断**：当 `kf://<vault>/<item>/<field>` 按名称命中多个 Vault、条目或字段时，宿主严格拒绝并返回 `ambiguous_reference` 及候选 ID，绝不猜测返回第一条。
6. **状态联动清零**：宿主锁定、切换身份、系统休眠或用户点击一键吊销时，所有活跃 CLI 授权窗口与 Agent 租约立即清零失效。

---

## 2. 本地传输与 `KFCLI1` 加密协议

### 2.1 跨平台本地传输（零 TCP/HTTP 端口暴露）

| 平台 | 传输链路 | 安全与沙盒机制 |
| :--- | :--- | :--- |
| **macOS** | `kf`（非沙盒）→ `Keyfold.app/Contents/MacOS/KeyfoldMac --cli-relay`（stdio 盲转发）→ 沙盒容器内 `Library/Caches/kf-cli.sock`（`0600`） | 兼容 Mac App Store App Sandbox，无 TCC 容器访问弹窗，不启动 Dock 图标，CLI 保持非沙盒以正常执行用户命令。 |
| **Windows** | `kf.exe` 直连 `\\.\pipe\keyfold-cli-v1-<user>-<tag>` | `PIPE_REJECT_REMOTE_CLIENTS` + 显式当前用户 SID DACL + `GetNamedPipeClientProcessId` 进程校验。 |
| **Linux / 测试** | `$XDG_RUNTIME_DIR/kf-cli-<tag>.sock` 或 `KEYFOLD_CLI_IPC` 指定 Unix Socket（`0600`） | 仅同用户可读写。 |

### 2.2 帧格式与 `KFCLI1` 握手

- 线缆帧：4 字节小端 `u32` 长度前缀 + UTF-8 JSON，单帧硬上限 `1 MiB`（`1_048_576` 字节）。
- 每次 `kf` 命令建立全新的临时 **ECDH P-256** 密钥协商（前向保密）：
  - Client → Host:
    ```json
    {"v":1,"type":"hello","protocol":"KFCLI1","client_epk_b64":"...","client_nonce_b64":"..."}
    ```
  - Host → Client:
    ```json
    {"v":1,"type":"hello_ok","protocol":"KFCLI1","host_epk_b64":"...","host_nonce_b64":"...","sas_code":"123 456"}
    ```
- 密钥派生（HKDF-SHA-256）：
  - `transcript_salt = SHA-256("keyfold/v1/cli-tunnel/kfcli1" || client_epk || host_epk || client_nonce || host_nonce)`
  - `c2h_key = HKDF-Expand(info = "keyfold/kfcli1/cli-to-host", len = 32)`
  - `h2c_key = HKDF-Expand(info = "keyfold/kfcli1/host-to-cli", len = 32)`
  - `pairing_key = HKDF-Expand(info = "keyfold/kfcli1/cli-pairing-v1", len = 32)`
  - `sas_code = u32_be(HKDF-Expand(info = "keyfold/kfcli1/sas-code", len = 4)) % 1_000_000`
- 加密封装（AES-256-GCM，12 字节随机 Nonce）：
  - AAD（19 字节）：`b"KFCLI1|" || dir ("C2H" | "H2C") || b"|" || seq.to_be_bytes()`
  - 双方严格校验 `seq` 从 1 起单调递增 +1，任何乱序/重放立即断开会话。

### 2.3 两阶段异步审批通知

当请求需要人工认证（Touch ID / Windows Hello / 主密码）时：
1. 宿主先发送一条加密 `enc` 帧：
   ```json
   {"id":"r_1","pending":true,"state":"awaiting_approval","timeoutSec":60,"reason":"biometric_or_password"}
   ```
2. `kf` 收到后向 `stderr` 打印等待提示（绝不污染 `stdout`），并将读超时放宽至审批窗口时长。
3. 若用户在终端按 `Ctrl+C`，连接断开，宿主立即关闭待处理审批弹窗。
4. 用户批准或拒绝后，宿主发送最终加密响应帧：
   ```json
   {"id":"r_1","ok":true,"data":{...}}
   ```
   或
   ```json
   {"id":"r_1","ok":false,"error":"approval_denied","detail":"..."}
   ```

---

## 3. 分级权限、按需认证与 Agent 租约

### 3.1 操作敏感度分级

| 级别 | RPC 操作 | 默认策略 |
| :--- | :--- | :--- |
| **L0** | `status`, `vault_list`, `item_list`, `item_get(reveal=false)`, `generate_password`, `list_sessions`, `lock` | `status` 随时可用（不弹窗）；其余要求宿主已解锁且在授权窗口或租约内，**绝不返回明文凭据**。 |
| **L1** | `resolve_refs(purpose="run")` | 按需触发 Touch ID / 主密码；通过后可在免重复验证窗口（默认 10 分钟）内对同 Vault 连续执行。 |
| **L2** | `resolve_refs(purpose="read"|"inject")`, `item_get(reveal=true)`, `totp`, `create_session` | `create_session` **每次必须新鲜人工确认**；其余在开启“明文读取每次确认”（默认开启）时每次弹窗确认，在 Agent 租约中默认禁止。 |
| **L3** | `save_item` | 每次必须新鲜人工确认（展示目标条目摘要）；Agent 租约默认禁止。 |

### 3.2 Agent 短时最小权限租约（`KEYFOLD_SESSION`）

人类可通过 `eval $(kf auth --vault "Agent-Dev" --allow list,run --ttl 30m)` 向宿主申请一枚**仅驻留宿主内存**的高熵令牌 `kfs_<64-hex>`：
- 限定 `vaults`（白名单）、`items`（可选）、`allow` 能力集合（默认 `list,run`，禁止 `read`/`inject`/`write`）、`allowCommands`（可选命令白名单）、`ttlSec`。
- 持有 `KEYFOLD_SESSION` 的请求**禁止**再调用 `create_session`（防 Agent 自我提权）。
- 桌面端界面实时展示活跃租约并支持一键吊销。

### 3.3 防弹窗轰炸与限速

- **单飞审批队列**：同一时刻仅允许 1 个待审批请求，其余并发请求返回 `approval_busy`。
- **拒绝冷却**：用户拒绝一次审批后，宿主进入 15 秒冷却期（返回 `approval_cooldown`），防止恶意脚本轰炸诱导误触。
- **读取限流**：每分钟超过 20 次凭据解析请求触发 `rate_limited`。
- **零明文审计日志**：宿主在内存中保留最近 100 条访问事件（时间、主体、操作、目标 Vault/条目摘要、结果），严禁记录任何凭据值。

---

## 4. `kf://` 引用规范

```text
kf://<vault>/<item>/<field>
kf://<vault>/<item>/<section>/<field>
```

- `<vault>` 与 `<item>` 支持名称或 UUID（支持标准 percent-encoding，例如空格写作 `%20` 或在双引号中直接传原始空格）。
- 内置标准字段别名（自动映射 Keyfold 5 类凭据与 `DevCredentialMeta`）：
  - 通用：`username`, `password`, `domain`, `notes`, `totp`（实时 6 位动态码）
  - `apiCredential`：`access_key`, `secret_key`, `provider`, `endpoint`, `env_prefix`, `scope`, `expires_at`
  - `server`：`host`, `port`, `ssh_private_key`, `ssh_public_key`, `jump_host`
  - `database`：`engine`, `host`, `port`, `database`, `ssl_mode`, `dsn`
- 自定义字段：按 `sections` 中的 `<section>/<label>` 或唯一 `<label>` 匹配。

数据库的 `kf --json item get` 结果中，`devMeta.host` 和 `devMeta.port` 与对应的 `kf://` 引用一致。`devMeta.dbScheme` 单独记录连接协议。例如 `rediss://cache.example:6380/2` 返回主机 `cache.example`、端口 `6380` 和协议 `rediss`。使用 `mongodb+srv` 或多主机地址时，全局端口留空，多主机的各自端口保留在主机列表中。

用户粘贴了不认识的协议时，`dbScheme`、`dsn` 和 `DATABASE_URL` 保留该协议。用户没写端口就不补默认端口，也不沿用旧的隐藏引擎。只有没有明确协议、也无法从引擎确定协议时，`dbScheme` 才留空，命令行继续使用原有的 `postgresql` 兜底值。

导入时受保护的端口、引擎和库名保留在受保护字段里，普通条目详情和地址编辑器不展示这些值。授权读取 `dsn` 或注入数据库环境变量时，core 按导入和判重时的规则补齐主连接参数，`DATABASE_URL`、`DB_PORT` 和 `DB_NAME` 使用同一份连接。备用地址和未确定主次的多组配置不会自动成为主连接。如果编辑后受保护的连接参数互相冲突，或需要使用的受保护端口无效，命令行仍可读取账号与密码，但不提供连接目标、SSH 命令或数据库连接串。若库名、端口或引擎与保存的数据库地址冲突，仍可单独读取明确填写的字段，不从冲突地址补全连接。

---

## 5. 分发与内置打包（零外部包管理器安装）

为确保用户安装桌面端即可直接使用 `kf`（无需额外从 npm / Homebrew 下载）：

- **macOS（仅通过 DMG 直接分发，不上 Mac App Store）**：
  - 原因：Mac App Store 强制 `.app` 内所有可执行文件启用 App Sandbox，而 `kf` 必须在非沙盒环境下读取用户项目 `.env` 并执行 `kf run -- <cmd>` 子进程。
  - 打包方式：`./scripts/build-mac-dmg.sh` 构建 `Keyfold.app`，并将非沙盒 `kf` 内置到 `Keyfold.app/Contents/Resources/bin/kf`，输出 `dist/macos/Keyfold-macOS-arm64.dmg`。
  - 自动定位与安装：用户可在桌面端「命令行与 Agent」一键创建 `~/.local/bin/kf` 软链（应用升级时 `kf` 自动同步升级）；`kf` 启动时通过 `current_exe().canonicalize()` 自动定位同包 `Contents/MacOS/KeyfoldMac`，即使将 `Keyfold.app` 移动至自定义目录也零配置可用。
- **Windows（单文件独立运行包内嵌）**：
  - 打包方式：`.\scripts\build-windows.ps1` 编译 `kf.exe` 并通过 `KEYFOLD_BUNDLED_CLI` 嵌进 `keyfold-windows.exe`（同时在 `dist\windows\` 输出独立 `kf.exe`）。
  - 一键生效：在桌面端「命令行与 Agent」点击安装，自动释放至 `%LOCALAPPDATA%\Keyfold\bin\kf.exe` 并写入当前用户 `HKCU\Environment\Path`（无需管理员权限）。

