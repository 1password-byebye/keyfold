# Keyfold 命令行设计

[命令行客户端](../core/cli/src/) `kfold` 通过本机加密通道请求桌面端执行操作。桌面端管理解锁会话、发起审批和解析凭据。用户行为见[命令行](product.md#命令行)，授权分级、限速、脱敏和吊销条件见[命令行授权](security.md#命令行授权)。

## 本地传输

[传输层](../core/cli/src/transport.rs)使用本机进程间通信，无需开放 TCP 或 HTTP 端口。

| 平台 | 传输链路 | 隔离方式 |
| --- | --- | --- |
| macOS | `kfold` 启动 `Keyfold.app/Contents/MacOS/KeyfoldMac --cli-relay`，经标准输入输出转发到沙盒容器中的 `Library/Caches/kf-cli.sock` | 套接字权限 `0600`。转发进程只传递帧，`kfold` 在沙盒外执行用户命令 |
| Windows | `kfold.exe` 连接 `\\.\pipe\keyfold-cli-v1-<user>-<tag>` | `PIPE_REJECT_REMOTE_CLIENTS`、当前用户 SID 的 DACL 和 `GetNamedPipeClientProcessId` 校验 |
| Linux 测试 | `$XDG_RUNTIME_DIR/kf-cli-<tag>.sock`，或用 `KEYFOLD_CLI_IPC` 指定 Unix 套接字 | 套接字权限 `0600` |

## KFCLI1 握手与帧

每帧由 4 字节小端 `u32` 长度和 UTF-8 JSON 组成，最大 1 MiB。每个命令建立一次临时 ECDH P-256 会话。客户端发送 `hello`，宿主返回 `hello_ok`。

```json
{"v":1,"type":"hello","protocol":"KFCLI1","client_epk_b64":"...","client_nonce_b64":"..."}
```

```json
{"v":1,"type":"hello_ok","protocol":"KFCLI1","host_epk_b64":"...","host_nonce_b64":"...","sas_code":"123 456"}
```

双方以共享秘密和握手数据计算 HKDF-SHA-256 输出。具体编码见 [Rust 通道](../core/native-host/src/tunnel.rs)与 [Swift 通道](../apps/apple/Sources/KeyfoldCore/CLITunnel.swift)。

```text
transcript_salt = SHA-256("keyfold/v1/cli-tunnel/kfcli1" || client_epk || host_epk || client_nonce || host_nonce)
c2h_key     = HKDF-Expand(info = "keyfold/kfcli1/cli-to-host",    len = 32)
h2c_key     = HKDF-Expand(info = "keyfold/kfcli1/host-to-cli",    len = 32)
pairing_key = HKDF-Expand(info = "keyfold/kfcli1/cli-pairing-v1", len = 32)
sas_code    = u32_be(HKDF-Expand(info = "keyfold/kfcli1/sas-code", len = 4)) % 1_000_000
```

客户端核对 `sas_code`。后续帧使用 AES-256-GCM 和 12 字节随机 nonce。认证数据由 `KFCLI1|`、方向 `C2H` 或 `H2C`、分隔符 `|` 和 8 字节大端序号组成。两个方向的序号分别从 1 开始逐次加 1，乱序或重放时断开。

## 审批和租约

操作需要确认时，宿主先发加密的等待通知。`kfold` 向 `stderr` 提示等待，按审批窗口延长读取超时，把 `stdout` 留给命令结果。

```json
{"id":"r_1","pending":true,"state":"awaiting_approval","timeoutSec":60,"reason":"biometric_or_password"}
```

审批结束后，宿主发送同一请求 ID 的结果。成功响应携带 `ok=true` 和 `data`，拒绝响应携带 `ok=false` 和 `error`。连接中断时取消待处理的审批。

`kfold auth` 通过 `create_session` 请求短期租约。请求包含 `vaults`、`items`、`allow`、`allowCommands` 和 `ttlSec`。宿主在内存中维护租约，批准后向调用方返回 `kfs_<64-hex>` 格式的令牌。客户端通过 `KEYFOLD_SESSION` 将令牌带入后续请求。桌面端可列出和吊销租约。

### 改动条目

`save_item` 新建条目，其他请求用 `item` 和可选的 `vault` 指定已有条目。每次都要在桌面端确认，不受授权窗口和租约影响。

| 请求 | 可以指定的条目 | 结果 |
| --- | --- | --- |
| `update_item` | 使用中 | 按 `set` 和 `clear` 修改字段，返回 `saved`、`changed` 和 `item` |
| `archive_item` | 使用中 | 存档，返回 `item` |
| `delete_item` | 使用中、已存档 | 移到「最近删除」，返回 `item` |
| `restore_item` | 已存档、最近删除 | 恢复，返回 `item` |

```json
{"id":"r_1","op":"update_item","item":"GitHub","set":{"username":"alice","domains":["github.com"]},"clear":["notes"]}
```

[编辑规则](../core/migration/src/item_edit.rs)定义每个字段适用的条目类型、能否清空和是否保密，并算出保存内容和确认窗口要显示的改动。新建条目也按这份规则检查和显示。`kfold` 用同一份规则检查命令，Windows 直接调用，Mac 使用 `keyfold_plan_item_edit` 和 `keyfold_describe_new_item`。请求不能指定的内容由宿主原样带过，包括验证码、通行密钥、SSH 密钥和自定义字段。

宿主按以下顺序处理：

1. 在租约范围内找到唯一条目，算出改动。保险库锁定时无法说明将改动什么，直接返回 `vault_locked`。
2. 显示保险库、条目和改动，等待确认。没有实际变化时不保存，按 `item_list` 授权后返回 `saved: false`。
3. 批准后按 ID 重新读取并核对租约、版本和保险库，与确认窗口显示的不同则不保存。
4. 用桌面端的保存入口写入新版本。编辑只接在已显示的版本之后，旧版本仍在加密历史中，已有的冲突也保留。存档、删除和恢复会结束冲突，所以要求用户先在桌面端选择版本。恢复多台设备各自删除过的条目时，也只接在已显示的版本之后，其他有内容的版本留作冲突。

| 错误码 | 含义 |
| --- | --- |
| `item_changed` | 等待确认时条目已变化。重新运行命令，确认窗口会显示最新内容 |
| `desktop_only` | 字段被隐藏，连接地址含有命令行无法表示的部分，或条目有冲突版本，需要在桌面端处理 |
| `approval_timeout` | 60 秒内无人确认。用户拒绝，或等待时保险库被锁定，返回 `approval_denied` |

`item_list` 的 `state` 可以是 `active`、`archived` 或 `deleted`，默认 `active`，响应带回实际使用的值。旧版桌面端不带回 `state`，`kfold` 会提示更新，不会把使用中的条目当作已删除的条目列出。

### 空闲计时

需要授权的操作成功后，宿主重新开始桌面端的[空闲计时](architecture.md#桌面空闲锁定与浏览器解锁请求)。`status`、`lock`、`generate_password`、`list_sessions`、`revoke_session` 和失败的请求不计。空闲到期后保险库锁定，授权窗口和租约一并清除，下次请求需要重新授权。

## 字段引用

```text
kfold://<vault>/<item>/<field>
kfold://<vault>/<item>/<section>/<field>
```

保险库和条目可使用名称或 UUID。路径支持百分号编码，空格可写为 `%20` 或在双引号内保留。自定义字段按 `<section>/<label>` 或唯一的 `<label>` 匹配。

| 类型 | 内置字段 |
| --- | --- |
| 通用 | `username`、`password`、`domain`、`notes`、`totp` |
| `apiCredential` | `access_key`、`secret_key`、`provider`、`endpoint`、`env_prefix`、`scope`、`expires_at` |
| `server` | `host`、`port`、`ssh_private_key`、`ssh_public_key`、`jump_host` |
| `database` | `engine`、`host`、`port`、`database`、`ssl_mode`、`dsn` |

### 数据库连接

[数据库参数解析](../core/migration/src/providers/database.rs)为 `kfold --json item get`、`kfold://` 引用和环境变量提供同一份主连接数据。`devMeta.host` 和 `devMeta.port` 分别对应主机与端口，`devMeta.dbScheme` 单独记录协议。`rediss://cache.example:6380/2` 对应 `cache.example`、`6380` 和 `rediss`。多主机地址保留各自端口，和 `mongodb+srv` 一样不设置全局端口。

- 优先使用用户明确写出的协议。无法识别时，`dbScheme`、`dsn` 和 `DATABASE_URL` 保留原协议，不补默认端口，不沿用旧的隐藏引擎。仅当未指定协议且无法从引擎确定时，`dbScheme` 才留空，命令行沿用 `postgresql` 兜底值。
- 授权读取 `dsn` 或注入 `DATABASE_URL`、`DB_PORT` 和 `DB_NAME` 时，按[连接规则](product.md#导入连接)补齐受保护的主连接参数。备用地址和未确定主次的配置不参与补全。
- 受保护的连接参数冲突或所需端口无效时，可单独读取账号和密码，停止生成连接目标、SSH 命令或数据库连接串。库名、端口或引擎与地址冲突时，仍可单独读取明确填写的字段，不从冲突地址补全。

## 桌面端分发

- macOS 的 [DMG 构建脚本](../scripts/build-mac-dmg.sh)将沙盒外运行的 `kfold` 放入 `Keyfold.app/Contents/Resources/bin/kfold`。桌面端一键安装时创建 `/usr/local/bin/kfold` 软链接，这个目录默认就在 PATH 中。客户端通过可执行文件的实际路径定位同包的 `Contents/MacOS/KeyfoldMac`。
- Mac 主应用在沙盒内，不能申请管理员权限，链接由应用内的 [XPC 服务](../apps/apple/KeyfoldMac/CLIInstaller/main.swift)创建。目录不可写时由 macOS 请求管理员密码。安装规则在 [CLIInstall.swift](../apps/apple/Sources/KeyfoldCLIInstall/CLIInstall.swift)，不依赖 `KeyfoldCore`。没有管理员权限的用户可改选其他文件夹。权限约束见[安全规则](security.md#命令行授权)。
- Windows 的[构建脚本](../scripts/build-windows.ps1)通过 `KEYFOLD_BUNDLED_CLI` 将 `kfold.exe` 嵌入桌面程序，同时输出独立文件。安装时释放至 `%LOCALAPPDATA%\Keyfold\bin\kfold.exe`，更新当前用户的 `Path`。
- 开发版安装为 `kfold-debug`，只连接开发版桌面端。直接运行 Cargo 调试构建的 `kfold` 时，不会查找「应用程序」中的正式版，Mac 上需用 `--app` 指定开发版应用。
