# Keyfold Sync for Synology DSM 7.x

Keyfold 群晖原生套件（`.spk`）将零 unsafe Rust 编写的 [keyfold-syncd](../../server/syncd/) 封装为标准 Synology DSM 7.0+ 套件，作为**绝对零明文、只追加（Append-Only）的多设备盲密文同步中心**。

> 与 iOS、macOS、Android、Windows 客户端共用同一套 Protocol v0 协议（支持客户端锁定态自动盲密文同步）。仅需局域网设备直连的用户无需安装本套件。

## 绝对数据安全边界

1. **零明文强制拦截与空间绑定校验（服务端主动拒收）**：
   - `PUT /v0/spaces/{space}/objects/{id}` 强制校验对象为规范 `KFR1` 认证加密信封、头部 `vault_id` 严格匹配目标匿名空间 `sp_<32-hex>`，且 `SHA-256(body) == id`，主动拒收任何误传明文、畸形截断包或跨空间注入密文。
   - `PUT /v0/spaces/{space}/root-wrap` 强制校验 115 字节规范 `KFW1` 信封且 `vault_id` 与目标空间一致。
   - 提供轻量级 `GET /v0/spaces/{space}/summary`（返回对象数与规范 SHA-256 清单摘要 `object_digest`），供客户端在锁定状态下零明文、低开销快速轮询变更。
   - 服务端永远不知道、也绝不接收保险库主密码、离线应急卡（`KF1-...`）或任何条目明文。
2. **只追加防篡改与全盘完整性巡检**：
   - 协议与管理台**不提供任何删除、清空、覆盖写或远程重置接口**。即使单个设备接入令牌泄露，攻击者也无法覆写或抹除历史密文对象（同内容重传返回 `204`，异内容覆盖直接 `409 Conflict`）。
   - 每次写入先落临时文件 → `fsync` 落盘 → `chmod 0600` → 原子重命名。
   - 管理台支持一键**离线全盘 SHA-256 + `KFR1`/`KFW1` 巡检**，第一时间发现 NAS 磁盘静默损坏或恶意篡改。
3. **数据面与管理控制面严格隔离 + 分设备独立凭证**：
   - **同步数据面**（默认 `127.0.0.1:8443`，配合 DSM 反向代理启用 HTTPS TLS 1.3）：仅开放 `/v0/*`，彻底关闭 `/admin/*`（返回 `403`）。
   - **独立管理台**（`18443`）：使用安装向导里设置的管理台密码登录（只保存 SHA-256，权限 `0600`；留空时自动生成 256-bit 随机密钥），采用 `HttpOnly; SameSite=Strict` 会话 Cookie + `X-Keyfold-CSRF` 双重校验。
   - 每台客户端设备拥有独立的 256-bit `kfd_<64-hex>` 令牌，磁盘仅保存其 `SHA-256` 哈希（`devices.tsv`，权限 `0600`），并支持按匿名空间 `sp_<32-hex>` 隔离与随时吊销。
   - 鉴权失败触发滑动窗口防爆破冷却（每分钟 10 次失败自动 `429 Too Many Requests` 封禁 120 秒），并发连接硬限制为 64。
   - 明确安全边界：移除群晖访问令牌只阻断该设备经由 NAS 同步，**不等于撤销该设备本地已持有的密钥**；若设备遗失，请在可信客户端内执行成员撤销与密钥代次轮换。
4. **DSM 7.x 最小权限沙箱与安全卸载保护**：
   - `conf/privilege` 声明以独立非特权系统账户 `keyfold-sync` 运行（严禁 `root`），新建文件只允许该账户读写（`umask 0077`）。
   - 卸载向导默认勾选**保留全部加密密文数据**，升级与重装不会丢失任何 `.kfobj` 密文对象。
   - 备份归档只含密文，不含设备令牌哈希、管理密码与审计日志。

## 构建 DSM 7.x 原生 SPK 套件

```bash
# 同时静态编译并打包 x86_64（DS923+/DS920+/DS1522+ 等）与 armv8（DS223/DS423/DS124 等）
./scripts/build-synology-spk.sh
```

生成的安装包位于 `dist/synology/`：
- `keyfold-sync-<版本>-x86_64.spk`
- `keyfold-sync-<版本>-armv8.spk`
- `SHA256SUMS.txt`

用 `KEYFOLD_SPK_VERSION`（例如 `0.1.0-0004`）指定版本。每次更新请提高末尾的编号，DSM 才会按升级处理。正式发布的编号[由标签算出](../../docs/release-workflow.md#版本号)。

## 在群晖 DSM 中安装与配置

1. 打开 **DSM 套件中心 → 手动安装**，上传对应 CPU 架构的 `.spk` 文件。
2. 在安装向导中保留推荐的 **仅监听 `127.0.0.1:8443`**（避免明文暴露）。
3. 在 **DSM 控制面板 → 登录门户 → 高级 → 反向代理服务器** 添加 HTTPS TLS 1.3 规则指向 `http://127.0.0.1:8443`（参考 [nginx-reverse-proxy.conf.example](spk/conf/nginx-reverse-proxy.conf.example)），并通过群晖防火墙或 WireGuard / Tailscale 限制仅内网访问。
4. 从 DSM 桌面打开 **Keyfold 同步中心**，用安装时设置的密码登录。安装时留空的，通过 SSH 查看自动生成的密钥：
   ```bash
   sudo cat /var/packages/keyfold-sync/var/admin.secret
   ```
   忘记密码时，可以在升级套件的向导里设置新密码。
5. 在客户端打开「同步设备」，填写反向代理的 HTTPS 地址并点「申请接入」。在管理台「设备」中找到核对码相同的申请，点「批准」，客户端随后自动开始同步。申请只能访问该设备当前的保险库，7 天未处理会自动移除。也可以在管理台生成令牌，手动填到客户端。

## 更新

添加套件来源后，套件中心会提示新版本并负责安装。套件本身不联网检查，也不能更新自己。

1. 打开 **套件中心 → 设置 → 套件来源**，点 **新增**。名称填 `Keyfold`，位置填适合这台 NAS 的地址。管理台的 **设置 → 软件更新** 也会显示这个地址。

   | 机型 | 预览版 | 正式版 |
   | --- | --- | --- |
   | Intel / AMD（x86_64） | `https://1password-byebye.github.io/keyfold/synology/preview/x86_64.json` | `https://1password-byebye.github.io/keyfold/synology/stable/x86_64.json` |
   | ARM64（armv8） | `https://1password-byebye.github.io/keyfold/synology/preview/armv8.json` | `https://1password-byebye.github.io/keyfold/synology/stable/armv8.json` |

2. 有新版本时，在套件中心里点 **更新** 并完成向导。加密数据、已接入的设备和设置都会保留。DSM 7 对所有第三方套件都会提示未经 Synology 验证，这是正常现象。

预览版地址也会提供正式版。正式版地址从首个正式版发布后可用。使用同步中心时，请先更新它，再更新各台设备上的 Keyfold。不想添加套件来源时，可以下载新的 `.spk`，用 **手动安装** 覆盖。

管理台可以在打开时检查新版本，第一次打开时会先询问。版本信息由浏览器从 GitHub 获取，不会发送同步中心的地址。

## 管理台

| 页面 | 可以做什么 |
| --- | --- |
| 概览 | 查看运行状态、磁盘空间和待处理事项，立即检查全部数据。每周也会自动检查一次 |
| 设备 | 批准或拒绝申请、生成令牌、改名、更换令牌、取消访问 |
| 数据与备份 | 查看各保险库用量，设置自动备份，下载备份，从备份恢复或修复损坏的数据 |
| 日志 | 筛选和下载访问日志 |
| 设置 | 检查新版本。修改对外地址、同步端口、监听范围、单个保险库的空间上限和管理密码，立即生效。发送测试通知 |

DSM 桌面图标打开的是 HTTP 地址。需要加密访问管理台时，在反向代理里再加一条指向 `http://127.0.0.1:18443` 的 HTTPS 规则。

## 自动备份

- 套件启动时，DSM 按 [conf/resource](spk/conf/resource) 新建共享文件夹 `keyfold-backup`，已有同名文件夹时只授予套件读写权限。需要 DSM 7.0-41201 或更高版本，见 [Synology 文档](https://help.synology.com/developer-guide/resource_acquisition/data_share.html)。
- 默认每天一份，保留最近 7 份。数据没有变化时不重复保存，新备份成功后才清理旧备份，只清理自动备份自己生成的文件。
- 备份与原数据在同一台 NAS 上。请把 `keyfold-backup` 加入 Hyper Backup，存到其他设备或云端。
- 恢复时补回缺少的保险库，并用备份里的记录修复损坏的保险库。完好的记录不会改动。损坏的文件移到 `data/damaged`，不会删除。
- 备份里没有的记录，需要用保留着它的设备再同步一次才能补齐，管理台会提示保险库仍不完整。改密后密钥包损坏、备份又早于改密时不会自动修复，以免混入打不开的旧密钥。
- 卸载套件不会删除 `keyfold-backup`。

## 通知

自动备份失败、数据损坏或空间不足时，套件通过 DSM 发送通知，每个问题只通知一次，解决后再次出现才会重新通知。桌面、邮件和手机等渠道在 **DSM 控制面板 → 通知设置** 中管理。安装后请在管理台「设置」中点「发送测试通知」确认能收到。

## 防火墙端口

套件把同步端口登记到 DSM，方便在防火墙规则里直接选择「Keyfold Sync」。在管理台修改端口后，登记会随之更新。DSM 没有接受更新时，管理台会提示手动允许新端口。

## Container Manager（Docker）部署方式

若更偏好使用 DSM Container Manager，可使用同目录下的 [docker-compose.yml](docker-compose.yml)，使用方法见[容器说明](../container/README.md)。
