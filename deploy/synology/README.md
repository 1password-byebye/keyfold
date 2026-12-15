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
   - **独立管理台**（`18443`）：使用安装时自动生成的 256-bit `admin.secret`（权限 `0600`）登录，采用 `HttpOnly; SameSite=Strict` 会话 Cookie + `X-Keyfold-CSRF` 双重校验。
   - 每台客户端设备拥有独立的 256-bit `kfd_<64-hex>` 令牌，磁盘仅保存其 `SHA-256` 哈希（`devices.tsv`，权限 `0600`），并支持按匿名空间 `sp_<32-hex>` 隔离与随时吊销。
   - 鉴权失败触发滑动窗口防爆破冷却（每分钟 10 次失败自动 `429 Too Many Requests` 封禁 120 秒），并发连接硬限制为 64。
   - 明确安全边界：移除群晖访问令牌只阻断该设备经由 NAS 同步，**不等于撤销该设备本地已持有的密钥**；若设备遗失，请在可信客户端内执行成员撤销与密钥代次轮换。
4. **DSM 7.x 最小权限沙箱与安全卸载保护**：
   - `conf/privilege` 声明以独立非特权系统账户 `keyfold-sync` 运行（严禁 `root`），配合 `systemd` 硬化项（`NoNewPrivileges`、`ProtectSystem=strict`、`UMask=0077`）。
   - 卸载向导默认勾选**保留全部加密密文数据**，升级与重装不会丢失任何 `.kfobj` 密文对象。
   - 管理台支持一键导出纯密文 `.tar` 备份归档（严格排除设备令牌哈希与审计日志），可直接接入群晖 Hyper Backup。

## 构建 DSM 7.x 原生 SPK 套件

```bash
# 同时静态编译并打包 x86_64（DS923+/DS920+/DS1522+ 等）与 armv8（DS223/DS423/DS124 等）
./scripts/build-synology-spk.sh
```

生成的安装包位于 `dist/synology/`：
- `keyfold-sync-0.1.0-0001-x86_64.spk`
- `keyfold-sync-0.1.0-0001-armv8.spk`
- `SHA256SUMS.txt`

## 在群晖 DSM 中安装与配置

1. 打开 **DSM 套件中心 → 手动安装**，上传对应 CPU 架构的 `.spk` 文件。
2. 在安装向导中保留推荐的 **仅监听 `127.0.0.1:8443`**（避免明文暴露）。
3. 在 **DSM 控制面板 → 登录门户 → 高级 → 反向代理服务器** 添加 HTTPS TLS 1.3 规则指向 `http://127.0.0.1:8443`（参考 [nginx-reverse-proxy.conf.example](spk/conf/nginx-reverse-proxy.conf.example)），并通过群晖防火墙或 WireGuard / Tailscale 限制仅内网访问。
4. 在 SSH 中查看自动生成的初始管理台密钥（仅管理员可读）：
   ```bash
   sudo cat /var/packages/keyfold-sync/var/admin.secret
   ```
5. 从 DSM 桌面打开 **Keyfold 同步中心** 图标，登录后为 iPhone / Mac / Android 分别签发独立的 `kfd_...` 接入令牌并配置到客户端即可开始端到端密文同步。

## Container Manager（Docker）部署方式

若更偏好使用 DSM Container Manager，可使用同目录下的 [docker-compose.yml](docker-compose.yml) 启动同一镜像。
