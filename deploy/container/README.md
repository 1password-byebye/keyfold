# 自托管容器（Docker / Synology Container Manager）

使用与群晖 DSM 原生 `.spk` 套件相同的零 unsafe Rust [keyfold-syncd](../../server/syncd/)，作为群晖 Container Manager、普通 NAS、Linux 主机或家庭服务器上的盲密文同步中心。

## 特性与安全边界

- **多架构支持**：可构建 `linux/amd64` 和 `linux/arm64`，内置 `keyfold-syncd --healthcheck` 容器健康检查。
- **锁定态盲密文同步**：支持 `GET /v0/spaces/{space}/summary` 轻量摘要轮询，客户端（iOS / macOS / Android / Windows）即使未解锁也可零明文双向同步密文。
- **零明文与空间绑定校验**：服务端强制校验规范 `KFR1`/`KFW1` 加密信封结构、头部 `vault_id` 空间绑定以及 `SHA-256` 内容寻址，绝不接受明文、覆盖写或删除操作。
- **最小权限运行**：以非 `root` 用户 `keyfold` 运行，推荐配合 `read_only: true`、`no-new-privileges:true` 与内网 HTTPS 反向代理（或 WireGuard / Tailscale）。切勿把保险库主密码或应急卡放入容器。

## 快速启动

直接使用 [deploy/synology/docker-compose.yml](../synology/docker-compose.yml) 启动：

```bash
cd deploy/synology
docker compose up -d --build
```
