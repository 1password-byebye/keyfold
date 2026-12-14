# Keyfold Syncd（可选盲密文同步中心）

单二进制、零 `unsafe`（`#![forbid(unsafe_code)]`）的 Rust 异步密文同步中心，严格实现 [protocol/README.md](../../protocol/README.md) v0 协议，可供自建服务器、Docker 容器与群晖 DSM Container Manager 复用。

## 安全边界
- 仅按内容寻址追加不可变密文对象（`PUT` 校验精确 `SHA-256(body) == id`，首次返回 `201`，相同内容幂等重试返回 `204`，篡改/覆盖返回 `409`）。
- 强制上限：单对象最大 `4 MiB`、单页最多 `100` 条、默认每匿名空间配额 `256 MiB`、严格校验路径 `sp_<32-hex>` / `<64-hex>`。
- 常量时间 Bearer 令牌校验（`subtle::ConstantTimeEq`），不记录令牌或请求体，不接收主密码、Secret Key、明文根密钥或明文账号。

## 本地快速运行
```sh
cd server/syncd
KEYFOLD_BIND=127.0.0.1:8443 \
KEYFOLD_AUTH_TOKEN="your-independent-hub-token" \
KEYFOLD_DATA_DIR="./syncd-data" \
cargo run --release
```

群晖 DSM / 容器部署配置见 [deploy/synology/docker-compose.yml](../../deploy/synology/docker-compose.yml) 与 [deploy/container/Dockerfile](../../deploy/container/Dockerfile)。
