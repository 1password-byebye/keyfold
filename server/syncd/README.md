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

## 离线备份与恢复

升级前保留原数据目录的独立副本。先升级同步中心，再升级客户端，全部完成后再改密。旧服务不会校验密钥包的更新顺序。旧客户端仍可重传相同密钥包，替换不同包会收到 412。遇到冲突请分别保留本机和中心副本，核对改密经过和离线修改。

网页下载上限为 128 MiB，包含所有空间及归档开销。较大的备份请停服，或使用只读的一致性文件系统快照。以下命令仅操作本地文件，均要求目标路径尚不存在。导出目标所在文件系统需支持硬链接。

```sh
keyfold-syncd --export-backup ./syncd-data ./snapshot.tar
keyfold-syncd --restore-backup ./snapshot.tar ./recovered
```

1. 离线导出按文件流式写入，清单上限为 32 MiB。缺根密钥包、空对象集、摘要或代次不一致、父版本缺失、超限和读取失败都会终止备份。每次使用新文件名，保留上一份已验证的备份。
2. 恢复仅接受新版同步中心生成的原始 tar。只还原 `spaces` 下的根密钥包和密文对象，校验归档格式、成员、长度、摘要及清单。旧格式的归档请保留原件，使用兼容版本在隔离环境核对，勿重新打包当作新版备份。
3. 验证通过后可在隔离环境中把 `KEYFOLD_DATA_DIR` 指向 `./recovered`，启动全新的本地同步中心。重新配置独立的服务凭据和受保护的连接。归档不包含设备令牌、管理员密钥或服务配置。客户端通过恢复入口选择对应空间，使用备份当时的主密码和应急卡解密。移动客户端目前没有直接导入 tar 的入口。
4. 对照独立保存的记录，核对保险库、条目、存档、最近删除和冲突分支。清单没有独立签名，不能证明所有分支都已返回或该副本最新。验证前不要替换原数据目录。
