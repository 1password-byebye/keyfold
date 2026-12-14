# Keyfold 同步历史

这个无外部依赖的 Rust 库维护同一保险库、同一密钥代次内所有已验证的并发版本。输入是本机安全核心已经核实的版本号与父版本号，禁止直接传入远程原始数据。网络适配器不应持有修改本地历史的权限。

```sh
cargo test --locked --offline
cargo clippy --all-targets --locked --offline -- -D warnings
```

- `from_checkpoint` 从本机创建或独立核实的检查点开始。
- `observe_authenticated` 处理一个已认证的修改或显式合并。保留其他未合并分支。遇到未知父版本时返回错误，调用方补齐后重试。
- `heads` 返回当前全部分支末端。多于一个时需要处理冲突。

模块仅处理内存中的版本关系。调用者仍需负责身份和签名验证、持久化、资源限额、检查点更新以及切换密钥代次。Swift 与 Rust 目前各自测试，尚未通过 FFI 串联。
