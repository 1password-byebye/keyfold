# Keyfold for Windows

预留 C# 和 WinUI 3 客户端。共享核心负责保险库和同步决策。Windows 端负责系统身份验证、本机密钥保护、网络连接与凭据交互。计划通过窄 C ABI 接入 Rust，避免传递整库明文。

与 Apple 和 Android 共用同一套协议。直连与自建中心均可独立使用，不依赖 iCloud 账号。

当前仅预留目录，尚未生成 Visual Studio 解决方案。
