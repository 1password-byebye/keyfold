# Keyfold Sync for Synology DSM

目标是把 [Keyfold 同步中心](../../server/syncd/) 封装成自研的 DSM 套件。安装、升级、服务启停、权限和数据目录由套件处理。协议与普通服务器版保持一致。使用设备直连的用户无需安装套件。

- 套件进程使用独立的低权限账户和专用数据目录。
- 管理界面用于配对审批、取消中心访问、查看容量和备份密文，不提供查看密码、恢复主密码或签发保险库成员资格的功能。
- 设备是否有权解密由客户端决定。移除中心访问令牌不等于撤销设备已经知道的密钥。
- 针对目标 DSM 版本、CPU 架构分别构建和验证。升级、回退和卸载需验证加密数据能够保留或恢复。

这是封装规划，当前没有可安装的 SPK，也没有启用任何 NAS 服务。

封装参考群晖的 [Package Toolkit](https://help.synology.com/developer-guide/toolkit/toolkit.html) 和 [DSM 权限模型](https://help.synology.com/developer-guide/privilege/preface.html)。
