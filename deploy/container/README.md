# 自托管容器（Docker / Synology Container Manager）

与群晖原生套件使用同一个 [keyfold-syncd](../../server/syncd/)，适合 Container Manager、其他 NAS 和 Linux 主机。支持 `linux/amd64` 和 `linux/arm64`。

容器只保存客户端已经加密的数据。不要把保险库主密码或应急卡放进容器或配置文件。

## 启动

镜像从首个包含容器任务的正式版本起发布到 `ghcr.io/1password-byebye/keyfold-syncd`。`latest` 只指向正式版，使用预览版时请用 `KEYFOLD_VERSION` 指定版本号。

```bash
# 只使用镜像：下载 docker-compose.yml，删除其中的 build 三行，然后运行
docker compose up -d

# 从源码构建
cd deploy/synology
docker compose up -d --build
```

`data` 和 `backup` 文件夹会自动新建。容器启动时以 `root` 修正这两个文件夹的所有者，随后改用无特权用户 `keyfold` 运行服务，容器里不再有 `root` 进程。如果用 `user:` 指定了其他用户，请自行保证该用户能写入这两个文件夹，此时可以删除 `cap_add`。

## 更新

管理台的「设置 → 软件更新」可以检查新版本，第一次打开时会先询问是否自动检查。版本信息由浏览器从 GitHub 获取，容器本身不联网检查，也不会更新自己。

更新前先备份 `data` 文件夹。用 `KEYFOLD_VERSION` 指定过版本号的，先改成新版本号，然后在 `docker-compose.yml` 所在的文件夹运行：

```bash
docker compose pull && docker compose up -d
```

请先更新同步中心，再更新各台设备上的 Keyfold。从源码构建的镜像没有发布版本号，不检查更新。这时请更新源码，再运行 `docker compose up -d --build`。

## 打开管理台

首次启动会生成管理台密码：

```bash
docker compose exec keyfold-syncd cat /data/admin.secret
```

管理台端口 `18443` 只在主机本机开放。从其他电脑访问时任选一种方式：

- 在反向代理里添加一条 HTTPS 规则，指向 `http://127.0.0.1:18443`。
- 临时使用 SSH 转发，然后在浏览器打开 `http://127.0.0.1:18443`：
  ```bash
  ssh -L 18443:127.0.0.1:18443 用户名@主机地址
  ```

登录后可在「设置」里改成自己的密码，之后只保存 SHA-256。忘记密码时，删除密码文件再重启，会重新生成一个：

```bash
docker compose exec keyfold-syncd rm /data/admin.secret
docker compose restart
```

## 接入客户端

1. 为同步端口配置 HTTPS 反向代理，指向 `http://127.0.0.1:8443`。群晖的设置方法见[套件说明](../synology/README.md#在群晖-dsm-中安装与配置)。
2. 在客户端打开「同步设备」，填写这个 HTTPS 地址并点「申请接入」。
3. 在管理台「设备」中找到核对码相同的申请，点「批准」。

compose 文件里的 `KEYFOLD_TRUSTED_PROXY: "gateway"` 让服务读取反向代理提供的设备地址。没有它，所有设备看起来都来自同一个地址，一台设备连续输错令牌会让全部设备暂时无法连接。它只适合端口绑定在 `127.0.0.1` 的情况。如果把端口直接开放给局域网，请删除这一项，否则其他设备可以伪造来源地址。

## 设置

空间上限、对外地址和备份计划可以在管理台修改，保存在 `data/settings.env`，优先于 compose 文件里的环境变量。端口和监听范围由 `docker-compose.yml` 的 `ports` 决定。

全部环境变量见 [keyfold-syncd](../../server/syncd/README.md#本地快速运行)。

## 自动备份

默认每天在 `backup` 文件夹存一份加密备份，保留最近 7 份，数据没有变化时不重复保存。这个文件夹与原数据在同一台主机上，请再用 Hyper Backup 等工具存到其他设备。

## 通知

设置 `KEYFOLD_NOTIFY_URL` 后，自动备份失败、数据损坏或空间不足时，容器向这个地址发送一条纯文本 `POST` 请求。可以使用 [ntfy](https://ntfy.sh) 主题或其他接受纯文本的 Webhook。

```bash
echo 'KEYFOLD_NOTIFY_URL=https://ntfy.example.com/主题名' >> .env
docker compose up -d
```

在管理台「设置」中点「发送测试通知」确认能收到。通知只说明问题种类，不含设备、保险库或地址信息。知道这个地址的人可能读到或冒充通知，请把它当作密码保管。

## 测试

```bash
./scripts/test-container.sh
```

脚本使用独立的名称、端口和数据卷，结束后自动清理，不影响正在运行的同步中心。
