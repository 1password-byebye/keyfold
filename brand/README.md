# Keyfold 品牌标志与应用图标

[打开本地预览](index.html) 可切换浅色与深色背景，查看实际尺寸并下载 SVG。

| 用途 | 文件 | 用法 |
| --- | --- | --- |
| 应用图标 | [标准版](keyfold.svg) | 大于 24 px 时用三圈指纹，保留冰瓷白底与钴蓝锁孔 |
| 小图标 | [小图版](keyfold-small.svg) | 16–24 px 用两圈指纹，按显示尺寸选择，Retina 屏按点数选择 |
| 透明底标志 | [标准版](keyfold-mark.svg) · [小图版](keyfold-mark-small.svg) | 在浅底直接使用，深色底可用其透明度蒙版显示纯白图形 |
| 横版标志 | [浅色背景](keyfold-horizontal.svg) · [深色背景](keyfold-horizontal-dark.svg) | 保留图标与字标之间的距离，等比缩放 |
| 独立字标 | [Keyfold](keyfold-wordmark.svg) | 文字已转为路径，无需安装字体 |

指纹由 `#53678D` 经过 `#1B3459` 渐变至 `#0D1B38`，锁孔用 `#1865FA`。冰瓷白底从 `#FFFFFF` 经过 `#F2F6FF` 和 `#DCE8FC` 过渡至 `#B6CCEF`。

## 更新资源

编辑 `keyfold.svg`、`keyfold-small.svg` 和 `keyfold-wordmark.svg` 三份母版。保留指纹、锁孔和底板的路径 ID。在仓库根目录运行以下命令，Sharp 只用于生成资源。

```sh
tools_dir=$(mktemp -d)
npm install --prefix "$tools_dir" --no-save sharp@0.35.5
NODE_PATH="$tools_dir/node_modules" node scripts/generate-icons.mjs
NODE_PATH="$tools_dir/node_modules" node scripts/generate-icons.mjs --check
```

生成器同步导出横版和透明底 SVG、Apple 与 Android 应用内资源、Apple 启动图标、Windows ICO、浏览器扩展和群晖资源。iOS 使用不透明方形底图，macOS 保留透明边距。Android 自适应图标的底色在 `ic_launcher_background.xml` 中定义，调整底色时同步更新该渐变。
