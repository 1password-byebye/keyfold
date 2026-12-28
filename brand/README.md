# Keyfold 品牌标志与应用图标

[打开本地预览](index.html) 可切换浅色与深色背景，查看实际尺寸并下载 SVG。

| 用途 | 文件 | 用法 |
| --- | --- | --- |
| 应用图标 | [标准版](keyfold.svg) | 大于 24 px 时用三圈指纹，保留冰瓷白底与钴蓝锁孔 |
| 小图标 | [小图版](keyfold-small.svg) | 16–24 px 用两圈指纹，按显示尺寸选择，Retina 屏按点数选择 |
| 扩展锁定状态 | [标准版](keyfold-locked.svg) · [小图版](keyfold-locked-small.svg) | 浏览器扩展未就绪时使用。工具栏各尺寸用小图版，弹窗用标准版 |
| 透明底标志 | [标准版](keyfold-mark.svg) · [小图版](keyfold-mark-small.svg) | 在浅底直接使用，深色底可用其透明度蒙版显示纯白图形 |
| 横版标志 | [浅色背景](keyfold-horizontal.svg) · [深色背景](keyfold-horizontal-dark.svg) | 保留图标与字标之间的距离，等比缩放 |
| 独立字标 | [Keyfold](keyfold-wordmark.svg) | 文字已转为路径，无需安装字体 |

指纹由 `#53678D` 经过 `#1B3459` 渐变至 `#0D1B38`，锁孔用 `#1865FA`。冰瓷白底从 `#FFFFFF` 经过 `#F2F6FF` 和 `#DCE8FC` 过渡至 `#B6CCEF`。

锁定状态的指纹淡化为 `#8B9AB4`，去掉锁孔，右下角加一把 `#0D1B38` 挂锁，底板从 `#FFFFFF` 经过 `#F3F5F9` 过渡至 `#D5DCE8`。扩展管理页和其他平台不使用这组图标。

iOS 主屏幕的深色与着色图标由标准版去掉底板后重新着色，底色交给系统绘制。深色版指纹从 `#F2F6FF` 渐变至 `#A9C0E6`，锁孔用 `#3D7FFF`。着色版是灰度图，锁孔为纯白，因此系统着色时锁孔最亮。

macOS 使用 Icon Composer 文档 `apps/apple/KeyfoldMac/App/AppIcon.icon`，指纹和锁孔分为两层。macOS 26 及以上由系统渲染液态玻璃效果，以及浅色、深色、着色和透明四种外观。深色外观为 `#1A2130` 至 `#05080F` 的底，指纹以 `#DCE8FC` 为基色并由系统自动加渐变，锁孔用 `#3D7FFF`。macOS 15 的兜底图标由 actool 从同一文件生成，原 `AppIcon.appiconset` 不再参与 Mac 构建。新增或改名图层后，在 `apps/apple` 下运行 `xcodegen generate` 更新工程。

Mac 安装窗口的背景是放大的指纹浮雕，底色从 `#B6CCEF` 过渡至 `#FAFCFF`。应用图标落在锁孔的位置，`#1865FA` 箭头指向「应用程序」。Finder 在背景图上总是用黑字写文件名，深色模式也一样，所以底色保持浅色。图片不能跟随系统语言，因此不放文字。窗口大小和图标位置在 [`scripts/dmg-layout.mjs`](../scripts/dmg-layout.mjs) 中定义，修改后重新生成资源。

## 更新资源

编辑 `keyfold.svg`、`keyfold-small.svg`、`keyfold-wordmark.svg`，以及 `keyfold-locked.svg` 和 `keyfold-locked-small.svg` 这五份母版。保留指纹、锁孔和底板的路径 ID。在仓库根目录运行以下命令，Sharp 只用于生成资源。

```sh
tools_dir=$(mktemp -d)
npm install --prefix "$tools_dir" --no-save sharp@0.35.5
NODE_PATH="$tools_dir/node_modules" node scripts/generate-icons.mjs
NODE_PATH="$tools_dir/node_modules" node scripts/generate-icons.mjs --check
```

生成器同步导出横版和透明底 SVG、Apple 与 Android 应用内资源、Apple 启动图标、Mac 安装窗口背景、Windows ICO、浏览器扩展和群晖资源。iOS 使用不透明方形底图，macOS 保留透明边距。Android 自适应图标的底色在 `ic_launcher_background.xml` 中定义，调整底色时同步更新该渐变。
