# Keyfold 设计规范（KDS 1.0）

> 一套令牌，五个界面：iOS / iPadOS、macOS、Android、Windows、Chrome 扩展，以及群晖同步控制台。
> 唯一真源：[`design/tokens.json`](../design/tokens.json) · 生成器：[`scripts/design-tokens.mjs`](../scripts/design-tokens.mjs) · 可视化手册：[`docs/design-system.html`](design-system.html)

---

## 0. 为什么需要这套规范

改造前的审计结果（2026-12-14）：

| 问题 | 现状 |
|---|---|
| 字号失控 | Apple 端 647 处硬编码字号，约 50 种取值（13 / 13.5 / 14 / 14.5 / 15 / 15.5 …）；Android 约 23 种；Windows + Chrome 约 30 种 |
| 圆角失控 | Apple 端 18 种圆角（3 → 25）；Android 11 种；Web 13 种 |
| 间距无网格 | 同一屏水平边距混用 16 / 17 / 20；垂直节奏 3 / 6 / 13 / 21 / 22 随手取值 |
| 跨平台不一致 | 主按钮：iOS 胶囊 54、Android 圆角 16 高 52、Windows 圆角 12、Chrome 圆角 12 高 ~38；提示卡圆角 20 / 16 / 14 / 14 |
| 移动端字号偏小 | Android 正文大量 12–13sp，低于触屏可读下限；与 iOS 同一屏视觉体量差约 2 级 |
| 文字层级模糊 | `sub` 与 `muted` 色值几乎相同（#5B5F5F / #636767），且为偏绿灰，与靛蓝品牌色调不协调 |
| 图标混杂 | Windows / Chrome / 控制台用 emoji 充当图标（🔐 ⭐ 🖥️ 🛡️），在不同系统上颜色、尺寸、基线都不同 |
| 字重越界 | CSS 中出现 550 / 650 / 800 等系统字体不支持的中间字重 |

**目标**：任何一个界面元素，都能在本规范里找到它应有的字号、颜色、间距、圆角与尺寸；设计师与工程师只讨论“它是什么角色”，不再讨论“它是几号字”。

---

## 1. 设计原则

1. **安静可信**　Keyfold 守护的是用户最敏感的数据。界面应当克制：大面积中性色，靛蓝只出现在可操作处与关键信息上；不堆渐变、不用花哨动效。
2. **层级清晰**　每屏只有一个主操作；用「字号 → 字重 → 颜色」三个维度拉开层级，而不是靠加粗一切。
3. **状态诚实**　绿 / 橙 / 红只表达状态（已核验 / 待处理 / 风险），绝不用作装饰。同步状态永远说真话。
4. **一个系统，原生手感**　同名令牌在不同平台按「密度」取值；控件尊重平台习惯（iOS 的 SF Symbols、Android 的 48dp 触控区、桌面的键盘与悬停）。

---

## 2. 令牌体系

```
design/tokens.json ──► scripts/design-tokens.mjs ──┬─► apps/apple/Sources/KeyfoldUI/DesignTokens.swift
   (唯一真源)          (对比度校验 + 生成)          ├─► apps/android/.../ui/DesignTokens.kt
                                                    ├─► apps/windows/ui/styles.css        ┐
                                                    ├─► apps/browser/chrome/popup/popup.css├ <kds-tokens> 标记块
                                                    ├─► server/syncd/src/console.rs        ┘
                                                    └─► docs/design-system/tokens.css（手册用）
```

- **两种密度**：`comfortable`（触屏：iOS、iPadOS、Android）与 `compact`（指针：macOS、Windows、Chrome 弹窗、群晖控制台）。同一令牌名、两套取值。Swift 端在 macOS 上自动取 compact。
- **三层令牌**：基础值（4pt 网格、色板）→ 语义角色（`ink`、`body`、`cardPadding`）→ 组件（按钮、列表行）。**界面代码只能引用语义角色和组件**。
- **修改流程**：改 `tokens.json` → `node scripts/design-tokens.mjs` → 提交生成物。CI / 提交前可跑 `--check`，生成物过期或对比度不达标会失败。

---

## 3. 颜色

### 3.1 角色

| 角色 | 浅色 | 深色 | 用途 |
|---|---|---|---|
| `bg` | `#F4F5F8` | `#14171D` | 页面画布 |
| `card` | `#FFFFFD` | `#20252D` | 卡片、列表组、弹窗、工具栏 |
| `tray` | `#EBEDF1` | `#282E38` | 下沉表面：搜索框、分段轨道、关闭按钮底 |
| `wash` | `#E9ECF1` | `#1C222E` | 淡品牌底：中性提示、悬停、OTP 卡 |
| `tint` | `#D9E0EC` | `#2E384A` | 选中态、次要按钮、品牌徽标底 |
| `bloom` | `#C8D3E6` | `#36435A` | 次要按钮按下态 |
| `line` | `#E2E5EA` | `#343B47` | 分隔线、卡片描边 |
| `lineStrong` | `#C9CED8` | `#4A5466` | 输入框、描边按钮 |
| `ink` | `#1F2A3C` | `#E9ECF1` | 一级文字 |
| `sub` | `#4E586B` | `#B4BCC9` | 二级文字 |
| `muted` | `#5F697C` | `#959EAC` | 三级文字：标签、元信息 |
| `hint` | `#878E9C` | `#727B8B` | 占位符、禁用、装饰箭头 |
| `brand` | `#3A4B6D` | `#BBCAE7` | 品牌强调文字 / 图标 / 链接 |
| `action` | `#3E5176` | `#60769D` | 主按钮、开关、选中芯片 |
| `press` | `#324260` | `#4F6181` | 主按钮悬停 / 按下 |
| `ok` / `okBg` | `#087567` / `#E0F5EF` | `#60D6BE` / `#113B39` | 成功、已核验 |
| `pending` / `pendingBg` | `#A45908` / `#FFF0D9` | `#FFC06A` / `#402F1E` | 待处理、未核验、警告 |
| `danger` / `dangerBg` | `#C32B41` / `#FFEAED` | `#FF8994` / `#48232E` | 错误、冲突、破坏性操作 |
| `gold` | `#E8A10F` | `#FFBF44` | 收藏星标（仅图标） |
| `inverse` / `onInverse` | `#222C3D` / `#FFFFFF` | `#E9ECF1` / `#14171D` | Toast |
| `codeBg` / `codeInk` | `#14171D` / `#DBE1EC` | `#0D1015` / `#E4EAF5` | 代码、命令、密钥 |
| `scrim` | `#101622` 48% | `#000000` 60% | 模态遮罩 |

品牌插画常量 `brandBase / brandRim / brandShadow / brandMid / brandPale` 只用于折叠钥匙孔插画、应急卡渐变等品牌图形，不随深浅色切换，**不得用于文字和控件**。

### 3.2 文字四级

| 级别 | 角色 | 对比度（浅色 · card） | 用在 |
|---|---|---|---|
| 一级 | `ink` | 14.4 : 1 | 标题、正文、字段值 |
| 二级 | `sub` | 7.2 : 1 | 行副标题、说明段落 |
| 三级 | `muted` | 5.5 : 1 | 字段标签、元信息、页脚 |
| 四级 | `hint` | 3.3 : 1 | 占位符、禁用、箭头——**不得承载必要信息** |

本次调整：`sub` 与 `muted` 由偏绿灰改为与品牌同色相的靛灰，并拉开明度差；`hint` 提升到 ≥ 3:1。生成器对 27 组前景 / 背景组合做 WCAG 校验（浅深色共 54 项），全部达标才会生成。

### 3.3 用色规则

- 一屏中 `action` 填充色只出现一次（主按钮或选中芯片组），其余操作用次要 / 文字按钮。
- 状态色成对使用：文字用 `ok`，底用 `okBg`；不要把 `ok` 文字放在 `tint` 上。
- 开关、单选、进度一律使用 `action`，**不用绿色表示“开”**。
- 禁止在视图代码里写十六进制色值；新颜色需求先加到 `tokens.json`。

---

## 4. 字体排印

### 4.1 字族

| 平台 | 无衬线 | 等宽 |
|---|---|---|
| Apple | SF Pro（系统，中文自动回落苹方） | SF Mono |
| Android | 系统默认（Roboto / Noto Sans CJK） | Monospace |
| Windows | Segoe UI Variable Text → Segoe UI → 微软雅黑 UI | Cascadia Mono → Consolas |
| Web | system-ui → PingFang SC → 微软雅黑 UI → Noto Sans SC | ui-monospace → SF Mono → Cascadia Mono |

### 4.2 字号阶梯

| 角色 | 触屏 字号/行高 | 桌面 字号/行高 | 字重 | 字距 | 用途 |
|---|---|---|---|---|---|
| `hero` | 40 / 46 | 34 / 40 | Bold | −2.5% | 品牌字标（欢迎 / 解锁页），全应用至多一处 |
| `largeTitle` | 34 / 40 | 26 / 32 | Bold | −2% | 一级页面标题、详情页标题 |
| `title` | 24 / 30 | 20 / 26 | Semibold | −1% | 引导步骤标题、弹窗主标题、空状态标题 |
| `section` | 20 / 26 | 16 / 22 | Semibold | 0 | 分区标题、Sheet 标题 |
| `headline` | 17 / 22 | 14 / 20 | Semibold | 0 | 列表行主标题、按钮文字、卡片标题 |
| `body` | 16 / 22 | 14 / 20 | Regular | 0 | 正文、输入框、字段值 |
| `callout` | 14 / 20 | 13 / 18 | Regular | 0 | 行副标题、说明、提示卡正文 |
| `footnote` | 13 / 18 | 12 / 16 | Regular | 0 | 辅助说明、错误、元信息 |
| `caption` | 12 / 16 | 11 / 14 | Medium | +1% | 字段标签、状态胶囊、侧栏分组名 |
| `micro` | 11 / 13 | 10 / 12 | Semibold | +2% | 标签栏文字、数量角标 |
| `code` | 14 / 20 | 13 / 20 | Regular · 等宽 | 0 | 命令、公钥、域名、ID |
| `secret` | 16 / 22 | 15 / 22 | Semibold · 等宽 | +4% | 生成的密码、应急卡分组 |
| `otp` | 30 / 36 | 26 / 32 | Bold · 等宽数字 | +6% | 一次性验证码 |

### 4.3 排版规则

- **只用表中角色**。不允许 13.5、14.5 之类的中间值；需要的字号不在表里，说明角色选错了。
- **字重只有四档**：Regular 400 / Medium 500 / Semibold 600 / Bold 700。Bold 仅用于 `hero`、`largeTitle`、`otp`。
- **一屏不超过 4 个字号**。层级优先靠颜色（ink → sub → muted）拉开，其次字重，最后才是字号。
- 大标题使用负字距；中文不使用 `text-transform: uppercase`，字母分组名可以大写并加 +4% 字距。
- 数字（倒计时、数量、端口、计数）使用等宽数字（`monospacedDigit` / `tnum` / `tabular-nums`）。
- 多行段落最大宽度约 36 个汉字 / 72 个拉丁字符（触屏自然满足；桌面用 `contentMaxWidth` 约束）。

---

## 5. 间距与布局

### 5.1 网格

所有间距取自 4pt 网格：`0 · 2 · 4 · 6 · 8 · 12 · 16 · 20 · 24 · 32 · 40 · 48 · 64`。
`6` 仅用于「字段标签 → 控件」这类文字耦合间距；`2` 仅用于标题与副标题紧贴。

### 5.2 语义间距

| 令牌 | 触屏 | 桌面 | 用途 |
|---|---|---|---|
| `gutter` | 20 | 24 | 屏幕 / 窗格左右边距（Chrome 弹窗 16） |
| `paneGutter` | 20 | 32 | 桌面详情窗格内边距 |
| `sectionGap` | 32 | 24 | 相邻分区之间 |
| `sectionHeaderGap` | 12 | 8 | 分区标题 → 内容 |
| `stackGap` | 12 | 12 | 同一分区内卡片 / 块之间 |
| `formGap` | 16 | 12 | 表单字段之间 |
| `fieldGap` | 6 | 6 | 标签 → 控件 → 辅助文字 |
| `inlineGap` | 8 | 8 | 图标与文字、并排按钮 |
| `cardPadding` | 16 | 16 | 卡片内边距 |
| `rowPaddingH` / `rowPaddingV` | 16 / 12 | 12 / 8 | 列表行内边距 |

**节奏口诀**：组内 12，组间 32（桌面 24），标题到内容 12（桌面 8），标签到控件 6。

### 5.3 平台布局骨架

**手机（iOS / Android）**
```
┌──────────────────────────────┐
│ 顶栏 44：身份胶囊 ……… 图标按钮 │  ← gutter 20
│ 大标题 largeTitle ……… 同步状态 │
│ 搜索框 controlMd 44           │  ↕ 12
│ 筛选芯片 controlSm 32         │  ↕ 32 (sectionGap)
│ 分区标题 section ……… 排序     │  ↕ 12
│ ┌ 列表组 card · r=lg 20 ────┐ │
│ │ logo40  标题 headline     › │ │  行高 ≥ 64
│ │         副标题 callout     │ │
│ └───────────────────────────┘ │
│                               │  底部留白 104
│  ╭ 悬浮标签栏 64 · e2 ───────╮ │
└──────────────────────────────┘
```
iPad / 横屏：内容最大宽 640 居中。

**桌面（macOS / Windows）**：工具栏 52 ＋ 三栏 —— 侧栏 240 ｜ 列表 320 ｜ 详情自适应（内边距 32，内容最大宽 760）。

**Chrome 弹窗**：380 × 600；顶栏 52（card 底 + 底部分隔线，与桌面工具栏一致，不再使用深色渐变）；内容边距 16；底部导航 56。

**群晖控制台**：顶栏 64；内容最大宽 1080，边距 24；KPI 网格最小列宽 220。

**认证页（欢迎 / 解锁 / 引导，全平台）**：单列居中，列宽 `authMaxWidth`（触屏 400 / 桌面 380）。纵向节奏：插画 → 16 → 字标 `hero` → 8 → 标语 `body·sub` → 32 → 身份胶囊 → 16 → 密码框 `controlLg` → 6 → 错误 `footnote·danger` → 16 → 主按钮 → 16 → 文字链接 `footnote` → 底部安全说明 `footnote·muted`。

---

## 6. 圆角、描边、阴影

| 令牌 | 触屏 | 桌面 | 用途 |
|---|---|---|---|
| `xs` | 6 | 4 | 应急卡格子、键帽 |
| `sm` | 10 | 6 | 小按钮、图标底板、数量徽标 |
| `md` | 14 | 8 | 按钮、输入框、提示卡、分段控件 |
| `lg` | 20 | 12 | 卡片、列表组、OTP 卡 |
| `xl` | 28 | 16 | 模态弹窗、Sheet |
| `full` | 胶囊 | 胶囊 | 芯片、状态胶囊、头像、Toast、标签栏 |
| `logo` | 尺寸 × 0.28 | 同左 | 平台 Logo 徽标（应用图标式） |

- **形状语言**：可点击的「按钮」是圆角矩形（`md`）；「胶囊」只给芯片、状态、Toast、标签栏和头像。不再出现胶囊形主按钮。
- **嵌套**：内层圆角 ≤ 外层圆角 − 内边距。
- **描边**：发丝线 `hairline`（触屏 0.75pt、桌面 1px），颜色 `line`；输入框用 `lineStrong`。

| 层级 | 用途 | Web（浅色） | 深色 |
|---|---|---|---|
| `e1` | 卡片、列表组 | `0 1px 2px / 4%` + `0 2px 8px / 4%` | 无阴影，靠描边分层 |
| `e2` | 悬浮标签栏、Toast、菜单 | `0 8px 24px / 12%` | `0 8px 24px / 40%` |
| `e3` | 模态弹窗 | `0 24px 64px / 24%` | `0 24px 64px / 55%` |

---

## 7. 尺寸

| 令牌 | 触屏 | 桌面 | 用途 |
|---|---|---|---|
| `controlLg` | 52 | 40 | 主操作按钮、解锁密码框 |
| `controlMd` | 44 | 36 | 默认按钮、输入框、搜索框 |
| `controlSm` | 32 | 28 | 筛选芯片、小按钮 |
| `iconButton` | 44 | 32 | 图标按钮（Android 触控区 ≥ 48dp） |
| `listRowMin` | 64 | 48 | 带图标列表行 |
| `logoSm / Md / Lg` | 32 / 40 / 56 | 24 / 32 / 48 | 平台 Logo |
| `avatarSm / Md / Lg` | 28 / 36 / 44 | 24 / 32 / 40 | 身份头像 |
| `iconSm / Md / Lg` | 16 / 20 / 24 | 14 / 16 / 20 | 图标 |

图标尺寸跟随文字：与 `body` / `headline` 并排用 `iconMd`，与 `footnote` / `caption` 并排用 `iconSm`，图标按钮内用 `iconMd`，标签栏用 `iconLg`。

---

## 8. 组件

> 各平台组件名：Swift `Indigo*` / `KF*`（`Theme.swift`），Kotlin 同名 `@Composable`（`Indigo21Theme.kt`），CSS 类名（`styles.css` / `popup.css` / 控制台）。

| 组件 | 规格 |
|---|---|
| **按钮** | 变体：`primary`（action 底 / onAction 字）、`secondary`（tint 底 / brand 字，按下 bloom）、`tertiary`（无底 / brand 字）、`danger`（dangerBg 底 / danger 字）、`dangerSolid`（danger 底，仅用于不可逆确认）。尺寸 lg / md / sm = `controlLg/Md/Sm`；圆角 `md`；文字 `headline`（sm 用 `callout` Semibold）；图标 `iconMd`，间距 8；禁用透明度 40%。一组并排按钮：主按钮在右（桌面）/ 在下（触屏纵排）。 |
| **图标按钮** | `iconButton` 尺寸，圆形；默认 card 底 + line 描边 + `e1`，强调版 action 底（一个顶栏至多一个）；图标 `iconMd` Semibold。 |
| **文字按钮** | 无底；`callout` Semibold（认证页链接用 `footnote`）；色调 brand / neutral(sub) / danger；点击区高 ≥ `controlSm`。 |
| **输入框** | 高 `controlMd`（认证页 `controlLg`）；card 底、`lineStrong` 描边、圆角 `md`；文字 `body`；占位 `hint`；聚焦：描边 `action` + 3px `focus` 光圈；错误：描边 `danger` + 下方 `footnote·danger`。标签在上：`footnote` Semibold · `muted`，与控件间距 `fieldGap`。 |
| **搜索框** | 高 `controlMd`；`tray` 底、无描边、圆角 `md`；前置放大镜 `iconMd·sub`；有内容时显示清除按钮。 |
| **卡片 / 列表组** | card 底、圆角 `lg`、`hairline` `line` 描边、`e1`；内边距 `cardPadding`。列表组内行之间用缩进分隔线（缩进到文字起点）。 |
| **列表行** | 最小高 `listRowMin`；内边距 `rowPaddingH/V`；前置 Logo `logoMd`，间距 12；标题 `headline·ink`，副标题 `callout·sub`（桌面 `footnote`），二者间距 2；尾部：状态胶囊 / 数量 + 箭头（`iconSm·hint`）。桌面悬停 `wash`，选中 `tint`。 |
| **分区标题** | `section·ink` + 可选数量（`callout·muted`，等宽数字）+ 右侧文字操作（`callout` Semibold · brand）；上方 `sectionGap`，下方 `sectionHeaderGap`。 |
| **Sheet / 弹窗头** | 标题 `section`；右侧关闭按钮 32 圆形 `tray` 底 + `xmark`（`iconSm` Semibold · sub）。桌面弹窗头高 56、下分隔线；主体内边距 24；操作区右对齐，间距 8。 |
| **提示卡 Callout** | 色调：brand / ok / pending / danger / neutral（底 tint / okBg / pendingBg / dangerBg / tray）；圆角 `md`；内边距 16（桌面 12）；图标 `iconMd` 色调色；标题 `body` Semibold 色调色；正文 `callout·sub`；图标与文字间距 12，标题与正文间距 4。 |
| **状态胶囊 Pill** | 文字 `caption` Semibold；内边距 3×8（触屏 4×10）；胶囊；色调成对（ok/okBg …，中性 brand/tint）。 |
| **数量角标** | `micro`，最小 18×18，胶囊，action 底 / onAction 字；叠在头像上时加 2px card 描边。 |
| **筛选芯片 Chip** | 高 `controlSm`；水平内边距 12；文字 `callout`（桌面 `footnote`）Medium；未选：card 底 + line 描边 + brand 字；选中：action 底 + onAction 字。 |
| **分段控件** | `tray` 轨道、圆角 `md`、内边距 2；选中段 card 底 + `e1` + brand Semibold；未选 sub。 |
| **开关** | 平台原生开关，着色 `action`。Web：40×24，开 action，关 lineStrong。 |
| **Toast** | `inverse` 底 / `onInverse` 字；`callout`（桌面 `footnote`）Medium；内边距 12×18（桌面 8×16）；胶囊；`e2`；底部居中，距底 24（移动端在标签栏上方）；显示 2.4 秒。 |
| **悬浮标签栏（手机）** | 高 64；左右边距 16；card 96% 底 + line 描边 + `e2`；胶囊；每项：图标 `iconLg`（选中 filled / 未选 outline）+ `micro` 文字；选中项 tint 胶囊底 + brand 字。 |
| **侧栏（桌面）** | 宽 240；内边距 12；项高 32、圆角 `md`、水平内边距 10；图标 `iconMd·sub` + 文字 `callout` Medium；悬停 wash，选中 tint + brand Semibold；分组名 `caption` Semibold · `muted`，上 16 下 4。 |
| **工具栏（桌面）** | 高 52；card 底 + 底部分隔线；左：品牌标 24 + 标题 `headline`；右：按钮 sm，间距 8。 |
| **OTP 卡** | wash 底、圆角 `lg`、内边距 16；说明 `footnote·muted`；验证码 `otp·brand`（≤5 秒变 danger）；倒计时圆环 40（桌面 32），线宽 3；整卡可点击复制。 |
| **应急卡** | 品牌渐变（brandBase → brandShadow）、圆角 `lg`、内边距 20；分组格 `secret`，格底白 12%，圆角 `xs`，4 列，间距 8。 |
| **空状态** | 图标 40（触屏）/ 32（桌面）· brand；标题 `section`；说明 `callout·sub`，最大宽 280；可选 tertiary 按钮；上下留白 48。 |
| **代码块** | codeBg / codeInk；`code`；圆角 `md`；内边距 12×14；可横向换行。 |
| **平台 Logo 徽标** | 尺寸见 §7；圆角 `logo`；品牌 Logo 白底 + line 描边；通用首字母 tint 底 + brand 字（`headline` 比例）；开发者凭据类型用色调底 + 等宽缩写（AK / >_ / DB / ENV）。 |

---

## 9. 图标

- **iOS / macOS**：SF Symbols，默认 Medium 字重；未选中用线性版本，选中 / 强调用 `.fill`。
- **Android**：Material Icons（core），未选中 Outlined，选中 Filled。
- **Web（Windows / Chrome / 控制台）**：内联 SVG 图标集，24 网格、1.75 描边、圆角端点，`currentColor` 着色；尺寸跟随 §7。**禁止使用 emoji 充当图标**（emoji 只可出现在用户自己输入的内容里）。
- 图标永远与文字同色或更浅一级（`sub`、`hint`），状态图标用对应状态色。

---

## 10. 动效

| 令牌 | 时长 | 用途 |
|---|---|---|
| `fast` | 120ms | 悬停、按下、颜色变化 |
| `base` | 200ms | 选中、开关、展开 |
| `slow` | 300ms | Sheet、页面、Toast 进出 |

缓动：standard `cubic-bezier(0.2, 0, 0, 1)`；进入 decelerate `(0, 0, 0, 1)`；退出 accelerate `(0.3, 0, 1, 1)`。按下反馈：触屏缩放 0.98，桌面换 `press` 色。尊重系统「减少动态效果」。

---

## 11. 文案与细节

- 按钮用动词开头（「解锁保险库」「复制密码」），不加句号；标题不加句号；说明句可以加句号。
- 中文与英文 / 数字之间留半角空格（「14 组应急卡」「X-Wing 配对」）。
- 密钥、域名、ID 用 `code`；可复制的敏感值旁边永远放复制按钮，复制后 Toast 提示并说明自动清除时间。
- 截断：单行标题与副标题尾部省略；域名、ID 中间省略。

---

## 12. 各平台用法

**SwiftUI**
```swift
Text("保险库").kfText(.largeTitle).foregroundStyle(Indigo21.ink)
Text(item.username).font(.kf(.callout)).foregroundStyle(Indigo21.sub)
VStack(spacing: KFLayout.stackGap) { … }
    .padding(.horizontal, KFLayout.gutter)
RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous)
Image(systemName: "lock").font(.system(size: KFSize.iconMd, weight: .medium))
GroupedCard { … }            // card + lg 圆角 + 描边 + e1
.kfShadow(.e2)
```

**Jetpack Compose**
```kotlin
Text("保险库", style = KfType.largeTitle, color = palette.ink)
Column(verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)) { … }
Modifier.padding(horizontal = KfLayout.gutter).clip(KfShape.md)
Icon(icon, null, Modifier.size(KfSize.iconMd))
```

**CSS**
```css
.row-title { font: var(--t-headline); letter-spacing: var(--ls-headline); color: var(--ink); }
.card { background: var(--card); border: var(--hairline) solid var(--line); border-radius: var(--r-lg); box-shadow: var(--e1); padding: var(--card-padding); }
<div class="t-footnote c-muted">…</div>   /* 生成的工具类 */
```

---

## 13. 迁移对照（按语义选角色，不按旧数值换算）

| 界面元素 | 角色 |
|---|---|
| 「Keyfold」品牌字标 | `hero` |
| 保险库 / 同步 / 设置 等页面大标题，详情页平台名 | `largeTitle` |
| 引导步骤标题、空状态标题、弹窗标题 | `title` |
| 「个人收藏」「全部凭据」等分区标题，Sheet 标题 | `section` |
| 列表行标题、卡片标题、按钮文字、字段值（强调） | `headline` |
| 输入框文字、正文段落、字段值 | `body` |
| 列表行副标题、说明文字、提示卡正文 | `callout` |
| 错误提示、元信息、页脚安全说明、链接组 | `footnote` |
| 字段标签（上置）| `footnote` Semibold · `muted` |
| 状态胶囊、侧栏分组名 | `caption` |
| 标签栏文字、数量角标 | `micro` |

旧圆角 → 新令牌：3–7 → `xs`，8–11 → `sm`，12–16 → `md`，17–24 → `lg`，25+ → `xl`，胶囊 → `full`。
旧间距 → 最近网格值，优先使用 §5.2 的语义令牌。

---

## 14. 维护

1. 新增 / 修改令牌只改 `design/tokens.json`，并补充 `use` 说明。
2. 运行 `node scripts/design-tokens.mjs`；若对比度不达标，调整色值直至通过。
3. 新组件先在本文 §8 定义规格，再在三个平台实现，保持组件名一致。
4. 评审清单：无硬编码色值 / 字号 / 圆角；一屏 ≤ 4 个字号；只有一个主按钮；状态色只表达状态；深色模式检查一遍。
5. 改造前后截图体积较大，不纳入版本库；放到 `docs/design-system/screenshots/{before,after}/` 后即可在 `docs/design-system.html` 的「改造前后」一节对照查看。

---

## 15. 首轮落地记录（KDS 1.0）

### 15.1 有意保留的偏差

| 平台 | 偏差 | 原因 |
|---|---|---|
| 全平台 | 第三方品牌 Logo（GitHub、Google 等）保留品牌色与白底 | 识别度优先，属于插画/品牌资产 |
| 全平台 | 二维码底保持纯白、相机取景层保持纯黑 | 扫码对比度与实时画面需要 |
| iOS / macOS | 启用 Face ID / Touch ID 时，生物识别为主按钮，密码解锁降为次按钮 | 保持「每屏一个主操作」 |
| iOS / macOS | 设置类选项行用 `body` Medium + `footnote` 副标题 | 控制一屏字号数 ≤ 4 |
| macOS | 侧栏项高 32、内缩 8（规范写 10） | 对齐 4pt 网格 |
| macOS | 配对指纹使用 `title` 等宽 | 需要隔一臂距离核对 |
| Android | 同步页每张卡片各一个主按钮（局域网 / 同步中心） | 两条通道互相独立 |
| Android | 列表组与收藏卡片用描边、不加投影 | 实现时的取舍，与 iOS 的 e1 尚未统一，下一轮对齐 |
| Windows | 同步中心仍有两个主按钮 | 尚未收敛，下一轮按「每屏一个主操作」调整 |
| 群晖控制台 | 64 高的页头标题用 `section`；分段标签高 32 | 页头含副标题；控件介于 28 / 36 之间更易点 |
| 群晖控制台 | 撤销设备确认用实心红色按钮 | 不可逆操作，规范允许 |

### 15.2 待补充的令牌（下一轮）

各平台实现时用局部常量顶替、建议收进 `tokens.json` 的值：

- 侧栏行高（当前 32）、选中描边宽度（1.5）、虚线拖放区样式（[6, 4]）
- 空状态图标尺寸、状态插画圆尺寸（76 / 80）、取景框尺寸（248）
- Sheet 顶部内边距（当前 `s20`）、Toast 距标签栏偏移（`tabBarClearance − 12`）、拖拽条尺寸
- 胶囊内边距（3×8 / 4×10）、收藏卡片宽度、短输入框宽度（端口 80 / 88）
- 指纹专用文字角色（`title` 等宽）

### 15.3 已知后续事项

- 部分只有图标的按钮（显示 / 复制）缺少无障碍标签，下一轮补齐。
- 多语言文案中仍有 ✓ / ⚠ / 🌐 等字符前缀（Toast、语言列表）。Web 端显示时已替换为图标，文案文件本身未改。
- Android 截图未生成（模拟器被其他进程占用）。
