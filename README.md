<div align="center">
  <img src="assets/icon.png" alt="InkVeil Logo" width="120" height="120" />
  <h1>InkVeil · 墨隐</h1>
  <p><strong>跨平台（Windows / Linux）加密 Markdown 纯内存安全阅读器</strong></p>
  <p>磁盘始终只存密文 · 仅在内存中解密渲染 · 明文与密钥零落盘 · 退出与锁定时自动清零</p>
  <p>
    <img src="https://img.shields.io/badge/Rust-Edition%202024-orange?logo=rust" alt="Rust" />
    <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-blue" alt="Platform" />
    <img src="https://img.shields.io/badge/Crypto-Argon2id%20%2B%20XChaCha20--Poly1305-brightgreen" alt="Crypto" />
    <img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-lightgrey" alt="License" />
  </p>
</div>

---

## 项目简介

**InkVeil（墨隐）** 是一款以 **“明文零落盘（Zero-Disk Plaintext）”** 与 **“最小阅读暴露面”** 为核心设计原则的跨平台加密文档查看与轻量编辑工具（当前原生支持 Markdown，容器结构已为后续扩展其他文档类型预留接口）。

与基于 Electron / WebView 的桌面应用不同，InkVeil 采用**纯 Rust 原生 GUI（`eframe` / `egui`）**构建，彻底消除浏览器引擎缓存、临时文件、IndexedDB 与 JS 不可控垃圾回收带来的明文残留风险，并以单个独立可执行文件交付。

---

## 核心特性

### 1. 强加密、低熵无魔数存储与单文件分页加密库（v3 Vault）
* **现代密码学组合**：采用 RustCrypto 官方实现的 **Argon2id**（默认 64 MiB 内存硬限制、3 轮迭代）派生 256-bit 密钥，结合 **XChaCha20-Poly1305 (AEAD)** 对标题、文档类型与正文进行认证加密，文件头与页元数据作为 AAD 参与防篡改校验。
* **v3 单文件分页低熵 CoW 加密库（Paged Vault）**：
  * 将**多级虚拟文件夹树、全部真实文档名与任意数量 Markdown 文档**统一加密存储在**单个低熵文件**中（磁盘完全不暴露任何真实文件名与目录结构）；
  * 每页固定 `4 KiB` 密文编码为定长 `24 KiB` 自然语言文本槽位（支持 **English / 简体中文 / 日本語 / 한국어 / Français / Español / Deutsch** 7 种常用语言编码表，无魔数头，打开时自动识别语言）；
  * 修改单篇文档时仅 `seek` 局部增量写入变更页 + 索引页 + 双根页（Slot A/B CoW 交替切换防断电损坏），其余文档在磁盘上一字节不动，空闲页自动回收复用；
  * 打开库仅解密目录索引，点击哪篇才按需惰性解密哪篇，切篇立即 `zeroize` 清零上一篇正文内存。
* **v2 单文件低熵隐蔽文本格式**：单篇独立加密同样支持全部 **7 种自然语言 256 词/字双射编码表**（默认英文短词表，香农熵 `~4.20 bits/byte`；法/西/德语 `~3.94–4.06 bits/byte`；中/日/韩文更紧凑仅 `~3.2×` 体积）+ `BLAKE2b-512(salt)` 头白化，支持任意文件后缀，打开或拖拽自动识别 v1 / v2 / v3 容器与编码语言。

### 2. 纯内存会话与 OS 级内存保护
* **原始密码零驻留**：解锁或新建后立即通过 `zeroize` 销毁原始明文密码，仅在内存中保留派生的 32 字节 `SessionKey`。
* **物理内存锁页（防 Swap 换出）**：会话密钥（`LockedSecret<32>`）与阅读态正文（`LockedUtf8`）固定分配在非重分配堆地址，调用 Linux `mlock` / Windows `VirtualLock` 锁进物理 RAM，并在锁定/退出时严格按 **“先 `zeroize` 覆写清零 → 再解锁释放”** 顺序回收。
* **进程防转储加固**：启动即禁用 Core Dump（Linux 同时设置 `RLIMIT_CORE = 0` 与 `PR_SET_DUMPABLE = 0`，Windows 抑制崩溃错误转储）。
* **瞬时密文保存（`Ctrl + S`）**：编辑后直接复用内存锁页 `SessionKey`，每次保存生成全新 192-bit 随机 Nonce 并以原子替换方式仅向磁盘写入密文。

### 3. 阅读期多维暴露面收紧
* **禁用 OS 无障碍树抓取**：编译期移除 `accesskit` 特性（Windows 产物不含 `uiautomationcore.dll`，Linux 不向 AT-SPI 暴露控件文本），阻止通过无障碍接口直接读取窗口明文。
* **Windows 原生防截屏/防录屏**：启动默认启用 Win32 `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`（老系统自动回退 `WDA_MONITOR`），可在「安全设置」中实时切换。
* **默认防复制保护**：阅读视图禁选文本，且在输出命令层统一拦截所有系统剪贴板写入（包括 `Ctrl+C`、`Ctrl+X` 与代码块复制按钮），防止明文进入剪贴板历史（可在安全设置中按需临时解除）。
* **自动隐私幕布与自动锁定**：切出窗口自动遮挡正文、大纲与底部路径（防肩窥）；支持最小化自动锁定、可配空闲超时自动锁定（默认 5 分钟）及 `Ctrl + L` 一键清零锁定。

### 4. 专为中文优化的 Markdown 阅读体验
* 支持 CommonMark / GFM 标题、粗斜体、删除线、链接、表格、引用块、任务列表与代码块语法高亮（`syntect`），左侧自动生成文档大纲（TOC）。
* 自动加载系统中文字体（Linux 优先 `Noto Sans CJK SC` 简体中文面、Windows 优先微软雅黑）作为比例主字体，确保中英文混排及有序列表序号（`1.` `2.`）基线齐平。
* 纯内存渲染层自动保护中文填空下划线（如 `____、____`、`___、___`）不被 CommonMark 当作强调符号吞掉，同时不改动原始文档内容。
* 禁用外部网络图片拉取与外部磁盘图片读取，避免外链侧信道泄露；禁用 `eframe` 窗口状态持久化（`persist_window: false`）。

---

## 容器格式规范

InkVeil 自动兼容以下三种容器格式（均不依赖文件扩展名）：

| 对比维度 | v3 单文件分页加密库 (Vault) | v2 单文件低熵文本（默认） | v1 紧凑二进制（向后兼容） |
| :--- | :--- | :--- | :--- |
| **适用场景** | 多文档 + 多级目录树 + 彻底隐藏所有文件名 | 单篇文档独立加密 | 追求最小体积的单篇密文 |
| **磁盘识别类型 (`file`)** | `ASCII text` / `UTF-8 text`（24 KiB 定长页槽） | `ASCII text` / `UTF-8 text` | `data` |
| **多语言编码表** | `en` / `zh` / `ja` / `ko` / `fr` / `es` / `de`（自动识别） | `en` / `zh` / `ja` / `ko` / `fr` / `es` / `de`（自动识别） | 无 |
| **实测香农信息熵** | **`~3.94–4.22 bits/byte`**（拉丁词表）/ `~5.1–5.7`（CJK） | **`~3.94–4.22 bits/byte`**（拉丁词表）/ `~5.1–5.7`（CJK） | `~7.91 bits/byte` |
| **魔数头** | 无（Salt 驱动 BLAKE2b 掩码） | 无（Salt 驱动 BLAKE2b 掩码） | 8 字节 `INKVEIL\0` |
| **保存方式** | CoW 定点 `seek` 增量写 + 双根页 A/B | 整文件原子密文替换 | 整文件原子密文替换 |
| **加密算法** | Argon2id + BLAKE2b 子密钥 + XChaCha20-Poly1305 | Argon2id + XChaCha20-Poly1305 | Argon2id + XChaCha20-Poly1305 |

### v2 内部二进制结构（编码为 256 词表前）

```text
[ Salt: 16B CSPRNG ]
[ MaskedMeta: 13B = (Version=2:1B | m_cost_kib:4B LE | t_cost:4B LE | p_cost:4B LE) XOR BLAKE2b512("inkveil-v2-header-mask" || Salt)[..13] ]
[ Nonce: 24B CSPRNG ]
[ XChaCha20-Poly1305 Ciphertext + 16B Poly1305 Auth Tag ]
  └── AEAD AAD = Salt (16B) || UnmaskedMeta (13B) || Nonce (24B)
  └── Plaintext Payload (UTF-8 JSON) = { "doc_type": "markdown", "title": "...", "content": "..." }
```

---

## 安全模型与威胁边界

为避免过度承诺，以下明确列出 InkVeil 的防护范围与客观边界：

* **有效防护**：
  * 磁盘静态全盘扫描、关键字检索、常规高熵/魔数加密文件识别、关机与锁定后取证；
  * 临时文件、WebView 缓存、Core Dump 崩溃转储泄露；
  * 操作系统无障碍接口（UIA / AT-SPI）文本读取、常规剪贴板窃取、Windows 常规截屏/录屏与肩窥。
* **客观边界（使用者须知）**：
  * **弱口令风险**：离线加密文件无法限制攻击者在自有设备上的尝试次数。尽管 Argon2id（64 MiB）大幅压制 GPU 并发爆破速度，仍请使用**高强度随机口令或长短语**，切勿使用 `123456` 等弱密码。
  * **同主机特权/内核级监控**：若设备已被 root / Administrator 权限或内核级监控驱动控制，在文档处于**正在解锁阅读**状态时，对方仍可能通过高权限物理内存扫描或外部拍摄获取当前内容；请养成离开时按 `Ctrl + L` 锁定或最小化的习惯。
  * **文件名与源文件清理**：操作系统的文件名与修改时间戳不受加密保护，建议使用中性文件名；通过「导入 MD」加密后，请自行安全清理原明文 `.md` 文件。

---

## 目录结构

```text
InkVeil/
├── Cargo.toml                 # Workspace 根配置与 Release 优化
├── assets/
│   ├── icon.png               # 256×256 透明圆角应用图标（内嵌至跨平台窗口）
│   ├── icon-512.png           # 512×512 高清透明圆角图标
│   └── icon.ico               # Windows 多分辨率图标（16..256，编译期嵌入 EXE 资源）
├── crates/
│   ├── inkveil-core/          # 核心加密容器库（零 GUI 依赖，含低熵编码、锁页与单测）
│   │   └── src/
│   │       ├── crypto.rs      # Argon2id + XChaCha20-Poly1305、SessionKey、原子密文写入
│   │       ├── format.rs      # v1 二进制 / v2 低熵双格式容器头解析与封装
│   │       ├── low_entropy.rs # 多语言低熵双射编解码、24 KiB 定长页槽、BLAKE2b 头白化与香农熵
│   │       ├── wordlists.rs   # 7 种常见语言（en/zh/ja/ko/fr/es/de）256 词/字编码表定义
│   │       ├── memlock.rs     # LockedSecret / LockedUtf8 (mlock/VirtualLock) 与进程加固
│   │       ├── vault.rs       # v3 单文件分页低熵 CoW 加密库（双根页/链式索引/空闲页池）
│   │       ├── document.rs    # InMemoryDocument 内存文档模型（Drop 自动 zeroize）
│   │       └── error.rs       # 统一错误类型
│   ├── inkveil-cli/           # 命令行工具（encrypt / inspect / verify）
│   └── inkveil-app/           # 跨平台桌面 GUI（Windows & Linux）
│       ├── build.rs           # Windows EXE 图标与版本信息资源嵌入脚本
│       └── src/
│           ├── main.rs        # 启动加固、窗口图标加载、禁持久化配置
│           ├── app.rs         # 阅读/源码/编辑视图、安全设置、自动锁定与防复制拦截
│           ├── fonts.rs       # 跨平台 CJK 主字体与矢量符号字体加载
│           ├── markdown.rs    # 目录大纲提取与填空下划线纯内存渲染预处理
│           ├── protect.rs     # Windows SetWindowDisplayAffinity 防截屏封装
│           └── theme.rs       # 暗色 / 亮色阅读主题与缩放样式
├── samples/
│   ├── welcome.md             # 示例 Markdown 源文件
│   └── welcome.inkveil        # 示例 v2 低熵加密文件（测试密码：inkveil123）
└── scripts/
    └── build-windows.sh       # Linux 下交叉编译 Windows 64 位独立 EXE 脚本
```

---

## 快速开始

### 1. 运行桌面阅读器（GUI）

```bash
# 直接启动（支持拖拽加密文件或 .md 文件进入窗口）
cargo run --release --bin inkveil

# 或指定加密文件直接弹出密码解锁框（示例文件测试密码：inkveil123）
cargo run --release --bin inkveil -- samples/welcome.inkveil
```

**常用快捷键**：
* `Ctrl + F`：在当前文档内查找关键词（支持 Enter/Shift+Enter 定位跳转与匹配块高亮，关闭或锁定时自动清零搜索词）
* `Ctrl + S`：使用内存锁页会话密钥立即重新加密保存（全新随机 Nonce，无需重输密码）
* `Ctrl + L`：立即锁定并 `zeroize` 清零内存中的明文、大纲与会话密钥（存在未保存修改时将提示确认）

> **Windows 关联双击打开**：右键加密文件 →「打开方式」→ 选择 `inkveil.exe` 并勾选始终使用，后续即可直接双击弹窗解锁阅读。

### 2. 使用命令行工具（CLI）

```bash
# 创建单文件分页低熵加密库（v3 Vault，可通过 --lang 指定 en/zh/ja/ko/fr/es/de）并导入 Markdown
cargo run --release --bin inkveil-cli -- vault-init notes.txt --name "我的加密知识库" --lang zh
cargo run --release --bin inkveil-cli -- vault-import notes.txt samples/welcome.md --folder "入门/指引"

# 将明文 Markdown 加密为默认 v2 单文件低熵无魔数头格式（可指定任意输出后缀与语言表）
cargo run --release --bin inkveil-cli -- encrypt samples/welcome.md -o secret.inkveil --lang fr

# 如需体积更小的 v1 紧凑二进制格式
cargo run --release --bin inkveil-cli -- encrypt samples/welcome.md -o secret.inkveil --format binary

# 查看容器格式、Argon2id 参数与实测香农信息熵（不解密内容）
cargo run --release --bin inkveil-cli -- inspect samples/welcome.inkveil

# 纯内存校验密码与密文完整性（校验后自动清零，绝不写盘）
cargo run --release --bin inkveil-cli -- verify samples/welcome.inkveil
```

---

## 从源码构建

### 环境要求
* Rust 工具链：`rustc >= 1.95`（Edition 2024）
* Linux 运行时：常规桌面 OpenGL + Wayland/X11 运行库（无需安装 GTK/WebKit 开发头文件；建议系统具备中文字体如 `Noto Sans CJK` 与矢量符号字体 `fonts-symbola`）
* Windows：原生开箱即用，无额外运行时依赖

### 原生编译（Linux 或 Windows）

```bash
# 运行全部单元测试（核心加密、低熵验证、锁页与 Markdown 排版回归测试）
cargo test --workspace

# 编译 Release 正式版（输出位于 target/release/）
cargo build --release
```

### 在 Linux 上交叉编译 Windows 64 位独立 `.exe`

```bash
# 安装 MinGW-w64 工具链与 Rust Windows GNU 目标
sudo apt install gcc-mingw-w64-x86-64
rustup target add x86_64-pc-windows-gnu

# 一键编译静态链接、无第三方 DLL 依赖的 Windows 正式版（内置图标资源）
./scripts/build-windows.sh
```

编译产物位于：
* `target/x86_64-pc-windows-gnu/release/inkveil.exe`（约 10 MB，GUI 模式无终端黑框）
* `target/x86_64-pc-windows-gnu/release/inkveil-cli.exe`

---

## 主要开源依赖

InkVeil 依托以下优秀开源项目构建，避免重复造轮子：

* 密码学与安全清零：[RustCrypto `argon2`](https://github.com/RustCrypto/password-hashes)、[`chacha20poly1305`](https://github.com/RustCrypto/AEADs)、[`blake2`](https://github.com/RustCrypto/hashes)、[`zeroize`](https://github.com/RustCrypto/utils/tree/master/zeroize)
* 跨平台原生 GUI 与渲染：[`eframe` / `egui`](https://github.com/emilk/egui)、[`egui_commonmark`](https://github.com/lampsitter/egui_commonmark)、[`pulldown-cmark`](https://github.com/pulldown-cmark/pulldown-cmark)、[`rfd`](https://github.com/PolyMeilex/rfd)
* 命令行解析：[`clap`](https://github.com/clap-rs/clap)、[`rpassword`](https://github.com/conradkleinespel/rpassword)

## 开源协议

本项目采用 **MIT OR Apache-2.0** 双重许可，详情见 [LICENSE-MIT](LICENSE-MIT) 与 [LICENSE-APACHE](LICENSE-APACHE)。

另请参阅：[更新日志 (CHANGELOG)](CHANGELOG.md) · [安全策略 (SECURITY)](SECURITY.md) · [贡献指南 (CONTRIBUTING)](CONTRIBUTING.md)
