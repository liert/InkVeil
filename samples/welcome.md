# InkVeil（墨隐）欢迎文档

> **墨隐于盘，唯启方现；合卷无痕，归于密文。**

这是一份用于测试 **InkVeil** 加密查看效果的示例 Markdown 文档。

## 核心安全特性

1. **磁盘只存密文**：文件以 `.inkveil` 容器格式存储在硬盘中，使用 **Argon2id + XChaCha20-Poly1305 (AEAD)** 强加密。
2. **纯内存解密**：打开文件时，解密与渲染全部在内存中完成，**绝不写入任何临时明文文件**。
3. **无浏览器缓存风险**：采用纯 Rust 原生 GUI（`eframe` / `egui`），无 WebView / Chromium 磁盘缓存或历史记录。
4. **退出自动清零**：点击「锁定并清空内存」（快捷键 `Ctrl + L`）或关闭软件时，自动调用 `zeroize` 覆写擦除内存中的明文与派生密钥。

## Markdown 渲染测试

### 代码高亮示例

```rust
use inkveil_core::{InMemoryDocument, KdfParams, encrypt_document, decrypt_document};

fn main() {
    let doc = InMemoryDocument::new_markdown("机密笔记", "# Hello InkVeil");
    let cipher = encrypt_document(&doc, "my-strong-passphrase", KdfParams::default()).unwrap();
    let plain = decrypt_document(&cipher, "my-strong-passphrase").unwrap();
    assert_eq!(plain.title, "机密笔记");
}
```

### 表格与任务列表

| 模块 | 职责 | 落盘明文 |
| :--- | :--- | :---: |
| `inkveil-core` | 加密容器格式、Argon2id + XChaCha20-Poly1305、`zeroize` | 无 |
| `inkveil-cli` | 命令行加密、容器头检视、密码完整性验证 | 无 |
| `inkveil-app` | Windows / Linux 跨平台加密阅读器 | 无 |

- [x] 支持 Markdown 加密存储与纯内存解密查看
- [x] 自动生成文档大纲（TOC）与代码高亮
- [x] 支持内存中编辑并原子重加密保存
- [ ] 未来扩展：支持加密图片 / PDF / 多文档加密库
