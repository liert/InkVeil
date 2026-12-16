# Contributing to InkVeil

Thank you for your interest in contributing to **InkVeil（墨隐）**!

## Development Prerequisites

- Rust toolchain (`rustc >= 1.95`, Edition 2024)
- **Linux**: Standard OpenGL + Wayland/X11 runtime libraries (no GTK/WebKit `-dev` headers required)
- **Windows**: Standard MSVC or GNU Rust toolchain

## Local Verification Checklist

Before opening a Pull Request, please run:

```bash
# 1. Format check
cargo fmt --all -- --check

# 2. Lint check
cargo clippy --workspace --all-targets -- -D warnings

# 3. Full test suite (crypto, low-entropy codec, memlock, and Markdown alignment tests)
cargo test --workspace

# 4. Release build verification
cargo build --release --workspace
```

## Security-Sensitive Guidelines

When modifying `inkveil-core` or `inkveil-app`:

1. **Never write plaintext to disk** (no temp files, no caches, no config files containing document titles or keys).
2. Wrap all temporary passphrases, derived keys, and intermediate plaintext buffers in `Zeroizing<T>`, `LockedSecret<N>`, or `LockedUtf8`.
3. Never enable `eframe`'s `persistence` or `accesskit` features, or `egui_commonmark`'s remote `fetch` feature.
4. Preserve backward compatibility when updating container formats (`v1` and `v2`).
