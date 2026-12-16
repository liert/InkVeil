# Changelog

All notable changes to **InkVeil（墨隐）** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Unsaved Edit Protection**: Confirmation modal (`保存并继续 / 丢弃修改并继续 / 取消`) when switching Vault documents, manually locking, opening another file, or closing the window with unsaved in-memory edits (idle & minimize auto-lock still lock immediately for security).
- **In-Document Search (`Ctrl + F`) & Vault Sidebar Filter**: Case-insensitive Unicode/CJK search bar with match navigation (`Enter` / `Shift+Enter`), line snippets, and block highlighting in rendered view; live title/folder filter in Vault sidebar. All search/filter queries are zeroized on close/lock.
- **Clickable TOC Jump Navigation**: Clicking any heading in the Table of Contents sidebar jumps directly to that section in rendered, source, and edit views without creating extra plaintext copies in memory.

### Changed
- Replaced remaining sensitive sample/test wording with neutral labels across test fixtures, default Vault name, and sample Markdown.

## [0.2.0] - 2026-12-16

### Added
- **Multi-Language Low-Entropy Encoding Dictionaries (7 Languages)**
  - Added 256-entry bijective dictionaries for **English (`en`)**, **Simplified Chinese (`zh`)**, **Japanese (`ja`)**, **Korean (`ko`)**, **French (`fr`)**, **Spanish (`es`)**, and **German (`de`)** across both `v2` single-file containers and `v3` fixed-24 KiB paged Vaults.
  - Zero-header automatic language detection on open/inspect without breaking existing `v1`/`v2`/`v3` containers.
  - Exposed `--lang` option in `inkveil-cli` (`encrypt`, `vault-init`) and language selector dropdowns in `inkveil-app` creation, import, and key-rotation dialogs.
- **Single-File Paged Low-Entropy CoW Vault (`v3`)**
  - Stores nested virtual folders, all true document titles, and unlimited Markdown documents inside a single low-entropy file (`~4.22 bits/byte`, `ASCII text`, zero magic header).
  - Fixed 24 KiB on-disk page slots with variable-length English words and natural filler, enabling `O(modified pages)` localized CoW `seek` writes with alternating dual Root Slots (A/B) for crash safety and automatic free-page recycling.
  - Per-document BLAKE2b subkeys and page-bound AEAD AAD prevent page swapping or rollback; documents are decrypted strictly on demand and wiped immediately when switching documents.
  - Added GUI Vault creation, folder/document tree sidebar, in-vault document import/delete, and CLI `vault-init` / `vault-import` commands.
- **Responsive Toolbar & Status Bar**
  - Consolidated toolbar menus (`📂 文件`, `🛡 安全`, `🎨 视图`) with automatic narrow-window wrapping (`< 600 px`) and `egui::Sides` truncation on the bottom status bar to eliminate overlap at small sizes or high zoom.

### Fixed
- Fixed Windows CI Clippy `-D warnings` unused variable error on `report` in `inkveil-core` tests.
- Added automatic Windows SDK `rc.exe` discovery in `crates/inkveil-app/build.rs` so MSVC builds on GitHub Actions embed `assets/icon.ico` properly.

## [0.1.0] - 2026-12-16

### Added
- **Core Cryptography (`inkveil-core`)**
  - Argon2id (64 MiB, 3 iterations, 16-byte CSPRNG salt) + XChaCha20-Poly1305 AEAD container encryption with full header AAD authentication.
  - Default **v2 headerless low-entropy text container** (~4.22 bits/byte Shannon entropy, pure printable ASCII word stream, BLAKE2b salt-masked metadata, zero magic signature) alongside full backward compatibility with **v1 compact binary containers**.
  - RAM-only `SessionKey` (never retains raw passphrase), OS physical memory page-locking (`LockedSecret` & `LockedUtf8` via `mlock` / `VirtualLock`), and process hardening (`RLIMIT_CORE = 0`, Linux `PR_SET_DUMPABLE = 0`, Windows error-mode suppression).
  - Automatic memory wiping via `zeroize` on document close, lock, password rotation, and process exit.
- **Cross-Platform Desktop GUI (`inkveil-app`)**
  - Native Windows & Linux `eframe`/`egui` Markdown viewer with zero WebView cache and disabled disk persistence (`persist_window: false`).
  - Reading view (CommonMark/GFM, syntax highlighting via `syntect`, automatic TOC sidebar), read-only source view, and in-memory edit mode with instant `Ctrl+S` re-encryption save (fresh nonce every save).
  - Reading-time exposure hardening: disabled `accesskit` accessibility scraping, Windows native `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` capture exclusion, default clipboard copy interception, unfocus privacy veil, minimize auto-lock, idle auto-lock timer, and `Ctrl+L` instant memory wipe.
  - Primary CJK font prioritization for crisp Chinese rendering and ordered-list baseline alignment, plus pure-memory preprocessing preserving Chinese fill-in-the-blank underscores (`____、____`).
  - Custom embedded application icon (`assets/icon.png` & multi-resolution Windows `assets/icon.ico` resource).
- **Command-Line Utility (`inkveil-cli`)**
  - `encrypt` (defaults to v2 low-entropy; supports `--format binary`), `inspect` (displays container metadata and Shannon entropy without decrypting), and `verify` (in-memory authentication & integrity check).
