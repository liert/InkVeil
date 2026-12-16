# Changelog

All notable changes to **InkVeil（墨隐）** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
