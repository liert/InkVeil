use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use egui::{Align, Color32, Frame, Key, Layout, Margin, RichText, ScrollArea, TextEdit, Vec2};
use egui_commonmark::{CommonMarkCache, CommonMarkViewer};
use inkveil_core::{
    ContainerFormat, EncodingLanguage, FILE_EXTENSION, InMemoryDocument, KdfParams, LockedUtf8,
    PagedVault, ProcessHardeningReport, SessionKey, encrypt_markdown_file_with_options,
    inspect_file, normalize_folder_path, open_encrypted_file_with_session,
    rekey_and_save_file_with_options, save_encrypted_file_with_session, with_desktop_portal_access,
};
use zeroize::{Zeroize, Zeroizing};

use crate::fonts::configure_fonts;
use crate::markdown::{
    DocSearchMatch, MarkdownBlock, TocItem, find_document_matches, has_reference_link_definitions,
    parse_markdown_structure, prepare_markdown_for_render,
};
use crate::protect::{CaptureProtectionStatus, set_capture_protection};
use crate::theme::{ThemeMode, apply_theme};

/// Active view mode for an unlocked in-memory document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ViewMode {
    Rendered,
    SourceReadOnly,
    EditInMemory,
}

/// Idle auto-lock timeout presets (kept strictly in RAM, never persisted to disk).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoLockPreset {
    OneMin,
    FiveMin,
    FifteenMin,
    ThirtyMin,
    Disabled,
}

impl AutoLockPreset {
    const ALL: [Self; 5] = [
        Self::OneMin,
        Self::FiveMin,
        Self::FifteenMin,
        Self::ThirtyMin,
        Self::Disabled,
    ];

    fn duration(self) -> Option<Duration> {
        match self {
            Self::OneMin => Some(Duration::from_secs(60)),
            Self::FiveMin => Some(Duration::from_secs(5 * 60)),
            Self::FifteenMin => Some(Duration::from_secs(15 * 60)),
            Self::ThirtyMin => Some(Duration::from_secs(30 * 60)),
            Self::Disabled => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::OneMin => "1 分钟",
            Self::FiveMin => "5 分钟",
            Self::FifteenMin => "15 分钟",
            Self::ThirtyMin => "30 分钟",
            Self::Disabled => "关闭",
        }
    }
}

/// Deferred user action awaiting confirmation when the current document has unsaved edits.
#[derive(Debug, Clone)]
enum PendingAction {
    SwitchVaultDoc(u64),
    ManualLock,
    OpenDialog,
    CreateNew,
    CreateVault,
    ImportMarkdown,
    OpenPath(PathBuf),
    CloseWindow,
}

/// Active dialog/modal state.
enum ModalState {
    None,
    /// Prompt to confirm saving or discarding unsaved in-memory edits before proceeding.
    ConfirmUnsaved {
        action: PendingAction,
    },
    /// Prompt for password to unlock a selected single file (v1/v2) or paged Vault (v3).
    Unlock {
        path: PathBuf,
        is_vault: bool,
        header_info: String,
        password: Zeroizing<String>,
        show_password: bool,
        error: Option<String>,
    },
    /// Wizard to encrypt an existing plaintext `.md` file into a single encrypted file.
    EncryptImport {
        input_md: PathBuf,
        output_inkveil: PathBuf,
        format: ContainerFormat,
        language: EncodingLanguage,
        password: Zeroizing<String>,
        confirm_password: Zeroizing<String>,
        show_password: bool,
        error: Option<String>,
    },
    /// Wizard to create a brand-new single encrypted Markdown document.
    CreateNew {
        title: String,
        output_inkveil: Option<PathBuf>,
        format: ContainerFormat,
        language: EncodingLanguage,
        password: Zeroizing<String>,
        confirm_password: Zeroizing<String>,
        show_password: bool,
        error: Option<String>,
    },
    /// Wizard to create a brand-new v3 paged single-file low-entropy Vault.
    CreateVault {
        vault_name: String,
        output_path: Option<PathBuf>,
        language: EncodingLanguage,
        password: Zeroizing<String>,
        confirm_password: Zeroizing<String>,
        show_password: bool,
        error: Option<String>,
    },
    /// Prompt to create a new Markdown document inside the currently open Vault.
    VaultNewDoc {
        title: String,
        folder: String,
        error: Option<String>,
    },
    /// Prompt to create a new virtual folder inside the currently open Vault.
    VaultNewFolder {
        folder: String,
        error: Option<String>,
    },
    /// Prompt to rotate/change the encryption passphrase of the current single file or Vault.
    ChangePassword {
        language: EncodingLanguage,
        new_password: Zeroizing<String>,
        confirm_password: Zeroizing<String>,
        show_password: bool,
        error: Option<String>,
    },
}

impl ModalState {
    fn clear_secrets(&mut self) {
        match self {
            ModalState::None
            | ModalState::ConfirmUnsaved { .. }
            | ModalState::VaultNewDoc { .. }
            | ModalState::VaultNewFolder { .. } => {}
            ModalState::Unlock { password, .. } => password.zeroize(),
            ModalState::EncryptImport {
                password,
                confirm_password,
                ..
            }
            | ModalState::CreateNew {
                password,
                confirm_password,
                ..
            }
            | ModalState::CreateVault {
                password,
                confirm_password,
                ..
            } => {
                password.zeroize();
                confirm_password.zeroize();
            }
            ModalState::ChangePassword {
                new_password,
                confirm_password,
                ..
            } => {
                new_password.zeroize();
                confirm_password.zeroize();
            }
        }
    }
}

/// Decrypted document buffer living strictly in RAM with OS-locked rendered UTF-8 pages.
struct LoadedDocView {
    document: InMemoryDocument,
    render_markdown: LockedUtf8,
    toc: Vec<TocItem>,
    blocks: Vec<MarkdownBlock>,
    use_single_pass_render: bool,
    pending_scroll_block: Option<(usize, Align)>,
    pending_scroll_line: Option<usize>,
    dirty: bool,
    view_mode: ViewMode,
}

impl LoadedDocView {
    fn new(document: InMemoryDocument) -> Self {
        let prepared = prepare_markdown_for_render(&document.content);
        let (toc, blocks) = parse_markdown_structure(&prepared);
        let use_single_pass_render = has_reference_link_definitions(&prepared);
        let render_markdown = LockedUtf8::from_string(prepared);
        Self {
            document,
            render_markdown,
            toc,
            blocks,
            use_single_pass_render,
            pending_scroll_block: None,
            pending_scroll_line: None,
            dirty: false,
            view_mode: ViewMode::Rendered,
        }
    }

    fn refresh_derived(&mut self) {
        let prepared = prepare_markdown_for_render(&self.document.content);
        let (toc, blocks) = parse_markdown_structure(&prepared);
        self.toc = toc;
        self.blocks = blocks;
        self.use_single_pass_render = has_reference_link_definitions(&prepared);
        self.render_markdown.wipe();
        self.render_markdown = LockedUtf8::from_string(prepared);
    }

    fn wipe(&mut self) {
        self.document.wipe();
        self.render_markdown.wipe();
        for item in &mut self.toc {
            item.text.zeroize();
        }
        self.toc.clear();
        self.blocks.clear();
        self.pending_scroll_block = None;
        self.pending_scroll_line = None;
    }
}

impl Drop for LoadedDocView {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Single-file decrypted session (v1 binary or v2 low-entropy text).
struct SingleFileSession {
    file_path: PathBuf,
    session_key: SessionKey,
    view: LoadedDocView,
}

impl SingleFileSession {
    fn new(file_path: PathBuf, document: InMemoryDocument, session_key: SessionKey) -> Self {
        Self {
            file_path,
            session_key,
            view: LoadedDocView::new(document),
        }
    }

    fn wipe(&mut self) {
        self.session_key.wipe();
        self.view.wipe();
    }
}

impl Drop for SingleFileSession {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Active document currently opened inside a v3 paged single-file Vault.
struct ActiveVaultDoc {
    doc_id: u64,
    folder: String,
    view: LoadedDocView,
}

impl ActiveVaultDoc {
    fn wipe(&mut self) {
        self.folder.zeroize();
        self.view.wipe();
    }
}

impl Drop for ActiveVaultDoc {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Open v3 single-file paged low-entropy CoW Vault session.
/// Only the currently selected document's plaintext is decrypted in RAM at any time.
struct VaultSession {
    vault: PagedVault,
    active_doc: Option<ActiveVaultDoc>,
    pending_delete_id: Option<u64>,
}

impl VaultSession {
    fn new(vault: PagedVault) -> Self {
        Self {
            vault,
            active_doc: None,
            pending_delete_id: None,
        }
    }

    fn wipe(&mut self) {
        if let Some(mut doc) = self.active_doc.take() {
            doc.wipe();
        }
        self.vault.wipe();
    }
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        self.wipe();
    }
}

enum ActiveSession {
    SingleFile(SingleFileSession),
    Vault(VaultSession),
}

impl ActiveSession {
    fn wipe(&mut self) {
        match self {
            Self::SingleFile(s) => s.wipe(),
            Self::Vault(v) => v.wipe(),
        }
    }

    fn is_key_memory_locked(&self) -> bool {
        match self {
            Self::SingleFile(s) => s.session_key.is_memory_locked(),
            Self::Vault(v) => v.vault.is_memory_locked(),
        }
    }

    fn active_view(&self) -> Option<&LoadedDocView> {
        match self {
            Self::SingleFile(s) => Some(&s.view),
            Self::Vault(v) => v.active_doc.as_ref().map(|d| &d.view),
        }
    }

    fn active_view_mut(&mut self) -> Option<&mut LoadedDocView> {
        match self {
            Self::SingleFile(s) => Some(&mut s.view),
            Self::Vault(v) => v.active_doc.as_mut().map(|d| &mut d.view),
        }
    }

    fn display_path(&self) -> String {
        match self {
            Self::SingleFile(s) => s.file_path.display().to_string(),
            Self::Vault(v) => v.vault.path().display().to_string(),
        }
    }
}

pub struct InkVeilApp {
    session: Option<ActiveSession>,
    modal: ModalState,
    md_cache: CommonMarkCache,
    theme: ThemeMode,
    zoom: f32,
    show_sidebar: bool,
    status_banner: Option<(String, bool)>,
    theme_dirty: bool,
    hardening: ProcessHardeningReport,
    auto_lock: AutoLockPreset,
    lock_on_minimize: bool,
    veil_on_unfocus: bool,
    block_clipboard_copy: bool,
    anti_capture_enabled: bool,
    anti_capture_dirty: bool,
    capture_status: CaptureProtectionStatus,
    last_activity: Instant,
    /// Pure in-memory Vault sidebar title/folder filter (zeroized on lock/drop).
    vault_filter: Zeroizing<String>,
    /// Pure in-memory document search state (`Ctrl+F`, zeroized on lock/switch/close).
    doc_search_open: bool,
    doc_search_query: Zeroizing<String>,
    doc_search_matches: Vec<DocSearchMatch>,
    doc_search_idx: usize,
    doc_search_focus_req: bool,
    allow_window_close: bool,
}

impl InkVeilApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        initial_file: Option<PathBuf>,
        hardening: ProcessHardeningReport,
    ) -> Self {
        configure_fonts(&cc.egui_ctx);
        let theme = ThemeMode::Dark;
        let zoom = cc.egui_ctx.pixels_per_point().max(1.0);
        apply_theme(&cc.egui_ctx, theme, zoom);

        let anti_capture_enabled = true;
        let capture_status = set_capture_protection(cc, anti_capture_enabled);

        let mut app = Self {
            session: None,
            modal: ModalState::None,
            md_cache: CommonMarkCache::default(),
            theme,
            zoom,
            show_sidebar: true,
            status_banner: None,
            theme_dirty: false,
            hardening,
            auto_lock: AutoLockPreset::FiveMin,
            lock_on_minimize: true,
            veil_on_unfocus: true,
            block_clipboard_copy: true,
            anti_capture_enabled,
            anti_capture_dirty: false,
            capture_status,
            last_activity: Instant::now(),
            vault_filter: Zeroizing::new(String::new()),
            doc_search_open: false,
            doc_search_query: Zeroizing::new(String::new()),
            doc_search_matches: Vec::new(),
            doc_search_idx: 0,
            doc_search_focus_req: false,
            allow_window_close: false,
        };

        if let Some(path) = initial_file {
            app.handle_selected_path(path);
        }

        app
    }

    fn clear_search_state(&mut self) {
        self.doc_search_query.zeroize();
        for m in &mut self.doc_search_matches {
            m.snippet.zeroize();
        }
        self.doc_search_matches.clear();
        self.doc_search_idx = 0;
        self.doc_search_open = false;
        self.doc_search_focus_req = false;
    }

    fn refresh_doc_search_matches(&mut self) {
        for m in &mut self.doc_search_matches {
            m.snippet.zeroize();
        }
        self.doc_search_matches.clear();
        if let Some(view) = self.session.as_ref().and_then(|s| s.active_view()) {
            self.doc_search_matches =
                find_document_matches(&view.document.content, &self.doc_search_query);
        }
        if self.doc_search_matches.is_empty()
            || self.doc_search_idx >= self.doc_search_matches.len()
        {
            self.doc_search_idx = 0;
        }
    }

    fn jump_to_current_search_match(&mut self) {
        let Some(m) = self.doc_search_matches.get(self.doc_search_idx) else {
            return;
        };
        let target_line = m.line;
        if let Some(view) = self.session.as_mut().and_then(|s| s.active_view_mut()) {
            view.pending_scroll_line = Some(target_line);
            if !view.blocks.is_empty() {
                let block_idx = view
                    .blocks
                    .iter()
                    .position(|b| b.start_line <= target_line && target_line <= b.end_line)
                    .or_else(|| view.blocks.iter().position(|b| b.start_line >= target_line))
                    .unwrap_or(view.blocks.len() - 1);
                view.pending_scroll_block = Some((block_idx, Align::Center));
            }
        }
    }

    fn jump_to_toc_item(&mut self, toc_idx: usize) {
        if let Some(view) = self.session.as_mut().and_then(|s| s.active_view_mut())
            && let Some(item) = view.toc.get(toc_idx).cloned()
        {
            view.pending_scroll_line = Some(item.line);
            if item.block_index < view.blocks.len() {
                view.pending_scroll_block = Some((item.block_index, Align::TOP));
            }
        }
    }

    fn has_unsaved_changes(&self) -> bool {
        self.session
            .as_ref()
            .and_then(|s| s.active_view())
            .is_some_and(|v| v.dirty)
    }

    fn request_action_with_unsaved_guard(&mut self, action: PendingAction, ctx: &egui::Context) {
        if self.has_unsaved_changes() {
            self.modal.clear_secrets();
            self.modal = ModalState::ConfirmUnsaved { action };
        } else {
            self.execute_pending_action(action, ctx);
        }
    }

    fn execute_pending_action(&mut self, action: PendingAction, ctx: &egui::Context) {
        match action {
            PendingAction::SwitchVaultDoc(doc_id) => self.select_vault_doc(doc_id),
            PendingAction::ManualLock => self.lock_and_wipe_memory(),
            PendingAction::OpenDialog => self.open_encrypted_dialog(),
            PendingAction::CreateNew => self.begin_create_new(),
            PendingAction::CreateVault => self.begin_create_vault(),
            PendingAction::ImportMarkdown => self.import_markdown_dialog(),
            PendingAction::OpenPath(path) => self.handle_selected_path(path),
            PendingAction::CloseWindow => {
                self.lock_and_wipe_memory();
                self.allow_window_close = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    /// Immediately wipe all decrypted content, Vault index, RAM-locked keys, and caches.
    pub fn lock_and_wipe_memory_with_reason(&mut self, reason: &str) {
        if let Some(mut session) = self.session.take() {
            session.wipe();
        }
        self.vault_filter.zeroize();
        self.clear_search_state();
        self.modal.clear_secrets();
        self.modal = ModalState::None;
        self.md_cache = CommonMarkCache::default();
        self.status_banner = Some((reason.to_string(), false));
    }

    pub fn lock_and_wipe_memory(&mut self) {
        self.lock_and_wipe_memory_with_reason("已安全锁定并清零内存中的所有明文、目录索引与密钥");
    }

    /// Save currently modified document (either single file or localized CoW Vault pages).
    /// Returns `true` if saved cleanly or nothing needed saving.
    fn save_current_document(&mut self) -> bool {
        match &mut self.session {
            Some(ActiveSession::SingleFile(s)) => {
                match save_encrypted_file_with_session(
                    &s.file_path,
                    &s.view.document,
                    &s.session_key,
                ) {
                    Ok(()) => {
                        s.view.dirty = false;
                        s.view.refresh_derived();
                        self.status_banner = Some((
                            format!(
                                "已使用锁页会话密钥重新加密保存（全新随机 Nonce）: {}",
                                s.file_path.display()
                            ),
                            false,
                        ));
                        true
                    }
                    Err(e) => {
                        self.status_banner = Some((format!("加密保存失败: {e}"), true));
                        false
                    }
                }
            }
            Some(ActiveSession::Vault(v)) => {
                let Some(active) = &mut v.active_doc else {
                    return true;
                };
                let doc_id = active.doc_id;
                let folder = active.folder.clone();
                match v
                    .vault
                    .update_document(doc_id, &active.view.document, Some(&folder))
                {
                    Ok(report) => {
                        active.view.dirty = false;
                        active.view.refresh_derived();
                        self.status_banner = Some((
                            format!(
                                "已定点 CoW 增量保存（仅写 {} 页 / 库共 {} 页 · 单文件低熵）",
                                report.total_pages_written, report.total_vault_pages
                            ),
                            false,
                        ));
                        true
                    }
                    Err(e) => {
                        self.status_banner = Some((format!("加密库保存失败: {e}"), true));
                        false
                    }
                }
            }
            None => true,
        }
    }

    /// Open a document inside an unlocked Vault on demand, immediately wiping any previously opened doc.
    fn select_vault_doc(&mut self, doc_id: u64) {
        let Some(ActiveSession::Vault(v)) = &mut self.session else {
            return;
        };
        let Some(entry) = v.vault.get_doc_entry(doc_id).cloned() else {
            return;
        };
        match v.vault.read_document(doc_id) {
            Ok(doc) => {
                if let Some(mut old) = v.active_doc.take() {
                    old.wipe();
                }
                self.md_cache = CommonMarkCache::default();
                v.active_doc = Some(ActiveVaultDoc {
                    doc_id,
                    folder: entry.folder,
                    view: LoadedDocView::new(doc),
                });
                v.pending_delete_id = None;
                self.clear_search_state();
                self.status_banner = Some((
                    format!(
                        "已按需解密文档「{}」（占 {} 页，前一篇明文已清零）",
                        entry.title,
                        entry.pages.len()
                    ),
                    false,
                ));
            }
            Err(e) => {
                self.status_banner = Some((format!("解密文档失败: {e}"), true));
            }
        }
    }

    /// Import a local plaintext `.md` file directly into the currently unlocked Vault.
    fn import_markdown_into_vault(&mut self) {
        let is_vault = matches!(self.session, Some(ActiveSession::Vault(_)));
        if !is_vault {
            return;
        }

        let Some(md_path) = with_desktop_portal_access(|| {
            rfd::FileDialog::new()
                .set_title("选择要导入加密库的 Markdown 文件")
                .add_filter("Markdown 文档", &["md", "markdown", "txt"])
                .add_filter("所有文件", &["*"])
                .pick_file()
        }) else {
            return;
        };

        let raw_md = match std::fs::read_to_string(&md_path) {
            Ok(text) => Zeroizing::new(text),
            Err(e) => {
                self.status_banner = Some((format!("读取源文件失败: {e}"), true));
                return;
            }
        };

        let title = md_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Untitled")
            .to_string();
        let doc = InMemoryDocument::new_markdown(title.clone(), raw_md.as_str());

        let folder = match &self.session {
            Some(ActiveSession::Vault(v)) => v
                .active_doc
                .as_ref()
                .map(|d| d.folder.clone())
                .unwrap_or_default(),
            _ => String::new(),
        };

        let result = match &mut self.session {
            Some(ActiveSession::Vault(v)) => v.vault.create_document(&folder, &doc),
            _ => return,
        };

        match result {
            Ok((doc_id, report)) => {
                self.select_vault_doc(doc_id);
                self.status_banner = Some((
                    format!(
                        "已加密导入「{title}」至加密库（增量写 {} 页 / 共 {} 页；请自行清理原明文文件）",
                        report.total_pages_written, report.total_vault_pages
                    ),
                    false,
                ));
            }
            Err(e) => {
                self.status_banner = Some((format!("导入加密库失败: {e}"), true));
            }
        }
    }

    /// Check user interaction, idle auto-lock timeout, and minimize-to-lock triggers.
    fn enforce_security_timers(&mut self, ctx: &egui::Context) {
        if self.session.is_none() {
            return;
        }

        if self.lock_on_minimize {
            let is_minimized = ctx.input(|i| i.viewport().minimized == Some(true));
            if is_minimized {
                self.lock_and_wipe_memory_with_reason("窗口最小化，已自动锁定并清零内存");
                return;
            }
        }

        let had_activity = ctx.input(|i| {
            i.pointer.any_pressed()
                || i.pointer.any_down()
                || i.pointer.delta() != Vec2::ZERO
                || i.smooth_scroll_delta != Vec2::ZERO
                || !i.events.is_empty()
        });
        if had_activity {
            self.last_activity = Instant::now();
        }

        if let Some(limit) = self.auto_lock.duration() {
            if self.last_activity.elapsed() >= limit {
                self.lock_and_wipe_memory_with_reason(&format!(
                    "空闲超过 {}，已自动锁定并清零内存中的所有明文与密钥",
                    self.auto_lock.label()
                ));
                return;
            }
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }

    fn remaining_auto_lock_label(&self) -> Option<String> {
        let limit = self.auto_lock.duration()?;
        let elapsed = self.last_activity.elapsed();
        let rem = limit.saturating_sub(elapsed).as_secs();
        Some(format!("{:02}:{:02}", rem / 60, rem % 60))
    }

    fn handle_selected_path(&mut self, path: PathBuf) {
        // Auto-detect v3 paged single-file Vault first, then v1/v2 single-file container.
        if PagedVault::inspect(&path).is_ok() || inspect_file(&path).is_ok() {
            self.begin_unlock_file(path);
            return;
        }

        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if ext == "md" || ext == "markdown" || ext == "txt" {
            self.begin_encrypt_import(path);
        } else {
            self.status_banner = Some((
                format!(
                    "无法识别该文件: {}（请打开 InkVeil 加密文件/加密库，或导入 .md）",
                    path.display()
                ),
                true,
            ));
        }
    }

    fn begin_unlock_file(&mut self, path: PathBuf) {
        self.modal.clear_secrets();

        if let Ok(vinfo) = PagedVault::inspect(&path) {
            let desc = format!(
                "单文件分页加密库 (v{} · {}) · Argon2id ({} MiB, t={}, p={}) · 熵 {:.2} bits/B · {} 页",
                vinfo.version,
                vinfo.language.label(),
                vinfo.kdf.m_cost_kib / 1024,
                vinfo.kdf.t_cost,
                vinfo.kdf.p_cost,
                vinfo.shannon_entropy,
                vinfo.total_disk_pages
            );
            self.modal = ModalState::Unlock {
                path,
                is_vault: true,
                header_info: desc,
                password: Zeroizing::new(String::new()),
                show_password: false,
                error: None,
            };
            return;
        }

        match inspect_file(&path) {
            Ok(info) => {
                let lang_part = info
                    .header
                    .language
                    .map(|l| format!(" · {}", l.label()))
                    .unwrap_or_default();
                let desc = format!(
                    "{}{} · Argon2id ({} MiB, t={}, p={}) · 熵 {:.2} bits/B · {} 字节",
                    info.header.format.label(),
                    lang_part,
                    info.header.kdf.m_cost_kib / 1024,
                    info.header.kdf.t_cost,
                    info.header.kdf.p_cost,
                    info.shannon_entropy,
                    info.file_size
                );
                self.modal = ModalState::Unlock {
                    path,
                    is_vault: false,
                    header_info: desc,
                    password: Zeroizing::new(String::new()),
                    show_password: false,
                    error: None,
                };
            }
            Err(e) => {
                self.status_banner = Some((format!("无法读取加密容器头: {e}"), true));
            }
        }
    }

    fn begin_encrypt_import(&mut self, input_md: PathBuf) {
        self.modal.clear_secrets();
        let output_inkveil = input_md.with_extension(FILE_EXTENSION);
        self.modal = ModalState::EncryptImport {
            input_md,
            output_inkveil,
            format: ContainerFormat::LowEntropyV2,
            language: EncodingLanguage::default(),
            password: Zeroizing::new(String::new()),
            confirm_password: Zeroizing::new(String::new()),
            show_password: false,
            error: None,
        };
    }

    fn open_encrypted_dialog(&mut self) {
        if let Some(path) = with_desktop_portal_access(|| {
            rfd::FileDialog::new()
                .set_title("打开 InkVeil 加密文档或单文件加密库（自动识别）")
                .add_filter("InkVeil / 低熵文本", &[FILE_EXTENSION, "txt", "log", "dat"])
                .add_filter("所有文件", &["*"])
                .pick_file()
        }) {
            self.begin_unlock_file(path);
        }
    }

    fn import_markdown_dialog(&mut self) {
        if let Some(path) = with_desktop_portal_access(|| {
            rfd::FileDialog::new()
                .set_title("选择要加密导入的 Markdown 文件")
                .add_filter("Markdown 文档", &["md", "markdown", "txt"])
                .add_filter("所有文件", &["*"])
                .pick_file()
        }) {
            self.begin_encrypt_import(path);
        }
    }

    fn begin_create_new(&mut self) {
        self.modal.clear_secrets();
        self.modal = ModalState::CreateNew {
            title: "未命名加密笔记".to_string(),
            output_inkveil: None,
            format: ContainerFormat::LowEntropyV2,
            language: EncodingLanguage::default(),
            password: Zeroizing::new(String::new()),
            confirm_password: Zeroizing::new(String::new()),
            show_password: false,
            error: None,
        };
    }

    fn begin_create_vault(&mut self) {
        self.modal.clear_secrets();
        self.modal = ModalState::CreateVault {
            vault_name: "我的加密知识库".to_string(),
            output_path: None,
            language: EncodingLanguage::default(),
            password: Zeroizing::new(String::new()),
            confirm_password: Zeroizing::new(String::new()),
            show_password: false,
            error: None,
        };
    }

    fn begin_vault_new_doc(&mut self, default_folder: String) {
        self.modal.clear_secrets();
        self.modal = ModalState::VaultNewDoc {
            title: "新建加密笔记".to_string(),
            folder: default_folder,
            error: None,
        };
    }

    fn begin_vault_new_folder(&mut self) {
        self.modal.clear_secrets();
        self.modal = ModalState::VaultNewFolder {
            folder: String::new(),
            error: None,
        };
    }

    fn begin_change_password(&mut self) {
        let current_lang = match &self.session {
            Some(ActiveSession::SingleFile(s)) => s.session_key.language(),
            Some(ActiveSession::Vault(v)) => v.vault.language(),
            None => return,
        };
        self.modal.clear_secrets();
        self.modal = ModalState::ChangePassword {
            language: current_lang,
            new_password: Zeroizing::new(String::new()),
            confirm_password: Zeroizing::new(String::new()),
            show_password: false,
            error: None,
        };
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect()
        });
        if let Some(first) = dropped.into_iter().next() {
            self.request_action_with_unsaved_guard(PendingAction::OpenPath(first), ctx);
        }
    }

    fn render_top_toolbar(&mut self, ui: &mut egui::Ui) {
        #[derive(Default)]
        struct ToolbarActions {
            open: bool,
            create_vault: bool,
            import_md: bool,
            create_single: bool,
            set_view_mode: Option<ViewMode>,
            toggle_search: bool,
            save: bool,
            change_pw: bool,
            lock: bool,
            convert_low_entropy: bool,
        }

        let has_session = self.session.is_some();
        let search_open = self.doc_search_open;
        let active_doc_state = self
            .session
            .as_ref()
            .and_then(|s| s.active_view())
            .map(|v| (v.view_mode, v.dirty));

        let mut acts = ToolbarActions::default();

        let draw_left = |ui: &mut egui::Ui, acts: &mut ToolbarActions| {
            ui.label(
                RichText::new("InkVeil")
                    .strong()
                    .size(15.0)
                    .color(ui.visuals().hyperlink_color),
            );

            ui.menu_button("📂 文件", |ui| {
                if ui.button("📂 打开加密文件 / 加密库...").clicked() {
                    acts.open = true;
                    ui.close();
                }
                ui.separator();
                if ui.button("🗄 新建单文件加密库 (Vault)").clicked() {
                    acts.create_vault = true;
                    ui.close();
                }
                if ui.button("📝 新建单文件加密文档").clicked() {
                    acts.create_single = true;
                    ui.close();
                }
                if ui.button("🔐 加密导入本地 MD 文件...").clicked() {
                    acts.import_md = true;
                    ui.close();
                }
            });

            if has_session {
                if let Some((view_mode, dirty)) = active_doc_state {
                    ui.separator();
                    if ui
                        .selectable_label(view_mode == ViewMode::Rendered, "👁 阅读")
                        .clicked()
                    {
                        acts.set_view_mode = Some(ViewMode::Rendered);
                    }
                    if ui
                        .selectable_label(view_mode == ViewMode::SourceReadOnly, "📄 源码")
                        .clicked()
                    {
                        acts.set_view_mode = Some(ViewMode::SourceReadOnly);
                    }
                    if ui
                        .selectable_label(view_mode == ViewMode::EditInMemory, "✏ 编辑")
                        .clicked()
                    {
                        acts.set_view_mode = Some(ViewMode::EditInMemory);
                    }
                    if ui
                        .selectable_label(search_open, "🔍 查找")
                        .on_hover_text("在当前文档内查找关键词 (Ctrl+F)")
                        .clicked()
                    {
                        acts.toggle_search = true;
                    }

                    if dirty
                        && ui
                            .button(
                                RichText::new("💾 保存")
                                    .strong()
                                    .color(Color32::from_rgb(34, 197, 94)),
                            )
                            .on_hover_text("使用内存锁页密钥加密保存 (Ctrl+S)")
                            .clicked()
                    {
                        acts.save = true;
                    }
                }

                ui.separator();
                if ui
                    .button(RichText::new("🔒 锁定").color(Color32::from_rgb(248, 113, 113)))
                    .on_hover_text("立即锁定并清零内存明文、目录与密钥 (Ctrl+L)")
                    .clicked()
                {
                    acts.lock = true;
                }
            }
        };

        egui::Panel::top("inkveil_top_bar")
            .frame(
                Frame::new()
                    .fill(ui.visuals().window_fill)
                    .inner_margin(Margin::symmetric(10, 6))
                    .stroke(ui.visuals().widgets.noninteractive.bg_stroke),
            )
            .show(ui, |ui| {
                // Responsive breakpoint: wide windows split neatly left/right via `Sides`;
                // narrow windows or high zoom automatically wrap cleanly with zero overlap.
                let compact_wrap = ui.available_width() < 600.0;

                if compact_wrap {
                    ui.horizontal_wrapped(|ui| {
                        draw_left(ui, &mut acts);
                        ui.separator();
                        self.render_toolbar_right(
                            ui,
                            &mut acts.change_pw,
                            &mut acts.convert_low_entropy,
                        );
                    });
                } else {
                    let mut left_acts = ToolbarActions::default();
                    let mut right_change_pw = false;
                    let mut right_convert_v2 = false;
                    egui::Sides::new().spacing(8.0).show(
                        ui,
                        |ui| {
                            draw_left(ui, &mut left_acts);
                        },
                        |ui| {
                            self.render_toolbar_right(
                                ui,
                                &mut right_change_pw,
                                &mut right_convert_v2,
                            );
                        },
                    );
                    acts = left_acts;
                    acts.change_pw = right_change_pw;
                    acts.convert_low_entropy = right_convert_v2;
                }
            });

        let ctx = ui.ctx().clone();
        if let Some(new_mode) = acts.set_view_mode
            && let Some(session) = &mut self.session
            && let Some(view) = session.active_view_mut()
        {
            if new_mode == ViewMode::Rendered {
                view.refresh_derived();
            }
            view.view_mode = new_mode;
        }
        if acts.toggle_search {
            if self.doc_search_open {
                self.clear_search_state();
            } else {
                self.doc_search_open = true;
                self.doc_search_focus_req = true;
                self.refresh_doc_search_matches();
            }
        }
        if acts.open {
            self.request_action_with_unsaved_guard(PendingAction::OpenDialog, &ctx);
        }
        if acts.create_vault {
            self.request_action_with_unsaved_guard(PendingAction::CreateVault, &ctx);
        }
        if acts.import_md {
            self.request_action_with_unsaved_guard(PendingAction::ImportMarkdown, &ctx);
        }
        if acts.create_single {
            self.request_action_with_unsaved_guard(PendingAction::CreateNew, &ctx);
        }
        if acts.convert_low_entropy {
            if let Some(ActiveSession::SingleFile(s)) = &mut self.session {
                s.session_key.set_format(ContainerFormat::LowEntropyV2);
            }
            let _ = self.save_current_document();
        }
        if acts.save {
            let _ = self.save_current_document();
        }
        if acts.change_pw {
            self.begin_change_password();
        }
        if acts.lock {
            self.request_action_with_unsaved_guard(PendingAction::ManualLock, &ctx);
        }
    }

    fn render_toolbar_right(
        &mut self,
        ui: &mut egui::Ui,
        change_pw_req: &mut bool,
        convert_v2_req: &mut bool,
    ) {
        if self.session.is_some()
            && ui
                .selectable_label(self.show_sidebar, "📑 侧栏")
                .on_hover_text("显示/隐藏左侧目录与大纲")
                .clicked()
        {
            self.show_sidebar = !self.show_sidebar;
        }

        ui.menu_button("🛡 安全", |ui| {
            if self.session.is_some() {
                if ui.button("🔑 更改主密码（密钥轮换）...").clicked() {
                    *change_pw_req = true;
                    ui.close();
                }
                if let Some(ActiveSession::SingleFile(s)) = &self.session
                    && s.session_key.format() == ContainerFormat::BinaryV1
                    && ui.button("⬇ 转为低熵隐蔽文本 (v2) 并保存").clicked()
                {
                    *convert_v2_req = true;
                    ui.close();
                }
                ui.separator();
            }

            ui.label(RichText::new("纯内存会话策略（不落盘）").strong());
            ui.label("空闲自动锁定并清空内存:");
            ui.horizontal_wrapped(|ui| {
                for preset in AutoLockPreset::ALL {
                    if ui
                        .selectable_label(self.auto_lock == preset, preset.label())
                        .clicked()
                    {
                        self.auto_lock = preset;
                        self.last_activity = Instant::now();
                    }
                }
            });
            ui.separator();
            ui.checkbox(&mut self.lock_on_minimize, "窗口最小化时自动锁定");
            ui.checkbox(&mut self.veil_on_unfocus, "切出窗口自动隐私遮罩（防肩窥）");
            ui.checkbox(
                &mut self.block_clipboard_copy,
                "防复制保护（禁止明文写入系统剪贴板）",
            );
            #[cfg(windows)]
            if ui
                .checkbox(&mut self.anti_capture_enabled, "Windows 防截屏/防录屏保护")
                .changed()
            {
                self.anti_capture_dirty = true;
            }
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "进程加固: {} · 无障碍抓取已禁用",
                    self.hardening.summary()
                ))
                .small()
                .weak(),
            );
            ui.label(
                RichText::new(format!("窗口防捕获: {}", self.capture_status.short_label()))
                    .small()
                    .weak(),
            );
            if let Some(session) = &self.session {
                let key_lock = if session.is_key_memory_locked() {
                    "已生效"
                } else {
                    "受配额限制"
                };
                let body_lock = match session.active_view() {
                    Some(v) if v.render_markdown.is_locked() => "已生效",
                    Some(_) => "受配额限制",
                    None => "未加载文档",
                };
                ui.label(
                    RichText::new(format!(
                        "物理锁页: 主密钥({key_lock}) / 当前正文({body_lock})"
                    ))
                    .small()
                    .weak(),
                );
                match session {
                    ActiveSession::SingleFile(s) => {
                        let lang_info = if s.session_key.format() == ContainerFormat::LowEntropyV2 {
                            format!(" · {}", s.session_key.language().label())
                        } else {
                            String::new()
                        };
                        ui.label(
                            RichText::new(format!(
                                "文件格式: {}{}",
                                s.session_key.format().label(),
                                lang_info
                            ))
                            .small()
                            .weak(),
                        );
                    }
                    ActiveSession::Vault(v) => {
                        ui.label(
                            RichText::new(format!(
                                "加密库: v3 分页低熵 · {} ({} 页 / {} 空闲)",
                                v.vault.language().label(),
                                v.vault.total_pages(),
                                v.vault.free_page_count()
                            ))
                            .small()
                            .weak(),
                        );
                    }
                }
            }
        });

        ui.menu_button("🎨 视图", |ui| {
            if ui
                .button(format!("切换为 {}", self.theme.toggle().label()))
                .clicked()
            {
                self.theme = self.theme.toggle();
                self.theme_dirty = true;
            }
            ui.separator();
            ui.label(format!("界面缩放: {:.0}%", self.zoom * 100.0));
            ui.horizontal(|ui| {
                if ui.button("A-").on_hover_text("缩小界面").clicked() {
                    self.zoom = (self.zoom - 0.1).max(0.8);
                    self.theme_dirty = true;
                }
                if ui.button("100%").on_hover_text("重置缩放").clicked() {
                    self.zoom = 1.0;
                    self.theme_dirty = true;
                }
                if ui.button("A+").on_hover_text("放大界面").clicked() {
                    self.zoom = (self.zoom + 0.1).min(2.0);
                    self.theme_dirty = true;
                }
            });
        });
    }

    fn render_bottom_status_bar(&mut self, ui: &mut egui::Ui) {
        let veiled = self.is_privacy_veiled(ui.ctx());

        egui::Panel::bottom("inkveil_status_bar")
            .frame(
                Frame::new()
                    .fill(ui.visuals().window_fill)
                    .inner_margin(Margin::symmetric(10, 5))
                    .stroke(ui.visuals().widgets.noninteractive.bg_stroke),
            )
            .show(ui, |ui| {
                let compact = ui.available_width() < 760.0;

                let left_text = {
                    let lock_badge = if let Some(session) = &self.session {
                        if session.is_key_memory_locked() {
                            if compact {
                                "🛡 锁页·零落盘"
                            } else {
                                "🛡 物理锁页(防Swap) · 零明文落盘"
                            }
                        } else {
                            "🛡 纯内存 · 零落盘"
                        }
                    } else if compact {
                        "🛡 纯内存·零落盘"
                    } else {
                        "🛡 纯内存解密 · 零明文落盘"
                    };

                    let copy_badge = if self.block_clipboard_copy {
                        " · 防复制"
                    } else {
                        ""
                    };
                    if compact {
                        format!("{lock_badge}{copy_badge}")
                    } else {
                        format!(
                            "{lock_badge} · {}{copy_badge}",
                            self.capture_status.short_label()
                        )
                    }
                };

                let rem_label = if self.session.is_some() {
                    self.remaining_auto_lock_label()
                } else {
                    None
                };

                let right_info = if !veiled && let Some(session) = &self.session {
                    let full_path = session.display_path();
                    let short_name = std::path::Path::new(&full_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&full_path);
                    let detail = if let Some(view) = session.active_view() {
                        let chars = view.document.content.chars().count();
                        let state = if view.dirty {
                            "未保存*"
                        } else {
                            "已加密"
                        };
                        format!("{short_name} | {chars} 字 | {state}")
                    } else {
                        format!("{short_name} | 加密库已解锁")
                    };
                    Some((detail, full_path))
                } else {
                    None
                };

                egui::Sides::new().spacing(8.0).shrink_left().show(
                    ui,
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&left_text)
                                    .small()
                                    .color(Color32::from_rgb(52, 211, 153)),
                            )
                            .truncate(),
                        );

                        if let Some(rem) = &rem_label {
                            ui.separator();
                            ui.label(
                                RichText::new(format!("⏱ {rem}"))
                                    .small()
                                    .color(Color32::from_rgb(250, 204, 21)),
                            );
                        }

                        if let Some((msg, is_err)) = &self.status_banner {
                            ui.separator();
                            let color = if *is_err {
                                Color32::from_rgb(248, 113, 113)
                            } else {
                                Color32::from_rgb(96, 165, 250)
                            };
                            ui.add(
                                egui::Label::new(RichText::new(msg).small().color(color))
                                    .truncate(),
                            )
                            .on_hover_text(msg);
                        }
                    },
                    |ui| {
                        if let Some((detail, full_path)) = &right_info {
                            ui.add(
                                egui::Label::new(RichText::new(detail).small().weak()).truncate(),
                            )
                            .on_hover_text(full_path);
                        }
                    },
                );
            });
    }

    fn is_privacy_veiled(&self, ctx: &egui::Context) -> bool {
        self.session.is_some()
            && self.veil_on_unfocus
            && matches!(self.modal, ModalState::None)
            && ctx.input(|i| i.viewport().focused == Some(false))
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        if !self.show_sidebar || self.is_privacy_veiled(ui.ctx()) || self.session.is_none() {
            return;
        }

        let mut select_doc_id: Option<u64> = None;
        let mut delete_doc_id: Option<u64> = None;
        let mut request_new_doc_folder: Option<String> = None;
        let mut request_new_folder = false;
        let mut request_import_md = false;
        let mut clicked_toc_idx: Option<usize> = None;

        let is_vault = matches!(self.session, Some(ActiveSession::Vault(_)));
        let default_width = if is_vault { 270.0 } else { 220.0 };

        egui::Panel::left("inkveil_sidebar_panel")
            .resizable(true)
            .default_size(default_width)
            .min_size(180.0)
            .max_size(400.0)
            .frame(
                Frame::new()
                    .fill(ui.visuals().window_fill)
                    .inner_margin(Margin::same(12))
                    .stroke(ui.visuals().widgets.noninteractive.bg_stroke),
            )
            .show(ui, |ui| match &mut self.session {
                Some(ActiveSession::SingleFile(s)) => {
                    ui.label(RichText::new(&s.view.document.title).strong().size(15.0));
                    ui.label(RichText::new("文档大纲 (点击跳转)").small().weak());
                    ui.separator();
                    clicked_toc_idx = render_toc_list(ui, &s.view.toc);
                }
                Some(ActiveSession::Vault(v)) => {
                    ui.label(
                        RichText::new(format!("🗄 {}", v.vault.name()))
                            .strong()
                            .size(15.0),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{} 篇文档 · {} 页（{} 空闲）",
                            v.vault.docs().len(),
                            v.vault.total_pages(),
                            v.vault.free_page_count()
                        ))
                        .small()
                        .weak(),
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        let cur_folder = v
                            .active_doc
                            .as_ref()
                            .map(|d| d.folder.clone())
                            .unwrap_or_default();
                        if ui.small_button("+ 文档").clicked() {
                            request_new_doc_folder = Some(cur_folder);
                        }
                        if ui.small_button("+ 目录").clicked() {
                            request_new_folder = true;
                        }
                        if ui
                            .small_button("📥 导入")
                            .on_hover_text("将本地 .md 文件加密导入此库")
                            .clicked()
                        {
                            request_import_md = true;
                        }
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        let avail = (ui.available_width()
                            - if self.vault_filter.is_empty() {
                                0.0
                            } else {
                                24.0
                            })
                        .max(80.0);
                        ui.add(
                            TextEdit::singleline(&mut *self.vault_filter)
                                .hint_text("🔍 筛选标题或目录...")
                                .desired_width(avail),
                        );
                        if !self.vault_filter.is_empty()
                            && ui.small_button("×").on_hover_text("清空筛选").clicked()
                        {
                            self.vault_filter.zeroize();
                        }
                    });
                    ui.separator();

                    let filter_lower = self.vault_filter.trim().to_lowercase();
                    let is_filtering = !filter_lower.is_empty();

                    // Group documents by virtual folder (all stored encrypted inside Vault index).
                    let mut grouped: BTreeMap<String, Vec<(u64, String, usize)>> = BTreeMap::new();
                    if !is_filtering {
                        for folder in v.vault.folders() {
                            grouped.entry(folder.clone()).or_default();
                        }
                    }
                    for entry in v.vault.docs() {
                        if is_filtering {
                            let title_hit = entry.title.to_lowercase().contains(&filter_lower);
                            let folder_hit = entry.folder.to_lowercase().contains(&filter_lower);
                            if !title_hit && !folder_hit {
                                continue;
                            }
                        }
                        grouped.entry(entry.folder.clone()).or_default().push((
                            entry.id,
                            entry.title.clone(),
                            entry.pages.len(),
                        ));
                    }
                    if is_filtering {
                        for folder in v.vault.folders() {
                            if folder.to_lowercase().contains(&filter_lower) {
                                grouped.entry(folder.clone()).or_default();
                            }
                        }
                    }

                    let active_id = v.active_doc.as_ref().map(|d| d.doc_id);
                    let tree_height = (ui.available_height() * 0.58).max(150.0);
                    ScrollArea::vertical()
                        .id_salt("vault_tree_scroll")
                        .max_height(tree_height)
                        .show(ui, |ui| {
                            if grouped.is_empty() {
                                let hint = if is_filtering {
                                    "没有匹配当前筛选条件的文档或目录"
                                } else {
                                    "加密库为空，点击上方「+ 文档」或「📥 导入」开始使用"
                                };
                                ui.label(RichText::new(hint).small().weak());
                            }

                            // Root-level documents first
                            if let Some(root_docs) = grouped.get("") {
                                for (doc_id, title, pages) in root_docs {
                                    render_vault_doc_row(
                                        ui,
                                        *doc_id,
                                        title,
                                        *pages,
                                        active_id == Some(*doc_id),
                                        &mut v.pending_delete_id,
                                        &mut select_doc_id,
                                        &mut delete_doc_id,
                                    );
                                }
                            }

                            // Virtual folders
                            for (folder, docs) in &grouped {
                                if folder.is_empty() {
                                    continue;
                                }
                                egui::CollapsingHeader::new(format!(
                                    "📂 {folder} ({})",
                                    docs.len()
                                ))
                                .default_open(true)
                                .show(ui, |ui| {
                                    if docs.is_empty() {
                                        ui.label(RichText::new("（空目录）").small().weak());
                                    }
                                    for (doc_id, title, pages) in docs {
                                        render_vault_doc_row(
                                            ui,
                                            *doc_id,
                                            title,
                                            *pages,
                                            active_id == Some(*doc_id),
                                            &mut v.pending_delete_id,
                                            &mut select_doc_id,
                                            &mut delete_doc_id,
                                        );
                                    }
                                });
                            }
                        });

                    ui.separator();
                    ui.label(RichText::new("📑 当前文档大纲 (点击跳转)").small().weak());
                    if let Some(active) = &v.active_doc {
                        clicked_toc_idx = render_toc_list(ui, &active.view.toc);
                    } else {
                        ui.label(RichText::new("未选择文档").small().weak());
                    }
                }
                None => {}
            });

        let ctx = ui.ctx().clone();
        if let Some(toc_idx) = clicked_toc_idx {
            self.jump_to_toc_item(toc_idx);
        }
        if let Some(doc_id) = select_doc_id {
            let already_active = matches!(
                &self.session,
                Some(ActiveSession::Vault(v))
                    if v.active_doc.as_ref().is_some_and(|d| d.doc_id == doc_id)
            );
            if !already_active {
                self.request_action_with_unsaved_guard(PendingAction::SwitchVaultDoc(doc_id), &ctx);
            }
        }
        if let Some(doc_id) = delete_doc_id
            && let Some(ActiveSession::Vault(v)) = &mut self.session
        {
            let was_active = v.active_doc.as_ref().is_some_and(|d| d.doc_id == doc_id);
            match v.vault.delete_document(doc_id) {
                Ok(report) => {
                    if was_active && let Some(mut old) = v.active_doc.take() {
                        old.wipe();
                    }
                    v.pending_delete_id = None;
                    self.md_cache = CommonMarkCache::default();
                    self.status_banner = Some((
                        format!(
                            "已从加密库删除文档并回收加密页至空闲池（更新 {} 页）",
                            report.total_pages_written
                        ),
                        false,
                    ));
                }
                Err(e) => {
                    self.status_banner = Some((format!("删除文档失败: {e}"), true));
                }
            }
        }
        if let Some(folder) = request_new_doc_folder {
            self.begin_vault_new_doc(folder);
        }
        if request_new_folder {
            self.begin_vault_new_folder();
        }
        if request_import_md {
            self.import_markdown_into_vault();
        }
    }

    fn render_main_content(&mut self, ui: &mut egui::Ui) {
        let veiled = self.is_privacy_veiled(ui.ctx());
        let block_copy = self.block_clipboard_copy;

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(ui.visuals().panel_fill)
                    .inner_margin(Margin::symmetric(24, 18)),
            )
            .show(ui, |ui| {
                if veiled {
                    ui.vertical_centered(|ui| {
                        ui.add_space(120.0);
                        ui.label(
                            RichText::new("🛡 InkVeil 隐私幕布保护中")
                                .size(24.0)
                                .strong()
                                .color(ui.visuals().hyperlink_color),
                        );
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new("检测到已切换至其他窗口，正文、加密库目录与文件名已自动隐藏；切回本窗口即可恢复。")
                                .weak(),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("（按 Ctrl+L 或最小化窗口将立即彻底清零内存并锁定）")
                                .small()
                                .weak(),
                        );
                    });
                    return;
                }

                let has_active_doc = self
                    .session
                    .as_ref()
                    .and_then(|s| s.active_view())
                    .is_some();

                if has_active_doc && self.doc_search_open {
                    self.render_doc_search_bar(ui);
                    ui.add_space(6.0);
                }

                let active_match_line = if self.doc_search_open {
                    self.doc_search_matches
                        .get(self.doc_search_idx)
                        .map(|m| m.line)
                } else {
                    None
                };

                let mut edited_content = false;
                match &mut self.session {
                    Some(ActiveSession::SingleFile(s)) => {
                        if block_copy {
                            ui.style_mut().interaction.selectable_labels = false;
                        }
                        edited_content = render_doc_view(
                            ui,
                            &mut self.md_cache,
                            &mut s.view,
                            None,
                            active_match_line,
                        );
                    }
                    Some(ActiveSession::Vault(v)) => {
                        if block_copy {
                            ui.style_mut().interaction.selectable_labels = false;
                        }
                        if let Some(active) = &mut v.active_doc {
                            edited_content = render_doc_view(
                                ui,
                                &mut self.md_cache,
                                &mut active.view,
                                Some(&mut active.folder),
                                active_match_line,
                            );
                        } else {
                            ui.vertical_centered(|ui| {
                                ui.add_space(100.0);
                                ui.label(
                                    RichText::new(format!("🗄 加密库「{}」已解锁", v.vault.name()))
                                        .size(22.0)
                                        .strong()
                                        .color(ui.visuals().hyperlink_color),
                                );
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new(
                                        "当前仅加载了加密目录索引，所有文档正文均尚未解密（按需惰性解密）。",
                                    )
                                    .weak(),
                                );
                                ui.label(
                                    RichText::new(
                                        "请在左侧选择一篇文档阅读，或点击「+ 文档」/「📥 导入」添加文档。",
                                    )
                                    .weak(),
                                );
                            });
                        }
                    }
                    None => {
                        self.render_welcome_screen(ui);
                    }
                }

                if edited_content && self.doc_search_open {
                    self.refresh_doc_search_matches();
                }
            });
    }

    fn render_doc_search_bar(&mut self, ui: &mut egui::Ui) {
        let mut query_changed = false;
        let mut go_next = false;
        let mut go_prev = false;
        let mut close_req = false;

        Frame::new()
            .fill(ui.visuals().window_fill)
            .corner_radius(6.0)
            .inner_margin(Margin::symmetric(10, 6))
            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("🔍").strong());
                    let resp = ui.add(
                        TextEdit::singleline(&mut *self.doc_search_query)
                            .hint_text(
                                "输入关键词查找（Enter 下一个 · Shift+Enter 上一个 · Esc 关闭）",
                            )
                            .desired_width(240.0),
                    );
                    if self.doc_search_focus_req {
                        resp.request_focus();
                        self.doc_search_focus_req = false;
                    }
                    if resp.changed() {
                        query_changed = true;
                    }
                    if (resp.has_focus() || resp.lost_focus())
                        && ui.input(|i| i.key_pressed(Key::Enter))
                    {
                        if ui.input(|i| i.modifiers.shift) {
                            go_prev = true;
                        } else {
                            go_next = true;
                        }
                        resp.request_focus();
                    }

                    let total = self.doc_search_matches.len();
                    let counter = if self.doc_search_query.trim().is_empty() {
                        "输入搜索词".to_string()
                    } else if total == 0 {
                        "0 / 0（无匹配）".to_string()
                    } else {
                        format!("{} / {}", self.doc_search_idx + 1, total)
                    };
                    let counter_color = if !self.doc_search_query.trim().is_empty() && total == 0 {
                        Color32::from_rgb(248, 113, 113)
                    } else {
                        ui.visuals().text_color()
                    };
                    ui.label(RichText::new(counter).small().color(counter_color));

                    if ui
                        .add_enabled(total > 0, egui::Button::new("⬆").small())
                        .on_hover_text("上一处 (Shift+Enter)")
                        .clicked()
                    {
                        go_prev = true;
                    }
                    if ui
                        .add_enabled(total > 0, egui::Button::new("⬇").small())
                        .on_hover_text("下一处 (Enter)")
                        .clicked()
                    {
                        go_next = true;
                    }

                    if let Some(cur) = self.doc_search_matches.get(self.doc_search_idx) {
                        ui.separator();
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("第 {} 行: {}", cur.line, cur.snippet))
                                    .small()
                                    .weak(),
                            )
                            .truncate(),
                        );
                    }

                    if ui
                        .small_button("×")
                        .on_hover_text("关闭查找并清零搜索词 (Esc)")
                        .clicked()
                    {
                        close_req = true;
                    }
                });
            });

        if query_changed {
            self.doc_search_idx = 0;
            self.refresh_doc_search_matches();
            if !self.doc_search_matches.is_empty() {
                self.jump_to_current_search_match();
            }
        } else if go_next && !self.doc_search_matches.is_empty() {
            self.doc_search_idx = (self.doc_search_idx + 1) % self.doc_search_matches.len();
            self.jump_to_current_search_match();
        } else if go_prev && !self.doc_search_matches.is_empty() {
            self.doc_search_idx = if self.doc_search_idx == 0 {
                self.doc_search_matches.len() - 1
            } else {
                self.doc_search_idx - 1
            };
            self.jump_to_current_search_match();
        }
        if close_req {
            self.clear_search_state();
        }
    }

    fn render_welcome_screen(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(52.0);
            ui.label(
                RichText::new("InkVeil · 墨隐")
                    .size(34.0)
                    .strong()
                    .color(ui.visuals().hyperlink_color),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("加密文档纯内存安全阅读器（明文与密钥零落盘 · 低熵无魔数存储）")
                    .size(16.0)
                    .weak(),
            );
            ui.add_space(24.0);

            Frame::new()
                .fill(ui.visuals().window_fill)
                .corner_radius(12.0)
                .inner_margin(Margin::same(24))
                .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                .show(ui, |ui| {
                    ui.set_max_width(620.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("安全架构保障").strong().size(15.0));
                        ui.add_space(8.0);
                        ui.label("• 单文件分页加密库 (Vault v3)：整套多级文件夹与真实文件名全部隐藏进单一低熵文件，修改单篇仅定点增量写回对应页");
                        ui.label("• 低熵无魔数编码：香农熵 ~4.22 bits/byte，纯可读 ASCII 文本，无固定加密特征头");
                        ui.label("• 物理内存锁页：主密钥与当前阅读正文锁在物理 RAM (mlock/VirtualLock) 防换出 Swap，切篇即清零上一篇");
                        ui.label("• 多维阅读防护：禁用无障碍树抓取、Windows 防截屏、防复制剪贴板拦截、切屏隐私幕布、自动锁定");
                        ui.label("• 支持直接拖拽任意加密文件、加密库或 .md 文件到本窗口");
                    });
                });

            ui.add_space(24.0);
            ui.horizontal_wrapped(|ui| {
                let row_w = 500.0f32.min(ui.available_width());
                ui.add_space(((ui.available_width() - row_w) * 0.5).max(0.0));
                if ui
                    .add_sized(Vec2::new(118.0, 36.0), egui::Button::new("📂 打开文件/库"))
                    .clicked()
                {
                    self.open_encrypted_dialog();
                }
                if ui
                    .add_sized(Vec2::new(118.0, 36.0), egui::Button::new("🗄 新建加密库"))
                    .clicked()
                {
                    self.begin_create_vault();
                }
                if ui
                    .add_sized(Vec2::new(118.0, 36.0), egui::Button::new("🔐 导入 MD"))
                    .clicked()
                {
                    self.import_markdown_dialog();
                }
                if ui
                    .add_sized(Vec2::new(118.0, 36.0), egui::Button::new("📝 新建单文件"))
                    .clicked()
                {
                    self.begin_create_new();
                }
            });
        });
    }

    fn render_modals(&mut self, ctx: &egui::Context) {
        enum ModalAction {
            None,
            Close,
            SaveAndRun(PendingAction),
            DiscardAndRun(PendingAction),
            UnlockSingleOk(PathBuf, InMemoryDocument, SessionKey),
            UnlockVaultOk(PagedVault),
            ImportOk(PathBuf),
            CreateSingleOk(PathBuf, InMemoryDocument, SessionKey),
            CreateVaultOk(PagedVault),
            VaultDocCreated(u64, String, usize, u32),
            VaultFolderCreated(String),
            RekeySingleOk(SessionKey),
            RekeyVaultOk,
        }

        let mut action = ModalAction::None;

        match &mut self.modal {
            ModalState::None => {}
            ModalState::ConfirmUnsaved { action: pending } => {
                let pending_clone = pending.clone();
                egui::Window::new("⚠ 当前文档有未保存的修改")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(430.0)
                    .max_width(430.0)
                    .show(ctx, |ui| {
                        ui.label("继续当前操作将离开并清零当前编辑中的内存内容。");
                        ui.label(
                            RichText::new("建议先加密保存，避免误操作丢失未保存的修改。")
                                .small()
                                .weak(),
                        );
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui
                                .button(
                                    RichText::new("💾 保存并继续")
                                        .strong()
                                        .color(Color32::from_rgb(34, 197, 94)),
                                )
                                .clicked()
                            {
                                action = ModalAction::SaveAndRun(pending_clone.clone());
                            }
                            if ui
                                .button(
                                    RichText::new("丢弃修改并继续")
                                        .color(Color32::from_rgb(248, 113, 113)),
                                )
                                .clicked()
                            {
                                action = ModalAction::DiscardAndRun(pending_clone);
                            }
                            if ui.button("取消").clicked() {
                                action = ModalAction::Close;
                            }
                        });
                    });
            }
            ModalState::Unlock {
                path,
                is_vault,
                header_info,
                password,
                show_password,
                error,
            } => {
                let win_title = if *is_vault {
                    "🔓 解锁单文件加密库（仅内存解密索引）"
                } else {
                    "🔓 解锁加密文档（仅内存解密）"
                };
                egui::Window::new(win_title)
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(470.0)
                    .max_width(470.0)
                    .show(ctx, |ui| {
                        ui.label(RichText::new(format!("文件: {}", path.display())).strong());
                        ui.label(RichText::new(header_info.as_str()).small().weak());
                        ui.add_space(10.0);

                        ui.label("请输入解密密码（解锁后原密码立即销毁，仅保留物理锁页密钥）:");
                        let resp = ui.add(
                            TextEdit::singleline(&mut **password)
                                .password(!*show_password)
                                .desired_width(f32::INFINITY)
                                .hint_text("输入密码后按回车解锁..."),
                        );
                        if !resp.has_focus() && error.is_none() {
                            resp.request_focus();
                        }
                        ui.checkbox(show_password, "显示密码");

                        if let Some(err) = error {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(err.as_str()).color(Color32::from_rgb(248, 113, 113)),
                            );
                        }

                        ui.add_space(12.0);
                        let submit_enter =
                            resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        ui.horizontal(|ui| {
                            if ui.button("🔓 解密打开").clicked() || submit_enter {
                                if *is_vault {
                                    match PagedVault::open(path, password) {
                                        Ok(vault) => {
                                            password.zeroize();
                                            action = ModalAction::UnlockVaultOk(vault);
                                        }
                                        Err(e) => *error = Some(e.to_string()),
                                    }
                                } else {
                                    match open_encrypted_file_with_session(path, password) {
                                        Ok((doc, session_key)) => {
                                            password.zeroize();
                                            action = ModalAction::UnlockSingleOk(
                                                path.clone(),
                                                doc,
                                                session_key,
                                            );
                                        }
                                        Err(e) => *error = Some(e.to_string()),
                                    }
                                }
                            }
                            if ui.button("取消").clicked() {
                                password.zeroize();
                                action = ModalAction::Close;
                            }
                        });
                    });
            }
            ModalState::EncryptImport {
                input_md,
                output_inkveil,
                format,
                language,
                password,
                confirm_password,
                show_password,
                error,
            } => {
                egui::Window::new("🔐 加密导入 Markdown 文件")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(500.0)
                    .max_width(500.0)
                    .show(ctx, |ui| {
                        ui.label(format!("源 Markdown: {}", input_md.display()));
                        ui.horizontal(|ui| {
                            let mut out_str = output_inkveil.display().to_string();
                            ui.label("输出路径:");
                            if ui
                                .add(TextEdit::singleline(&mut out_str).desired_width(290.0))
                                .changed()
                            {
                                *output_inkveil = PathBuf::from(out_str.trim());
                            }
                            if ui.button("更改路径").clicked()
                                && let Some(save_path) = with_desktop_portal_access(|| {
                                    rfd::FileDialog::new()
                                        .set_title("选择加密文件保存位置（支持自定义任意后缀）")
                                        .add_filter("InkVeil / 文本", &[FILE_EXTENSION, "txt"])
                                        .add_filter("所有文件", &["*"])
                                        .save_file()
                                })
                            {
                                *output_inkveil = save_path;
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.label("存储格式:");
                            ui.selectable_value(
                                format,
                                ContainerFormat::LowEntropyV2,
                                "低熵文本 v2 (推荐·无魔数)",
                            );
                            ui.selectable_value(
                                format,
                                ContainerFormat::BinaryV1,
                                "紧凑二进制 v1",
                            );
                        });
                        if *format == ContainerFormat::LowEntropyV2 {
                            ui.add_space(4.0);
                            render_language_selector(ui, "import_lang_combo", language);
                        }
                        ui.add_space(8.0);

                        ui.label("设置加密密码（仅用于内存中 Argon2id 派生密钥，绝不落盘）:");
                        ui.add(
                            TextEdit::singleline(&mut **password)
                                .password(!*show_password)
                                .desired_width(f32::INFINITY),
                        );
                        ui.label("再次确认密码:");
                        ui.add(
                            TextEdit::singleline(&mut **confirm_password)
                                .password(!*show_password)
                                .desired_width(f32::INFINITY),
                        );
                        ui.checkbox(show_password, "显示密码");

                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("注意：导入后原明文 .md 文件不会被自动删除，如需彻底无痕请手动安全删除原文件。")
                                .small()
                                .weak(),
                        );

                        if let Some(err) = error {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(err.as_str())
                                    .color(Color32::from_rgb(248, 113, 113)),
                            );
                        }

                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui.button("🔐 立即加密保存").clicked() {
                                if password.is_empty() {
                                    *error = Some("密码不能为空".to_string());
                                } else if *password != *confirm_password {
                                    *error = Some("两次输入的密码不一致".to_string());
                                } else {
                                    match encrypt_markdown_file_with_options(
                                        input_md,
                                        output_inkveil,
                                        password,
                                        KdfParams::default(),
                                        *format,
                                        *language,
                                    ) {
                                        Ok(()) => {
                                            password.zeroize();
                                            confirm_password.zeroize();
                                            action = ModalAction::ImportOk(output_inkveil.clone());
                                        }
                                        Err(e) => *error = Some(e.to_string()),
                                    }
                                }
                            }
                            if ui.button("取消").clicked() {
                                password.zeroize();
                                confirm_password.zeroize();
                                action = ModalAction::Close;
                            }
                        });
                    });
            }
            ModalState::CreateNew {
                title,
                output_inkveil,
                format,
                language,
                password,
                confirm_password,
                show_password,
                error,
            } => {
                egui::Window::new("📝 新建单文件加密 Markdown 文档")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(500.0)
                    .max_width(500.0)
                    .show(ctx, |ui| {
                        ui.label("文档标题:");
                        ui.add(TextEdit::singleline(title).desired_width(f32::INFINITY));
                        ui.add_space(6.0);

                        ui.horizontal(|ui| {
                            let mut path_str = output_inkveil
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_default();
                            ui.label("保存路径:");
                            if ui
                                .add(
                                    TextEdit::singleline(&mut path_str)
                                        .desired_width(290.0)
                                        .hint_text("可自由指定任意后缀如 .inkveil / .txt ..."),
                                )
                                .changed()
                            {
                                let trimmed = path_str.trim();
                                *output_inkveil = if trimmed.is_empty() {
                                    None
                                } else {
                                    Some(PathBuf::from(trimmed))
                                };
                            }
                            if ui.button("选择路径").clicked()
                                && let Some(p) = with_desktop_portal_access(|| {
                                    rfd::FileDialog::new()
                                        .set_title("新建 InkVeil 加密文档")
                                        .set_file_name(format!("{title}.{FILE_EXTENSION}"))
                                        .add_filter("InkVeil / 文本", &[FILE_EXTENSION, "txt"])
                                        .add_filter("所有文件", &["*"])
                                        .save_file()
                                })
                            {
                                *output_inkveil = Some(p);
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.label("存储格式:");
                            ui.selectable_value(
                                format,
                                ContainerFormat::LowEntropyV2,
                                "低熵文本 v2 (推荐·无魔数)",
                            );
                            ui.selectable_value(format, ContainerFormat::BinaryV1, "紧凑二进制 v1");
                        });
                        if *format == ContainerFormat::LowEntropyV2 {
                            ui.add_space(4.0);
                            render_language_selector(ui, "create_single_lang_combo", language);
                        }
                        ui.add_space(8.0);

                        ui.label("设置加密密码:");
                        ui.add(
                            TextEdit::singleline(&mut **password)
                                .password(!*show_password)
                                .desired_width(f32::INFINITY),
                        );
                        ui.label("再次确认密码:");
                        ui.add(
                            TextEdit::singleline(&mut **confirm_password)
                                .password(!*show_password)
                                .desired_width(f32::INFINITY),
                        );
                        ui.checkbox(show_password, "显示密码");

                        if let Some(err) = error {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(err.as_str()).color(Color32::from_rgb(248, 113, 113)),
                            );
                        }

                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui.button("创建并加密").clicked() {
                                if password.is_empty() {
                                    *error = Some("密码不能为空".to_string());
                                } else if *password != *confirm_password {
                                    *error = Some("两次输入的密码不一致".to_string());
                                } else if let Some(path) = output_inkveil.clone() {
                                    let initial_md =
                                        format!("# {title}\n\n在此输入您的加密 Markdown 内容...\n");
                                    let doc =
                                        InMemoryDocument::new_markdown(title.clone(), initial_md);
                                    match rekey_and_save_file_with_options(
                                        &path,
                                        &doc,
                                        password,
                                        KdfParams::default(),
                                        *format,
                                        *language,
                                    ) {
                                        Ok(session_key) => {
                                            password.zeroize();
                                            confirm_password.zeroize();
                                            action =
                                                ModalAction::CreateSingleOk(path, doc, session_key);
                                        }
                                        Err(e) => *error = Some(e.to_string()),
                                    }
                                } else {
                                    *error = Some("请先选择保存路径".to_string());
                                }
                            }
                            if ui.button("取消").clicked() {
                                password.zeroize();
                                confirm_password.zeroize();
                                action = ModalAction::Close;
                            }
                        });
                    });
            }
            ModalState::CreateVault {
                vault_name,
                output_path,
                language,
                password,
                confirm_password,
                show_password,
                error,
            } => {
                egui::Window::new("🗄 新建单文件分页低熵加密库 (Vault v3)")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(510.0)
                    .max_width(510.0)
                    .show(ctx, |ui| {
                        ui.label(
                            RichText::new("所有文件夹、真实文件名与文档正文均加密存放在同一个低熵文件中，修改单篇仅增量重写对应页。")
                                .small()
                                .weak(),
                        );
                        ui.add_space(6.0);

                        ui.label("加密库名称（仅存密文内，磁盘不可见）:");
                        ui.add(TextEdit::singleline(vault_name).desired_width(f32::INFINITY));
                        ui.add_space(6.0);

                        ui.horizontal(|ui| {
                            let mut path_str = output_path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_default();
                            ui.label("磁盘路径:");
                            if ui
                                .add(
                                    TextEdit::singleline(&mut path_str)
                                        .desired_width(300.0)
                                        .hint_text("建议用中性文件名，如 notes.txt / workspace.dat"),
                                )
                                .changed()
                            {
                                let trimmed = path_str.trim();
                                *output_path = if trimmed.is_empty() {
                                    None
                                } else {
                                    Some(PathBuf::from(trimmed))
                                };
                            }
                            if ui.button("选择路径").clicked()
                                && let Some(p) = with_desktop_portal_access(|| {
                                    rfd::FileDialog::new()
                                        .set_title("创建单文件分页加密库")
                                        .set_file_name("notes.txt")
                                        .add_filter("低熵文本 / InkVeil", &["txt", FILE_EXTENSION])
                                        .add_filter("所有文件", &["*"])
                                        .save_file()
                                })
                            {
                                *output_path = Some(p);
                            }
                        });
                        ui.add_space(6.0);
                        render_language_selector(ui, "create_vault_lang_combo", language);
                        ui.add_space(8.0);

                        ui.label("设置主密码:");
                        ui.add(
                            TextEdit::singleline(&mut **password)
                                .password(!*show_password)
                                .desired_width(f32::INFINITY),
                        );
                        ui.label("再次确认主密码:");
                        ui.add(
                            TextEdit::singleline(&mut **confirm_password)
                                .password(!*show_password)
                                .desired_width(f32::INFINITY),
                        );
                        ui.checkbox(show_password, "显示密码");

                        if let Some(err) = error {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(err.as_str())
                                    .color(Color32::from_rgb(248, 113, 113)),
                            );
                        }

                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui.button("🗄 创建加密库").clicked() {
                                if password.is_empty() {
                                    *error = Some("主密码不能为空".to_string());
                                } else if *password != *confirm_password {
                                    *error = Some("两次输入的主密码不一致".to_string());
                                } else if let Some(path) = output_path.clone() {
                                    match PagedVault::create_with_language(
                                        &path,
                                        vault_name.trim(),
                                        password,
                                        KdfParams::default(),
                                        *language,
                                    ) {
                                        Ok(vault) => {
                                            password.zeroize();
                                            confirm_password.zeroize();
                                            action = ModalAction::CreateVaultOk(vault);
                                        }
                                        Err(e) => *error = Some(e.to_string()),
                                    }
                                } else {
                                    *error = Some("请先选择加密库保存路径".to_string());
                                }
                            }
                            if ui.button("取消").clicked() {
                                password.zeroize();
                                confirm_password.zeroize();
                                action = ModalAction::Close;
                            }
                        });
                    });
            }
            ModalState::VaultNewDoc {
                title,
                folder,
                error,
            } => {
                egui::Window::new("📝 在加密库中新建文档")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(430.0)
                    .max_width(430.0)
                    .show(ctx, |ui| {
                        ui.label("文档标题（仅加密存储在库内，磁盘不露文件名）:");
                        ui.add(TextEdit::singleline(title).desired_width(f32::INFINITY));
                        ui.add_space(6.0);
                        ui.label("所属虚拟文件夹（留空为根目录，支持多级如 工作/设计）:");
                        ui.add(TextEdit::singleline(folder).desired_width(f32::INFINITY));

                        if let Some(err) = error {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(err.as_str()).color(Color32::from_rgb(248, 113, 113)),
                            );
                        }

                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui.button("创建并打开编辑").clicked() {
                                let t = title.trim();
                                if t.is_empty() {
                                    *error = Some("文档标题不能为空".to_string());
                                } else if let Some(ActiveSession::Vault(v)) = &mut self.session {
                                    let initial_md =
                                        format!("# {t}\n\n在此输入您的加密 Markdown 内容...\n");
                                    let doc = InMemoryDocument::new_markdown(t, initial_md);
                                    match v.vault.create_document(folder.as_str(), &doc) {
                                        Ok((doc_id, report)) => {
                                            action = ModalAction::VaultDocCreated(
                                                doc_id,
                                                t.to_string(),
                                                report.total_pages_written,
                                                report.total_vault_pages,
                                            );
                                        }
                                        Err(e) => *error = Some(e.to_string()),
                                    }
                                }
                            }
                            if ui.button("取消").clicked() {
                                action = ModalAction::Close;
                            }
                        });
                    });
            }
            ModalState::VaultNewFolder { folder, error } => {
                egui::Window::new("📂 新建虚拟文件夹")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(420.0)
                    .max_width(420.0)
                    .show(ctx, |ui| {
                        ui.label("文件夹路径（例如 个人笔记 或 工作/架构设计）:");
                        ui.add(TextEdit::singleline(folder).desired_width(f32::INFINITY));

                        if let Some(err) = error {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(err.as_str()).color(Color32::from_rgb(248, 113, 113)),
                            );
                        }

                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui.button("创建目录").clicked() {
                                let norm = normalize_folder_path(folder);
                                if norm.is_empty() {
                                    *error = Some("文件夹名称不能为空".to_string());
                                } else if let Some(ActiveSession::Vault(v)) = &mut self.session {
                                    match v.vault.create_folder(&norm) {
                                        Ok(_) => action = ModalAction::VaultFolderCreated(norm),
                                        Err(e) => *error = Some(e.to_string()),
                                    }
                                }
                            }
                            if ui.button("取消").clicked() {
                                action = ModalAction::Close;
                            }
                        });
                    });
            }
            ModalState::ChangePassword {
                language,
                new_password,
                confirm_password,
                show_password,
                error,
            } => {
                egui::Window::new("🔑 更改主密码（密钥轮换）")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(460.0)
                    .max_width(460.0)
                    .show(ctx, |ui| {
                        let supports_lang = match &self.session {
                            Some(ActiveSession::SingleFile(s)) => {
                                s.session_key.format() == ContainerFormat::LowEntropyV2
                            }
                            Some(ActiveSession::Vault(_)) => true,
                            None => false,
                        };
                        if let Some(session) = &self.session {
                            ui.label(format!("当前目标: {}", session.display_path()));
                        }
                        ui.label(
                            RichText::new("将生成全新随机 Salt 与 Nonce 重新加密写盘，并轮换内存中的锁页主密钥。")
                                .small()
                                .weak(),
                        );
                        if supports_lang {
                            ui.add_space(6.0);
                            render_language_selector(ui, "rekey_lang_combo", language);
                        }
                        ui.add_space(8.0);

                        ui.label("新密码:");
                        ui.add(
                            TextEdit::singleline(&mut **new_password)
                                .password(!*show_password)
                                .desired_width(f32::INFINITY),
                        );
                        ui.label("确认新密码:");
                        ui.add(
                            TextEdit::singleline(&mut **confirm_password)
                                .password(!*show_password)
                                .desired_width(f32::INFINITY),
                        );
                        ui.checkbox(show_password, "显示密码");

                        if let Some(err) = error {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(err.as_str())
                                    .color(Color32::from_rgb(248, 113, 113)),
                            );
                        }

                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui.button("🔑 确认改密并重新加密").clicked() {
                                if new_password.is_empty() {
                                    *error = Some("新密码不能为空".to_string());
                                } else if *new_password != *confirm_password {
                                    *error = Some("两次输入的新密码不一致".to_string());
                                } else {
                                    match &mut self.session {
                                        Some(ActiveSession::SingleFile(s)) => {
                                            match rekey_and_save_file_with_options(
                                                &s.file_path,
                                                &s.view.document,
                                                new_password,
                                                KdfParams::default(),
                                                s.session_key.format(),
                                                *language,
                                            ) {
                                                Ok(new_session_key) => {
                                                    new_password.zeroize();
                                                    confirm_password.zeroize();
                                                    action = ModalAction::RekeySingleOk(
                                                        new_session_key,
                                                    );
                                                }
                                                Err(e) => *error = Some(e.to_string()),
                                            }
                                        }
                                        Some(ActiveSession::Vault(v)) => {
                                            match v.vault.change_password_with_language(
                                                new_password,
                                                KdfParams::default(),
                                                *language,
                                            ) {
                                                Ok(()) => {
                                                    new_password.zeroize();
                                                    confirm_password.zeroize();
                                                    action = ModalAction::RekeyVaultOk;
                                                }
                                                Err(e) => *error = Some(e.to_string()),
                                            }
                                        }
                                        None => {}
                                    }
                                }
                            }
                            if ui.button("取消").clicked() {
                                new_password.zeroize();
                                confirm_password.zeroize();
                                action = ModalAction::Close;
                            }
                        });
                    });
            }
        }

        match action {
            ModalAction::None => {}
            ModalAction::Close => {
                self.modal.clear_secrets();
                self.modal = ModalState::None;
            }
            ModalAction::SaveAndRun(pending) => {
                self.modal = ModalState::None;
                if self.save_current_document() {
                    self.execute_pending_action(pending, ctx);
                }
            }
            ModalAction::DiscardAndRun(pending) => {
                self.modal = ModalState::None;
                self.execute_pending_action(pending, ctx);
            }
            ModalAction::UnlockSingleOk(path, doc, session_key) => {
                if let Some(mut old) = self.session.take() {
                    old.wipe();
                }
                self.vault_filter.zeroize();
                self.clear_search_state();
                self.md_cache = CommonMarkCache::default();
                let locked_msg = if session_key.is_memory_locked() {
                    "物理锁页已启用"
                } else {
                    "标准零落盘内存"
                };
                self.session = Some(ActiveSession::SingleFile(SingleFileSession::new(
                    path.clone(),
                    doc,
                    session_key,
                )));
                self.last_activity = Instant::now();
                self.modal = ModalState::None;
                self.status_banner = Some((
                    format!("已纯内存解密（{locked_msg}）: {}", path.display()),
                    false,
                ));
            }
            ModalAction::UnlockVaultOk(vault) => {
                if let Some(mut old) = self.session.take() {
                    old.wipe();
                }
                self.vault_filter.zeroize();
                self.clear_search_state();
                self.md_cache = CommonMarkCache::default();
                let first_doc_id = vault.docs().first().map(|d| d.id);
                let msg = format!(
                    "已解锁加密库「{}」（{} 篇文档 · {} 页低熵单文件）",
                    vault.name(),
                    vault.docs().len(),
                    vault.total_pages()
                );
                self.session = Some(ActiveSession::Vault(VaultSession::new(vault)));
                self.last_activity = Instant::now();
                self.modal = ModalState::None;
                if let Some(id) = first_doc_id {
                    self.select_vault_doc(id);
                }
                self.status_banner = Some((msg, false));
            }
            ModalAction::ImportOk(out_path) => {
                self.modal = ModalState::None;
                self.status_banner = Some((
                    format!("已加密生成 {}，请输入密码解锁查看", out_path.display()),
                    false,
                ));
                self.begin_unlock_file(out_path);
            }
            ModalAction::CreateSingleOk(path, doc, session_key) => {
                if let Some(mut old) = self.session.take() {
                    old.wipe();
                }
                self.vault_filter.zeroize();
                self.clear_search_state();
                self.md_cache = CommonMarkCache::default();
                let mut single = SingleFileSession::new(path.clone(), doc, session_key);
                single.view.view_mode = ViewMode::EditInMemory;
                self.session = Some(ActiveSession::SingleFile(single));
                self.last_activity = Instant::now();
                self.modal = ModalState::None;
                self.status_banner = Some((
                    format!(
                        "已创建低熵加密文档（锁页会话密钥已就绪，支持 Ctrl+S 保存）: {}",
                        path.display()
                    ),
                    false,
                ));
            }
            ModalAction::CreateVaultOk(vault) => {
                if let Some(mut old) = self.session.take() {
                    old.wipe();
                }
                self.vault_filter.zeroize();
                self.clear_search_state();
                self.md_cache = CommonMarkCache::default();
                let msg = format!(
                    "已创建单文件分页低熵加密库「{}」: {}",
                    vault.name(),
                    vault.path().display()
                );
                self.session = Some(ActiveSession::Vault(VaultSession::new(vault)));
                self.last_activity = Instant::now();
                self.modal = ModalState::None;
                self.status_banner = Some((msg, false));
            }
            ModalAction::VaultDocCreated(doc_id, title, written, total) => {
                self.modal = ModalState::None;
                self.select_vault_doc(doc_id);
                if let Some(ActiveSession::Vault(v)) = &mut self.session
                    && let Some(active) = &mut v.active_doc
                {
                    active.view.view_mode = ViewMode::EditInMemory;
                }
                self.status_banner = Some((
                    format!("已在加密库创建「{title}」（增量写入 {written} 页 / 共 {total} 页）"),
                    false,
                ));
            }
            ModalAction::VaultFolderCreated(folder) => {
                self.modal = ModalState::None;
                self.status_banner = Some((format!("已创建虚拟目录: {folder}"), false));
            }
            ModalAction::RekeySingleOk(mut new_key) => {
                if let Some(ActiveSession::SingleFile(s)) = &mut self.session {
                    std::mem::swap(&mut s.session_key, &mut new_key);
                    new_key.wipe();
                    s.view.dirty = false;
                    s.view.refresh_derived();
                    self.status_banner = Some((
                        format!(
                            "密码已更换并使用新 Salt/Nonce 重新加密: {}",
                            s.file_path.display()
                        ),
                        false,
                    ));
                }
                self.last_activity = Instant::now();
                self.modal = ModalState::None;
            }
            ModalAction::RekeyVaultOk => {
                self.last_activity = Instant::now();
                self.modal = ModalState::None;
                self.status_banner = Some((
                    "加密库主密码已更换，全部活跃文档已用全新 Salt/Nonce 重加密".to_string(),
                    false,
                ));
            }
        }
    }
}

fn render_language_selector(ui: &mut egui::Ui, id: &str, language: &mut EncodingLanguage) {
    ui.horizontal(|ui| {
        ui.label("编码语言表:");
        egui::ComboBox::from_id_salt(id)
            .selected_text(language.label())
            .width(220.0)
            .show_ui(ui, |ui| {
                for lang in EncodingLanguage::ALL {
                    ui.selectable_value(language, lang, lang.label());
                }
            });
    });
}

#[allow(clippy::too_many_arguments)]
fn render_vault_doc_row(
    ui: &mut egui::Ui,
    doc_id: u64,
    title: &str,
    pages: usize,
    is_selected: bool,
    pending_delete_id: &mut Option<u64>,
    select_out: &mut Option<u64>,
    delete_out: &mut Option<u64>,
) {
    ui.horizontal(|ui| {
        let label = format!("📄 {title}");
        if ui
            .selectable_label(is_selected, label)
            .on_hover_text(format!("占 {pages} 个加密页（点击按需解密）"))
            .clicked()
        {
            *select_out = Some(doc_id);
        }

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if *pending_delete_id == Some(doc_id) {
                if ui
                    .small_button(RichText::new("确认删").color(Color32::from_rgb(248, 113, 113)))
                    .clicked()
                {
                    *delete_out = Some(doc_id);
                }
                if ui.small_button("取消").clicked() {
                    *pending_delete_id = None;
                }
            } else if ui
                .small_button("×")
                .on_hover_text("删除此文档并回收加密页")
                .clicked()
            {
                *pending_delete_id = Some(doc_id);
            }
        });
    });
}

fn render_toc_list(ui: &mut egui::Ui, toc: &[TocItem]) -> Option<usize> {
    if toc.is_empty() {
        ui.label(RichText::new("当前文档没有 Markdown 标题").small().weak());
        return None;
    }
    let mut clicked = None;
    ScrollArea::vertical()
        .id_salt("doc_toc_scroll")
        .show(ui, |ui| {
            for (idx, item) in toc.iter().enumerate() {
                let indent = f32::from(item.level.saturating_sub(1)) * 12.0;
                ui.horizontal(|ui| {
                    ui.add_space(indent);
                    let text = if item.level == 1 {
                        RichText::new(&item.text).strong()
                    } else {
                        RichText::new(&item.text)
                    };
                    if ui
                        .selectable_label(false, text)
                        .on_hover_text(format!("点击跳转至第 {} 行", item.line))
                        .clicked()
                    {
                        clicked = Some(idx);
                    }
                });
            }
        });
    clicked
}

fn render_doc_view(
    ui: &mut egui::Ui,
    md_cache: &mut CommonMarkCache,
    view: &mut LoadedDocView,
    vault_folder: Option<&mut String>,
    active_match_line: Option<usize>,
) -> bool {
    let mut content_edited = false;
    match view.view_mode {
        ViewMode::Rendered => {
            let total_lines = view.document.content.lines().count().max(1);
            let mut scroll = ScrollArea::vertical()
                .id_salt("doc_rendered_scroll")
                .auto_shrink([false, false]);

            if view.use_single_pass_render
                && let Some(target_line) = view.pending_scroll_line.take()
            {
                let row_h = ui.text_style_height(&egui::TextStyle::Body) * 1.45;
                let approx_y = (target_line.saturating_sub(1) as f32) * row_h;
                scroll = scroll.vertical_scroll_offset(approx_y);
                view.pending_scroll_block = None;
            }

            scroll.show(ui, |ui| {
                ui.set_max_width(880.0);
                let full_md = view.render_markdown.as_str();
                if view.use_single_pass_render || view.blocks.is_empty() {
                    CommonMarkViewer::new().show(ui, md_cache, full_md);
                } else {
                    let pending_block = view.pending_scroll_block.take();
                    view.pending_scroll_line = None;

                    for (idx, block) in view.blocks.iter().enumerate() {
                        if let Some((target_idx, align)) = pending_block
                            && target_idx == idx
                        {
                            ui.scroll_to_cursor(Some(align));
                        }

                        let slice = &full_md[block.byte_range.clone()];
                        let is_match_block = active_match_line
                            .is_some_and(|ln| block.start_line <= ln && ln <= block.end_line);

                        if is_match_block {
                            Frame::new()
                                .fill(Color32::from_rgba_unmultiplied(250, 204, 21, 28))
                                .corner_radius(6.0)
                                .inner_margin(Margin::symmetric(8, 4))
                                .stroke(egui::Stroke::new(
                                    1.0,
                                    Color32::from_rgba_unmultiplied(250, 204, 21, 140),
                                ))
                                .show(ui, |ui| {
                                    ui.push_id(idx, |ui| {
                                        CommonMarkViewer::new().show(ui, md_cache, slice);
                                    });
                                });
                        } else {
                            ui.push_id(idx, |ui| {
                                CommonMarkViewer::new().show(ui, md_cache, slice);
                            });
                        }
                    }
                }
                let _ = total_lines;
            });
        }
        ViewMode::SourceReadOnly => {
            let mut scroll = ScrollArea::vertical()
                .id_salt("doc_source_scroll")
                .auto_shrink([false, false]);
            if let Some(target_line) = view.pending_scroll_line.take() {
                let row_h = ui.text_style_height(&egui::TextStyle::Monospace).max(16.0);
                let target_y = (target_line.saturating_sub(2) as f32) * row_h;
                scroll = scroll.vertical_scroll_offset(target_y);
                view.pending_scroll_block = None;
            }
            scroll.show(ui, |ui| {
                let mut readonly_text = view.document.content.as_str();
                ui.add_sized(
                    ui.available_size(),
                    TextEdit::multiline(&mut readonly_text)
                        .code_editor()
                        .desired_width(f32::INFINITY),
                );
            });
        }
        ViewMode::EditInMemory => {
            ui.horizontal_wrapped(|ui| {
                ui.label("标题:");
                if ui
                    .add(TextEdit::singleline(&mut view.document.title).desired_width(200.0))
                    .changed()
                {
                    view.dirty = true;
                }
                if let Some(folder) = vault_folder {
                    ui.label("目录:");
                    if ui
                        .add(
                            TextEdit::singleline(folder)
                                .desired_width(140.0)
                                .hint_text("根目录留空"),
                        )
                        .changed()
                    {
                        view.dirty = true;
                    }
                }
                ui.label(
                    RichText::new("按 Ctrl+S 定点加密保存，全程零明文落盘。")
                        .small()
                        .weak(),
                );
            });
            ui.add_space(6.0);
            let mut scroll = ScrollArea::vertical()
                .id_salt("doc_edit_scroll")
                .auto_shrink([false, false]);
            if let Some(target_line) = view.pending_scroll_line.take() {
                let row_h = ui.text_style_height(&egui::TextStyle::Monospace).max(16.0);
                let target_y = (target_line.saturating_sub(2) as f32) * row_h;
                scroll = scroll.vertical_scroll_offset(target_y);
                view.pending_scroll_block = None;
            }
            scroll.show(ui, |ui| {
                if ui
                    .add_sized(
                        ui.available_size(),
                        TextEdit::multiline(&mut view.document.content)
                            .code_editor()
                            .desired_width(f32::INFINITY),
                    )
                    .changed()
                {
                    view.dirty = true;
                    content_edited = true;
                }
            });
        }
    }
    content_edited
}

impl eframe::App for InkVeilApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.enforce_security_timers(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        if self.theme_dirty {
            apply_theme(&ctx, self.theme, self.zoom);
            self.theme_dirty = false;
        }
        if self.anti_capture_dirty {
            self.capture_status = set_capture_protection(frame, self.anti_capture_enabled);
            self.anti_capture_dirty = false;
        }

        self.handle_dropped_files(&ctx);

        // Intercept OS window close when active document has unsaved in-memory edits.
        if ctx.input(|i| i.viewport().close_requested())
            && !self.allow_window_close
            && self.has_unsaved_changes()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if matches!(self.modal, ModalState::None) {
                self.modal = ModalState::ConfirmUnsaved {
                    action: PendingAction::CloseWindow,
                };
            }
        }

        if self.session.is_some() && matches!(self.modal, ModalState::None) {
            if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(Key::L)) {
                self.request_action_with_unsaved_guard(PendingAction::ManualLock, &ctx);
            } else if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(Key::S)) {
                let _ = self.save_current_document();
            } else if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(Key::F))
                && self
                    .session
                    .as_ref()
                    .and_then(|s| s.active_view())
                    .is_some()
            {
                self.doc_search_open = true;
                self.doc_search_focus_req = true;
                self.refresh_doc_search_matches();
            } else if self.doc_search_open && ctx.input(|i| i.key_pressed(Key::Escape)) {
                self.clear_search_state();
            }
        }

        self.render_top_toolbar(ui);
        self.render_bottom_status_bar(ui);
        self.render_sidebar(ui);
        self.render_main_content(ui);
        self.render_modals(&ctx);

        // Hard block any plaintext export into the OS clipboard while anti-copy protection is active.
        if self.session.is_some() && self.block_clipboard_copy {
            let mut blocked = false;
            ctx.output_mut(|o| {
                o.commands.retain(|cmd| {
                    if matches!(cmd, egui::OutputCommand::CopyText(_)) {
                        blocked = true;
                        false
                    } else {
                        true
                    }
                });
            });
            if blocked {
                self.status_banner = Some((
                    "防复制保护已拦截剪贴板写入（可在「安全设置」中按需关闭）".to_string(),
                    true,
                ));
            }
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.lock_and_wipe_memory();
    }
}

impl Drop for InkVeilApp {
    fn drop(&mut self) {
        self.lock_and_wipe_memory();
    }
}
