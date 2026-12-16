use std::path::PathBuf;
use std::time::{Duration, Instant};

use egui::{Align, Color32, Frame, Key, Layout, Margin, RichText, ScrollArea, TextEdit, Vec2};
use egui_commonmark::{CommonMarkCache, CommonMarkViewer};
use inkveil_core::{
    ContainerFormat, FILE_EXTENSION, InMemoryDocument, KdfParams, LockedUtf8,
    ProcessHardeningReport, SessionKey, encrypt_markdown_file_with_format, inspect_file,
    open_encrypted_file_with_session, rekey_and_save_file_with_format,
    save_encrypted_file_with_session, with_desktop_portal_access,
};
use zeroize::{Zeroize, Zeroizing};

use crate::fonts::configure_fonts;
use crate::markdown::{TocItem, extract_toc, prepare_markdown_for_render};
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

/// Active dialog/modal state.
enum ModalState {
    None,
    /// Prompt for password to unlock a selected `.inkveil` file.
    Unlock {
        path: PathBuf,
        header_info: String,
        password: Zeroizing<String>,
        show_password: bool,
        error: Option<String>,
    },
    /// Wizard to encrypt an existing plaintext `.md` file into an encrypted container.
    EncryptImport {
        input_md: PathBuf,
        output_inkveil: PathBuf,
        format: ContainerFormat,
        password: Zeroizing<String>,
        confirm_password: Zeroizing<String>,
        show_password: bool,
        error: Option<String>,
    },
    /// Wizard to create a brand-new encrypted Markdown document directly in memory.
    CreateNew {
        title: String,
        output_inkveil: Option<PathBuf>,
        format: ContainerFormat,
        password: Zeroizing<String>,
        confirm_password: Zeroizing<String>,
        show_password: bool,
        error: Option<String>,
    },
    /// Prompt to rotate/change the encryption passphrase of the currently unlocked document.
    ChangePassword {
        new_password: Zeroizing<String>,
        confirm_password: Zeroizing<String>,
        show_password: bool,
        error: Option<String>,
    },
}

impl ModalState {
    fn clear_secrets(&mut self) {
        match self {
            ModalState::None => {}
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

/// Decrypted session living strictly in RAM.
/// Holds the OS page-locked 32-byte [`SessionKey`] (never the raw passphrase)
/// so `Ctrl+S` re-encrypts immediately with a fresh random nonce.
/// Dropping or locking wipes all buffers and releases locked RAM pages.
struct UnlockedSession {
    file_path: PathBuf,
    document: InMemoryDocument,
    session_key: SessionKey,
    render_markdown: LockedUtf8,
    toc: Vec<TocItem>,
    dirty: bool,
    view_mode: ViewMode,
}

impl UnlockedSession {
    fn new(file_path: PathBuf, document: InMemoryDocument, session_key: SessionKey) -> Self {
        let toc = extract_toc(&document.content);
        let render_markdown =
            LockedUtf8::from_string(prepare_markdown_for_render(&document.content));
        Self {
            file_path,
            document,
            session_key,
            render_markdown,
            toc,
            dirty: false,
            view_mode: ViewMode::Rendered,
        }
    }

    fn refresh_toc(&mut self) {
        self.toc = extract_toc(&self.document.content);
        self.render_markdown.wipe();
        self.render_markdown =
            LockedUtf8::from_string(prepare_markdown_for_render(&self.document.content));
    }

    fn wipe(&mut self) {
        self.session_key.wipe();
        self.document.wipe();
        self.render_markdown.wipe();
        for item in &mut self.toc {
            item.text.zeroize();
        }
        self.toc.clear();
    }
}

impl Drop for UnlockedSession {
    fn drop(&mut self) {
        self.wipe();
    }
}

pub struct InkVeilApp {
    session: Option<UnlockedSession>,
    modal: ModalState,
    md_cache: CommonMarkCache,
    theme: ThemeMode,
    zoom: f32,
    show_toc: bool,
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
            show_toc: true,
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
        };

        if let Some(path) = initial_file {
            app.handle_selected_path(path);
        }

        app
    }

    /// Immediately wipe all decrypted content, RAM-locked session keys, and caches.
    pub fn lock_and_wipe_memory_with_reason(&mut self, reason: &str) {
        if let Some(mut session) = self.session.take() {
            session.wipe();
        }
        self.modal.clear_secrets();
        self.modal = ModalState::None;
        // Recreate CommonMark cache so cached parsed fragments/highlighted code are discarded.
        self.md_cache = CommonMarkCache::default();
        self.status_banner = Some((reason.to_string(), false));
    }

    pub fn lock_and_wipe_memory(&mut self) {
        self.lock_and_wipe_memory_with_reason("已安全锁定并清零内存中的所有明文与会话密钥");
    }

    /// Instant re-encryption save using the RAM-locked `SessionKey` (generates a fresh random nonce).
    fn save_current_with_session_key(&mut self) {
        let Some(session) = &mut self.session else {
            return;
        };
        match save_encrypted_file_with_session(
            &session.file_path,
            &session.document,
            &session.session_key,
        ) {
            Ok(()) => {
                session.dirty = false;
                session.refresh_toc();
                self.status_banner = Some((
                    format!(
                        "已使用纯内存会话密钥重新加密保存（全新随机 Nonce）: {}",
                        session.file_path.display()
                    ),
                    false,
                ));
            }
            Err(e) => {
                self.status_banner = Some((format!("加密保存失败: {e}"), true));
            }
        }
    }

    /// Check user interaction, idle auto-lock timeout, and minimize-to-lock triggers.
    fn enforce_security_timers(&mut self, ctx: &egui::Context) {
        let Some(_) = self.session else {
            return;
        };

        // Check if window was minimized.
        if self.lock_on_minimize {
            let is_minimized = ctx.input(|i| i.viewport().minimized == Some(true));
            if is_minimized {
                self.lock_and_wipe_memory_with_reason("窗口最小化，已自动锁定并清零内存");
                return;
            }
        }

        // Refresh last_activity on any user input event.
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

        // Enforce idle timeout.
        if let Some(limit) = self.auto_lock.duration() {
            if self.last_activity.elapsed() >= limit {
                self.lock_and_wipe_memory_with_reason(&format!(
                    "空闲超过 {}，已自动锁定并清零内存中的所有明文与密钥",
                    self.auto_lock.label()
                ));
                return;
            }
            // Schedule periodic wakeup so countdown & auto-lock trigger accurately even when idle.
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
        // First check if the file is already a valid InkVeil v1/v2 container (regardless of extension).
        if inspect_file(&path).is_ok() {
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
                    "无法识别该文件: {}（请打开 InkVeil 加密文件或导入 .md）",
                    path.display()
                ),
                true,
            ));
        }
    }

    fn begin_unlock_file(&mut self, path: PathBuf) {
        self.modal.clear_secrets();
        match inspect_file(&path) {
            Ok(info) => {
                let desc = format!(
                    "{} · Argon2id ({} MiB, t={}, p={}) · 熵 {:.2} bits/B · {} 字节",
                    info.header.format.label(),
                    info.header.kdf.m_cost_kib / 1024,
                    info.header.kdf.t_cost,
                    info.header.kdf.p_cost,
                    info.shannon_entropy,
                    info.file_size
                );
                self.modal = ModalState::Unlock {
                    path,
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
            password: Zeroizing::new(String::new()),
            confirm_password: Zeroizing::new(String::new()),
            show_password: false,
            error: None,
        };
    }

    fn open_encrypted_dialog(&mut self) {
        if let Some(path) = with_desktop_portal_access(|| {
            rfd::FileDialog::new()
                .set_title("打开 InkVeil 加密文档（支持 .inkveil 及自定义后缀）")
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
            password: Zeroizing::new(String::new()),
            confirm_password: Zeroizing::new(String::new()),
            show_password: false,
            error: None,
        };
    }

    fn begin_change_password(&mut self) {
        if self.session.is_none() {
            return;
        }
        self.modal.clear_secrets();
        self.modal = ModalState::ChangePassword {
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
            self.handle_selected_path(first);
        }
    }

    fn render_top_toolbar(&mut self, ui: &mut egui::Ui) {
        let mut save_requested = false;
        let mut change_pw_requested = false;
        let mut lock_requested = false;
        let mut convert_low_entropy_requested = false;

        egui::Panel::top("inkveil_top_bar")
            .frame(
                Frame::new()
                    .fill(ui.visuals().window_fill)
                    .inner_margin(Margin::symmetric(12, 8))
                    .stroke(ui.visuals().widgets.noninteractive.bg_stroke),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("InkVeil 墨隐")
                            .strong()
                            .size(16.0)
                            .color(ui.visuals().hyperlink_color),
                    );
                    ui.separator();

                    if ui
                        .button("📂 打开")
                        .on_hover_text("打开 .inkveil 加密文件")
                        .clicked()
                    {
                        self.open_encrypted_dialog();
                    }
                    if ui
                        .button("🔐 导入 MD")
                        .on_hover_text("将本地 .md 加密为 .inkveil")
                        .clicked()
                    {
                        self.import_markdown_dialog();
                    }
                    if ui
                        .button("📝 新建")
                        .on_hover_text("新建加密 Markdown 文档")
                        .clicked()
                    {
                        self.begin_create_new();
                    }

                    if let Some(session) = &mut self.session {
                        ui.separator();
                        let is_rendered = session.view_mode == ViewMode::Rendered;
                        let is_source = session.view_mode == ViewMode::SourceReadOnly;
                        let is_edit = session.view_mode == ViewMode::EditInMemory;

                        if ui.selectable_label(is_rendered, "👁 阅读").clicked() {
                            session.refresh_toc();
                            session.view_mode = ViewMode::Rendered;
                        }
                        if ui.selectable_label(is_source, "📄 源码").clicked() {
                            session.view_mode = ViewMode::SourceReadOnly;
                        }
                        if ui.selectable_label(is_edit, "✏ 编辑").clicked() {
                            session.view_mode = ViewMode::EditInMemory;
                        }

                        if session.dirty
                            && ui
                                .button(
                                    RichText::new("💾 加密保存")
                                        .strong()
                                        .color(Color32::from_rgb(34, 197, 94)),
                                )
                                .on_hover_text("使用内存锁页会话密钥直接加密写入 (Ctrl+S)")
                                .clicked()
                        {
                            save_requested = true;
                        }

                        if ui
                            .button("🔑 改密")
                            .on_hover_text("重新设置此文档密码（生成全新 Salt 与 Nonce）")
                            .clicked()
                        {
                            change_pw_requested = true;
                        }

                        if ui
                            .button(
                                RichText::new("🔒 锁定").color(Color32::from_rgb(248, 113, 113)),
                            )
                            .on_hover_text("立即锁定并清零内存明文与会话密钥 (Ctrl+L)")
                            .clicked()
                        {
                            lock_requested = true;
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button(self.theme.label()).clicked() {
                            self.theme = self.theme.toggle();
                            self.theme_dirty = true;
                        }
                        if ui.button("A+").on_hover_text("放大界面").clicked() {
                            self.zoom = (self.zoom + 0.1).min(2.0);
                            self.theme_dirty = true;
                        }
                        if ui.button("A-").on_hover_text("缩小界面").clicked() {
                            self.zoom = (self.zoom - 0.1).max(0.8);
                            self.theme_dirty = true;
                        }

                        ui.menu_button("🛡 安全设置", |ui| {
                            ui.label(RichText::new("纯内存会话策略（不落盘）").strong());
                            ui.separator();
                            ui.label("空闲自动锁定并清空内存:");
                            for preset in AutoLockPreset::ALL {
                                if ui
                                    .selectable_label(self.auto_lock == preset, preset.label())
                                    .clicked()
                                {
                                    self.auto_lock = preset;
                                    self.last_activity = Instant::now();
                                }
                            }
                            ui.separator();
                            ui.checkbox(&mut self.lock_on_minimize, "窗口最小化时自动锁定");
                            ui.checkbox(
                                &mut self.veil_on_unfocus,
                                "切出窗口自动隐私遮罩（防肩窥）",
                            );
                            ui.checkbox(
                                &mut self.block_clipboard_copy,
                                "防复制保护（禁止明文写入系统剪贴板）",
                            );
                            #[cfg(windows)]
                            if ui
                                .checkbox(
                                    &mut self.anti_capture_enabled,
                                    "Windows 防截屏/防录屏保护",
                                )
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
                                RichText::new(format!(
                                    "窗口防捕获: {}",
                                    self.capture_status.short_label()
                                ))
                                .small()
                                .weak(),
                            );
                            if let Some(session) = &self.session {
                                let key_lock = if session.session_key.is_memory_locked() {
                                    "已生效"
                                } else {
                                    "受配额限制"
                                };
                                let body_lock = if session.render_markdown.is_locked() {
                                    "已生效"
                                } else {
                                    "受配额限制"
                                };
                                ui.label(
                                    RichText::new(format!(
                                        "物理锁页: 会话密钥({key_lock}) / 阅读正文({body_lock})"
                                    ))
                                    .small()
                                    .weak(),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "当前文件格式: {}",
                                        session.session_key.format().label()
                                    ))
                                    .small()
                                    .weak(),
                                );
                                if session.session_key.format() == ContainerFormat::BinaryV1
                                    && ui.button("⬇ 转为低熵隐蔽文本 (v2) 并保存").clicked()
                                {
                                    convert_low_entropy_requested = true;
                                }
                            }
                        });

                        if self.session.is_some()
                            && ui.selectable_label(self.show_toc, "📑 大纲").clicked()
                        {
                            self.show_toc = !self.show_toc;
                        }
                    });
                });
            });

        if convert_low_entropy_requested {
            if let Some(session) = &mut self.session {
                session
                    .session_key
                    .set_format(ContainerFormat::LowEntropyV2);
            }
            self.save_current_with_session_key();
        }
        if save_requested {
            self.save_current_with_session_key();
        }
        if change_pw_requested {
            self.begin_change_password();
        }
        if lock_requested {
            self.lock_and_wipe_memory();
        }
    }

    fn render_bottom_status_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("inkveil_status_bar")
            .frame(
                Frame::new()
                    .fill(ui.visuals().window_fill)
                    .inner_margin(Margin::symmetric(12, 5))
                    .stroke(ui.visuals().widgets.noninteractive.bg_stroke),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let lock_badge = if let Some(session) = &self.session {
                        if session.session_key.is_memory_locked() {
                            "🛡 物理内存锁页 (防Swap) · 零明文落盘"
                        } else {
                            "🛡 纯内存会话密钥 · 零明文落盘"
                        }
                    } else {
                        "🛡 纯内存解密 · 零明文落盘 · 无密钥驻留"
                    };

                    let copy_badge = if self.block_clipboard_copy {
                        " · 防复制"
                    } else {
                        ""
                    };
                    ui.label(
                        RichText::new(format!(
                            "{lock_badge} · {}{copy_badge} · {}",
                            self.capture_status.short_label(),
                            self.hardening.summary()
                        ))
                        .small()
                        .color(Color32::from_rgb(52, 211, 153)),
                    );

                    if self.session.is_some()
                        && let Some(rem) = self.remaining_auto_lock_label()
                    {
                        ui.separator();
                        ui.label(
                            RichText::new(format!("⏱ 自动锁定 {rem}"))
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
                        ui.label(RichText::new(msg).small().color(color));
                    }

                    if !self.is_privacy_veiled(ui.ctx())
                        && let Some(session) = &self.session
                    {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let chars = session.document.content.chars().count();
                            let lines = session.document.content.lines().count();
                            let state = if session.dirty {
                                "内存已修改 (Ctrl+S 加密保存)"
                            } else {
                                "磁盘保持密文"
                            };
                            ui.label(
                                RichText::new(format!(
                                    "{} | {} 行 · {} 字符 | {}",
                                    session.file_path.display(),
                                    lines,
                                    chars,
                                    state
                                ))
                                .small()
                                .weak(),
                            );
                        });
                    }
                });
            });
    }

    fn is_privacy_veiled(&self, ctx: &egui::Context) -> bool {
        self.session.is_some()
            && self.veil_on_unfocus
            && matches!(self.modal, ModalState::None)
            && ctx.input(|i| i.viewport().focused == Some(false))
    }

    fn render_toc_sidebar(&mut self, ui: &mut egui::Ui) {
        let Some(session) = &self.session else {
            return;
        };
        if !self.show_toc || self.is_privacy_veiled(ui.ctx()) {
            return;
        }

        egui::Panel::left("inkveil_toc_panel")
            .resizable(true)
            .default_size(220.0)
            .min_size(160.0)
            .max_size(360.0)
            .frame(
                Frame::new()
                    .fill(ui.visuals().window_fill)
                    .inner_margin(Margin::same(12))
                    .stroke(ui.visuals().widgets.noninteractive.bg_stroke),
            )
            .show(ui, |ui| {
                ui.label(RichText::new(&session.document.title).strong().size(15.0));
                ui.label(RichText::new("文档大纲 (TOC)").small().weak());
                ui.separator();

                if session.toc.is_empty() {
                    ui.label(RichText::new("当前文档没有 Markdown 标题").small().weak());
                } else {
                    ScrollArea::vertical().show(ui, |ui| {
                        for item in &session.toc {
                            let indent = f32::from(item.level.saturating_sub(1)) * 12.0;
                            ui.horizontal(|ui| {
                                ui.add_space(indent);
                                let text = if item.level == 1 {
                                    RichText::new(&item.text).strong()
                                } else {
                                    RichText::new(&item.text)
                                };
                                ui.label(text);
                            });
                        }
                    });
                }
            });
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
                            RichText::new("检测到已切换至其他窗口，正文与目录已自动隐藏；切回本窗口即可恢复阅读。")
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

                if let Some(session) = &mut self.session {
                    if block_copy {
                        ui.style_mut().interaction.selectable_labels = false;
                    }
                    match session.view_mode {
                        ViewMode::Rendered => {
                            ScrollArea::vertical()
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    ui.set_max_width(880.0);
                                    CommonMarkViewer::new().show(
                                        ui,
                                        &mut self.md_cache,
                                        session.render_markdown.as_str(),
                                    );
                                });
                        }
                        ViewMode::SourceReadOnly => {
                            ScrollArea::vertical()
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    let mut readonly_text = session.document.content.as_str();
                                    ui.add_sized(
                                        ui.available_size(),
                                        TextEdit::multiline(&mut readonly_text)
                                            .code_editor()
                                            .desired_width(f32::INFINITY),
                                    );
                                });
                        }
                        ViewMode::EditInMemory => {
                            ui.horizontal(|ui| {
                                ui.label("文档标题:");
                                if ui
                                    .add(
                                        TextEdit::singleline(&mut session.document.title)
                                            .desired_width(320.0),
                                    )
                                    .changed()
                                {
                                    session.dirty = true;
                                }
                                ui.label(
                                    RichText::new(
                                        "提示：按 Ctrl+S 直接用内存锁页会话密钥加密写入密文，全程无明文落盘。",
                                    )
                                    .small()
                                    .weak(),
                                );
                            });
                            ui.add_space(6.0);
                            ScrollArea::vertical()
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    if ui
                                        .add_sized(
                                            ui.available_size(),
                                            TextEdit::multiline(&mut session.document.content)
                                                .code_editor()
                                                .desired_width(f32::INFINITY),
                                        )
                                        .changed()
                                    {
                                        session.dirty = true;
                                    }
                                });
                        }
                    }
                } else {
                    self.render_welcome_screen(ui);
                }
            });
    }

    fn render_welcome_screen(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(56.0);
            ui.label(
                RichText::new("InkVeil · 墨隐")
                    .size(34.0)
                    .strong()
                    .color(ui.visuals().hyperlink_color),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("加密文档纯内存安全阅读器（明文与密钥零落盘）")
                    .size(16.0)
                    .weak(),
            );
            ui.add_space(26.0);

            Frame::new()
                .fill(ui.visuals().window_fill)
                .corner_radius(12.0)
                .inner_margin(Margin::same(24))
                .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                .show(ui, |ui| {
                    ui.set_max_width(580.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("安全架构保障").strong().size(15.0));
                        ui.add_space(8.0);
                        ui.label("• 落盘即密文：Argon2id (64 MiB) 密钥派生 + XChaCha20-Poly1305 AEAD 认证加密");
                        ui.label("• 纯内存会话密钥：原始密码用完即销毁，32 字节派生密钥通过 mlock/VirtualLock 锁在物理 RAM 中防止换出 Swap");
                        ui.label("• 进程级防转储：启动自动禁止 Core Dump（Linux 同时启用 PR_SET_DUMPABLE=0 防 ptrace）");
                        ui.label("• 阅后即焚：空闲超时、最小化窗口、Ctrl+L 或关闭软件时立即 zeroize 清零全部明文与密钥");
                        ui.label("• 支持直接拖拽 .inkveil 或 .md 文件到窗口");
                    });
                });

            ui.add_space(26.0);
            ui.horizontal(|ui| {
                ui.add_space((ui.available_width() - 370.0).max(0.0) * 0.5);
                if ui
                    .add_sized(Vec2::new(115.0, 36.0), egui::Button::new("📂 打开加密文件"))
                    .clicked()
                {
                    self.open_encrypted_dialog();
                }
                if ui
                    .add_sized(Vec2::new(115.0, 36.0), egui::Button::new("🔐 加密导入 MD"))
                    .clicked()
                {
                    self.import_markdown_dialog();
                }
                if ui
                    .add_sized(Vec2::new(115.0, 36.0), egui::Button::new("📝 新建加密文档"))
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
            UnlockOk(PathBuf, InMemoryDocument, SessionKey),
            ImportOk(PathBuf),
            CreateOk(PathBuf, InMemoryDocument, SessionKey),
            RekeyOk(SessionKey),
        }

        let mut action = ModalAction::None;

        match &mut self.modal {
            ModalState::None => {}
            ModalState::Unlock {
                path,
                header_info,
                password,
                show_password,
                error,
            } => {
                egui::Window::new("🔓 解锁加密文档（仅内存解密）")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(450.0)
                    .max_width(450.0)
                    .show(ctx, |ui| {
                        ui.label(RichText::new(format!("文件: {}", path.display())).strong());
                        ui.label(RichText::new(header_info.as_str()).small().weak());
                        ui.add_space(10.0);

                        ui.label("请输入解密密码（解锁后原密码立即销毁，仅保留锁页会话密钥）:");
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
                            if ui.button("🔓 解密查看").clicked() || submit_enter {
                                match open_encrypted_file_with_session(path, password) {
                                    Ok((doc, session_key)) => {
                                        password.zeroize();
                                        action =
                                            ModalAction::UnlockOk(path.clone(), doc, session_key);
                                    }
                                    Err(e) => {
                                        *error = Some(e.to_string());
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
                                "低熵文本 v2 (推荐·熵~4.2·无魔数)",
                            );
                            ui.selectable_value(
                                format,
                                ContainerFormat::BinaryV1,
                                "紧凑二进制 v1",
                            );
                        });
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
                                    match encrypt_markdown_file_with_format(
                                        input_md,
                                        output_inkveil,
                                        password,
                                        KdfParams::default(),
                                        *format,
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
                password,
                confirm_password,
                show_password,
                error,
            } => {
                egui::Window::new("📝 新建加密 Markdown 文档")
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
                                "低熵文本 v2 (推荐·熵~4.2·无魔数)",
                            );
                            ui.selectable_value(format, ContainerFormat::BinaryV1, "紧凑二进制 v1");
                        });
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
                                    match rekey_and_save_file_with_format(
                                        &path,
                                        &doc,
                                        password,
                                        KdfParams::default(),
                                        *format,
                                    ) {
                                        Ok(session_key) => {
                                            password.zeroize();
                                            confirm_password.zeroize();
                                            action = ModalAction::CreateOk(path, doc, session_key);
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
            ModalState::ChangePassword {
                new_password,
                confirm_password,
                show_password,
                error,
            } => {
                egui::Window::new("🔑 更改当前文档密码（密钥轮换）")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(460.0)
                    .max_width(460.0)
                    .show(ctx, |ui| {
                        if let Some(session) = &self.session {
                            ui.label(format!("当前文档: {}", session.file_path.display()));
                        }
                        ui.label(
                            RichText::new("将生成全新随机 Salt 与 Nonce 重新加密写盘，并轮换内存中的锁页会话密钥。")
                                .small()
                                .weak(),
                        );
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
                                } else if let Some(session) = &self.session {
                                    match rekey_and_save_file_with_format(
                                        &session.file_path,
                                        &session.document,
                                        new_password,
                                        KdfParams::default(),
                                        session.session_key.format(),
                                    ) {
                                        Ok(new_session_key) => {
                                            new_password.zeroize();
                                            confirm_password.zeroize();
                                            action = ModalAction::RekeyOk(new_session_key);
                                        }
                                        Err(e) => *error = Some(e.to_string()),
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
            ModalAction::UnlockOk(path, doc, session_key) => {
                if let Some(mut old) = self.session.take() {
                    old.wipe();
                }
                self.md_cache = CommonMarkCache::default();
                let locked_msg = if session_key.is_memory_locked() {
                    "物理锁页已启用"
                } else {
                    "标准零落盘内存"
                };
                self.session = Some(UnlockedSession::new(path.clone(), doc, session_key));
                self.last_activity = Instant::now();
                self.modal = ModalState::None;
                self.status_banner = Some((
                    format!("已纯内存解密（{locked_msg}）: {}", path.display()),
                    false,
                ));
            }
            ModalAction::ImportOk(out_path) => {
                self.modal = ModalState::None;
                self.status_banner = Some((
                    format!("已加密生成 {}，请输入密码解锁查看", out_path.display()),
                    false,
                ));
                self.begin_unlock_file(out_path);
            }
            ModalAction::CreateOk(path, doc, session_key) => {
                if let Some(mut old) = self.session.take() {
                    old.wipe();
                }
                self.md_cache = CommonMarkCache::default();
                let mut session = UnlockedSession::new(path.clone(), doc, session_key);
                session.view_mode = ViewMode::EditInMemory;
                self.session = Some(session);
                self.last_activity = Instant::now();
                self.modal = ModalState::None;
                self.status_banner = Some((
                    format!(
                        "已创建加密文档（会话密钥已锁页，支持 Ctrl+S 保存）: {}",
                        path.display()
                    ),
                    false,
                ));
            }
            ModalAction::RekeyOk(mut new_key) => {
                if let Some(session) = &mut self.session {
                    // Swap keys so the old SessionKey is immediately wiped and dropped.
                    std::mem::swap(&mut session.session_key, &mut new_key);
                    new_key.wipe();
                    session.dirty = false;
                    session.refresh_toc();
                    self.status_banner = Some((
                        format!(
                            "密码已更换并使用新 Salt/Nonce 重新加密: {}",
                            session.file_path.display()
                        ),
                        false,
                    ));
                }
                self.last_activity = Instant::now();
                self.modal = ModalState::None;
            }
        }
    }
}

impl eframe::App for InkVeilApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Also runs while minimized/hidden so idle & minimize auto-lock always trigger.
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

        // Keyboard shortcuts when a document is unlocked.
        if self.session.is_some() {
            if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(Key::L)) {
                self.lock_and_wipe_memory();
            } else if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(Key::S)) {
                self.save_current_with_session_key();
            }
        }

        self.render_top_toolbar(ui);
        self.render_bottom_status_bar(ui);
        self.render_toc_sidebar(ui);
        self.render_main_content(ui);
        self.render_modals(&ctx);

        // Hard block any plaintext export into the OS clipboard (including code-block copy buttons
        // and Ctrl+C / Ctrl+X) while anti-copy protection is active.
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
        // Guaranteed memory wipe + munlock on application shutdown.
        self.lock_and_wipe_memory();
    }
}

impl Drop for InkVeilApp {
    fn drop(&mut self) {
        self.lock_and_wipe_memory();
    }
}
