#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod fonts;
mod markdown;
mod protect;
mod theme;

use std::path::PathBuf;
use std::sync::Arc;

use app::InkVeilApp;

const APP_ICON_PNG: &[u8] = include_bytes!("../../../assets/icon.png");

fn load_app_icon() -> Option<Arc<egui::IconData>> {
    let img = image::load_from_memory_with_format(APP_ICON_PNG, image::ImageFormat::Png).ok()?;
    let rgba = img.into_rgba8();
    let (width, height) = rgba.dimensions();
    Some(Arc::new(egui::IconData {
        rgba: rgba.into_raw(),
        width,
        height,
    }))
}

fn main() -> eframe::Result {
    // Apply OS-level process hardening (disable core dumps & Linux ptrace/dumpable)
    // before any secret or decrypted content ever enters memory.
    let hardening = inkveil_core::harden_process();
    let initial_file = std::env::args_os().nth(1).map(PathBuf::from);

    let mut viewport = egui::ViewportBuilder::default()
        .with_app_id("inkveil")
        .with_title("InkVeil 墨隐 — 加密文档纯内存阅读器")
        .with_inner_size([1160.0, 780.0])
        .with_min_inner_size([480.0, 380.0])
        .with_drag_and_drop(true);

    if let Some(icon) = load_app_icon() {
        viewport = viewport.with_icon(icon);
    }

    let native_options = eframe::NativeOptions {
        viewport,
        // Explicitly disable any disk persistence to uphold zero-disk-trace design.
        persist_window: false,
        persistence_path: None,
        ..Default::default()
    };

    eframe::run_native(
        "InkVeil",
        native_options,
        Box::new(move |cc| Ok(Box::new(InkVeilApp::new(cc, initial_file, hardening)))),
    )
}
