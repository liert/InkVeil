use std::path::PathBuf;
use std::sync::Arc;

use egui::{FontData, FontDefinitions, FontFamily};

struct FontCandidate {
    path: PathBuf,
    /// Face index inside a `.ttc` font collection (0 for single `.ttf`/`.otf` files).
    index: u32,
}

impl FontCandidate {
    fn new(path: impl Into<PathBuf>, index: u32) -> Self {
        Self {
            path: path.into(),
            index,
        }
    }
}

/// Candidate system CJK fonts for cross-platform Chinese/Japanese/Korean Markdown rendering.
/// Placed FIRST in `FontFamily::Proportional` so Latin digits (`1.`, `2.`), punctuation,
/// and CJK glyphs share the exact same line height and baseline.
fn candidate_cjk_fonts() -> Vec<FontCandidate> {
    #[cfg(target_os = "windows")]
    {
        vec![
            FontCandidate::new(r"C:\Windows\Fonts\msyh.ttc", 0),
            FontCandidate::new(r"C:\Windows\Fonts\msyh.ttf", 0),
            FontCandidate::new(r"C:\Windows\Fonts\simhei.ttf", 0),
            FontCandidate::new(r"C:\Windows\Fonts\simsun.ttc", 0),
            FontCandidate::new(r"C:\Windows\Fonts\Deng.ttf", 0),
        ]
    }
    #[cfg(target_os = "linux")]
    {
        vec![
            // Index 2 in NotoSansCJK-*.ttc is Simplified Chinese (Noto Sans CJK SC).
            FontCandidate::new("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 2),
            FontCandidate::new("/usr/share/fonts/opentype/noto/NotoSansCJK-Medium.ttc", 2),
            FontCandidate::new("/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc", 2),
            FontCandidate::new(
                "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
                2,
            ),
            FontCandidate::new("/usr/share/fonts/truetype/noto/NotoSansSC-Regular.ttf", 0),
            FontCandidate::new("/usr/share/fonts/truetype/wqy/wqy-microhei.ttc", 0),
            FontCandidate::new("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc", 0),
            FontCandidate::new(
                "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
                0,
            ),
        ]
    }
    #[cfg(target_os = "macos")]
    {
        vec![
            FontCandidate::new("/System/Library/Fonts/PingFang.ttc", 0),
            FontCandidate::new("/System/Library/Fonts/STHeiti Medium.ttc", 0),
            FontCandidate::new("/System/Library/Fonts/Hiragino Sans GB.ttc", 0),
        ]
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Candidate vector symbol/icon fonts (TrueType/OpenType outlines render cleanly in egui).
fn candidate_symbol_font_paths() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        vec![
            PathBuf::from(r"C:\Windows\Fonts\seguiemj.ttf"),
            PathBuf::from(r"C:\Windows\Fonts\seguisym.ttf"),
        ]
    }
    #[cfg(target_os = "linux")]
    {
        let mut paths = Vec::new();
        if let Ok(home) = std::env::var("HOME") {
            let user_fonts = PathBuf::from(home).join(".local/share/fonts");
            paths.push(user_fonts.join("inkveil-symbols/Symbola_hint.ttf"));
            paths.push(user_fonts.join("Symbola_hint.ttf"));
            paths.push(user_fonts.join("Symbola.ttf"));
        }
        paths.extend([
            PathBuf::from("/usr/share/fonts/truetype/ancient-scripts/Symbola_hint.ttf"),
            PathBuf::from("/usr/share/fonts/truetype/ancient-scripts/Symbola.ttf"),
            PathBuf::from("/usr/share/fonts/truetype/noto/NotoSansSymbols2-Regular.ttf"),
            PathBuf::from("/usr/share/fonts/truetype/noto/NotoSansSymbols-Regular.ttf"),
            PathBuf::from("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        ]);
        paths
    }
    #[cfg(target_os = "macos")]
    {
        vec![
            PathBuf::from("/System/Library/Fonts/Apple Symbols.ttf"),
            PathBuf::from("/System/Library/Fonts/Supplemental/Arial Unicode.ttf"),
        ]
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

fn try_register_primary_cjk(fonts: &mut FontDefinitions, candidates: &[FontCandidate]) -> bool {
    for cand in candidates {
        if cand.path.exists()
            && let Ok(bytes) = std::fs::read(&cand.path)
        {
            let mut font_data = FontData::from_owned(bytes);
            font_data.index = cand.index;

            let font_key = "inkveil_cjk".to_owned();
            fonts
                .font_data
                .insert(font_key.clone(), Arc::new(font_data));

            // Insert as the PRIMARY proportional font so ASCII digits/punctuation (e.g. `1.`, `2.`)
            // and CJK body text share identical line height and baseline alignment.
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, font_key.clone());

            // Keep egui's default monospace font first for code blocks, with CJK as fallback.
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push(font_key);

            return true;
        }
    }
    false
}

/// Load primary CJK and fallback vector symbol fonts from the OS/user font directories
/// so Chinese Markdown, ordered list numbers, and UI icons render crisply and aligned
/// across Windows and Linux.
pub fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let mut changed = false;

    if try_register_primary_cjk(&mut fonts, &candidate_cjk_fonts()) {
        changed = true;
    }

    // Load vector symbol fonts (e.g. Symbola + NotoSansSymbols2) for toolbar & status icons.
    let mut loaded_symbols = 0usize;
    for (idx, path) in candidate_symbol_font_paths().into_iter().enumerate() {
        if loaded_symbols >= 2 {
            break;
        }
        if path.exists()
            && let Ok(bytes) = std::fs::read(&path)
        {
            let key = format!("inkveil_sym_{idx}");
            fonts
                .font_data
                .insert(key.clone(), Arc::new(FontData::from_owned(bytes)));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .push(key.clone());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push(key);
            loaded_symbols += 1;
            changed = true;
        }
    }

    if changed {
        ctx.set_fonts(fonts);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_commonmark::{CommonMarkCache, CommonMarkViewer};

    #[test]
    fn ordered_list_numbers_align_with_cjk_body_text() {
        let ctx = egui::Context::default();
        configure_fonts(&ctx);

        let mut cache = CommonMarkCache::default();
        let md = "1. **磁盘只存密文**：文件以 `.inkveil` 容器格式存储在硬盘中。\n2. **纯内存解密**：打开文件时，解密与渲染全部在内存中完成。\n";
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            CommonMarkViewer::new().show(ui, &mut cache, md);
        });

        let mut num1_rect = None;
        let mut text1_rect = None;
        let mut num2_rect = None;
        let mut text2_rect = None;

        for clipped in &output.shapes {
            if let egui::epaint::Shape::Text(ts) = &clipped.shape {
                let text = ts.galley.text();
                let rect = ts.galley.rect.translate(ts.pos.to_vec2());
                println!(
                    "  text={text:?} pos=({:.2},{:.2}) rect_y=[{:.2}..{:.2}] h={:.2}",
                    ts.pos.x,
                    ts.pos.y,
                    rect.min.y,
                    rect.max.y,
                    rect.height()
                );
                match text {
                    "1." => num1_rect = Some(rect),
                    "磁盘只存密文" => text1_rect = Some(rect),
                    "2." => num2_rect = Some(rect),
                    "纯内存解密" => text2_rect = Some(rect),
                    _ => {}
                }
            }
        }
        output.textures_delta.clear();

        let (r_n1, r_t1) = (num1_rect.unwrap(), text1_rect.unwrap());
        let (r_n2, r_t2) = (num2_rect.unwrap(), text2_rect.unwrap());

        assert!(
            (r_n1.min.y - r_t1.min.y).abs() <= 1.0
                && (r_n1.center().y - r_t1.center().y).abs() <= 1.0,
            "1. ({r_n1:?}) not aligned with body ({r_t1:?})"
        );
        assert!(
            (r_n2.min.y - r_t2.min.y).abs() <= 1.0
                && (r_n2.center().y - r_t2.center().y).abs() <= 1.0,
            "2. ({r_n2:?}) not aligned with body ({r_t2:?})"
        );
    }

    #[test]
    fn audit_all_markdown_elements_alignment() {
        let ctx = egui::Context::default();
        configure_fonts(&ctx);

        let md = "\
# 一级标题 H1

普通中文与 `inline_code` 以及 **粗体** *斜体* ~~删除线~~ [链接](https://example.com) 混排。

- 无序列表项一
  - 嵌套子项二

- [x] 任务列表已完成
- [ ] 任务列表待办

> 引用块内的中文文本测试

| 列一 | 列二 |
| :--- | :--- |
| `code_cell` | 普通单元格 |

正文带脚注[^1]。

[^1]: 脚注说明文字
";

        let mut cache = CommonMarkCache::default();
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            CommonMarkViewer::new().show(ui, &mut cache, md);
        });

        let mut inline_centers = Vec::new();
        let mut bullet_y = None;
        let mut bullet_text_y = None;
        let mut checkbox_y = None;
        let mut checkbox_text_y = None;
        let mut table_code_y = None;
        let mut table_text_y = None;

        for clipped in &output.shapes {
            match &clipped.shape {
                egui::epaint::Shape::Text(ts) => {
                    let text = ts.galley.text();
                    let r = ts.galley.rect.translate(ts.pos.to_vec2());
                    match text {
                        "普通中文与 " | "inline_code" | "粗体" | "斜体" | "删除线" | "链接" =>
                        {
                            inline_centers.push(r.center().y);
                        }
                        "无序列表项一" => bullet_text_y = Some(r.center().y),
                        "任务列表已完成" => checkbox_text_y = Some(r.center().y),
                        "code_cell" => table_code_y = Some(r.center().y),
                        "普通单元格" => table_text_y = Some(r.center().y),
                        _ => {}
                    }
                }
                egui::epaint::Shape::Circle(c) if bullet_y.is_none() => {
                    bullet_y = Some(c.center.y);
                }
                egui::epaint::Shape::Rect(r)
                    if checkbox_y.is_none() && (r.rect.height() - 14.0).abs() < 1.0 =>
                {
                    checkbox_y = Some(r.rect.center().y);
                }
                _ => {}
            }
        }
        output.textures_delta.clear();

        let base_inline = inline_centers[0];
        for cy in &inline_centers {
            assert!((cy - base_inline).abs() <= 0.5);
        }
        assert!((bullet_y.unwrap() - bullet_text_y.unwrap()).abs() <= 1.0);
        assert!((checkbox_y.unwrap() - checkbox_text_y.unwrap()).abs() <= 1.0);
        assert!((table_code_y.unwrap() - table_text_y.unwrap()).abs() <= 0.5);
    }
}
