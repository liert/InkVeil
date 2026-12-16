use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};

/// A heading entry extracted in memory for the Table of Contents sidebar.
#[derive(Debug, Clone)]
pub struct TocItem {
    pub level: u8,
    pub text: String,
}

/// Extract headings from Markdown purely in memory using `pulldown-cmark`.
pub fn extract_toc(markdown: &str) -> Vec<TocItem> {
    let mut items = Vec::new();
    let mut current_level: Option<u8> = None;
    let mut current_text = String::new();

    let parser = Parser::new_ext(markdown, Options::all());
    for event in parser {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                current_level = Some(match level {
                    HeadingLevel::H1 => 1,
                    HeadingLevel::H2 => 2,
                    HeadingLevel::H3 => 3,
                    HeadingLevel::H4 => 4,
                    HeadingLevel::H5 => 5,
                    HeadingLevel::H6 => 6,
                });
                current_text.clear();
            }
            Event::Text(text) | Event::Code(text) if current_level.is_some() => {
                current_text.push_str(&text);
            }
            Event::End(TagEnd::Heading(_)) => {
                if let Some(level) = current_level.take() {
                    let trimmed = current_text.trim().to_string();
                    if !trimmed.is_empty() {
                        items.push(TocItem {
                            level,
                            text: trimmed,
                        });
                    }
                }
                current_text.clear();
            }
            _ => {}
        }
    }
    items
}

fn is_separator_or_punct(ch: char) -> bool {
    ch.is_whitespace()
        || ch.is_ascii_punctuation()
        || matches!(
            ch,
            '、' | '，'
                | '。'
                | '；'
                | '：'
                | '？'
                | '！'
                | '（'
                | '）'
                | '【'
                | '】'
                | '《'
                | '》'
                | '“'
                | '”'
                | '‘'
                | '’'
                | '—'
                | '…'
                | '·'
                | '　'
        )
}

/// Check if a line is a standalone Markdown thematic break made of underscores (e.g. `___`, `_ _ _`).
fn is_underscore_thematic_break(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.len() < 3 {
        return false;
    }
    let mut count = 0usize;
    for ch in trimmed.chars() {
        if ch == '_' {
            count += 1;
        } else if ch != ' ' && ch != '\t' {
            return false;
        }
    }
    count >= 3
}

/// Preprocess Markdown in memory before passing to `egui_commonmark` so fill-in-the-blank
/// underscores (such as `____、____` or standalone inline `___、___`) are rendered literally
/// instead of being swallowed by CommonMark's `_`/`__` emphasis parser.
///
/// Preserves:
/// - Fenced code blocks (` ``` ` / ` ~~~ `)
/// - Inline code spans (`` `...` ``)
/// - Link destinations (`](...)`)
/// - Normal emphasis (`_italic_`, `__bold__`, `___bold italic___`)
/// - Standalone thematic breaks (`___` on its own line)
///
/// The returned string is strictly for in-memory rendering and must be zeroized on wipe/drop.
pub fn prepare_markdown_for_render(markdown: &str) -> String {
    let mut out = String::with_capacity(markdown.len() + 64);
    let mut in_fence: Option<(char, usize)> = None;

    for segment in markdown.split_inclusive('\n') {
        let (line, ending) = match segment.strip_suffix('\n') {
            Some(l) => match l.strip_suffix('\r') {
                Some(l_cr) => (l_cr, "\r\n"),
                None => (l, "\n"),
            },
            None => (segment, ""),
        };

        let trimmed_start = line.trim_start();
        if let Some((fence_ch, fence_len)) = in_fence {
            out.push_str(line);
            out.push_str(ending);
            let closing_len = trimmed_start
                .chars()
                .take_while(|&c| c == fence_ch)
                .count();
            if closing_len >= fence_len && trimmed_start[closing_len..].trim().is_empty() {
                in_fence = None;
            }
            continue;
        }

        if let Some(first_ch) = trimmed_start.chars().next()
            && (first_ch == '`' || first_ch == '~')
        {
            let fence_len = trimmed_start
                .chars()
                .take_while(|&c| c == first_ch)
                .count();
            if fence_len >= 3 {
                in_fence = Some((first_ch, fence_len));
                out.push_str(line);
                out.push_str(ending);
                continue;
            }
        }

        if is_underscore_thematic_break(line) {
            out.push_str(line);
            out.push_str(ending);
            continue;
        }

        escape_blank_underscores_in_line(line, &mut out);
        out.push_str(ending);
    }

    out
}

fn escape_blank_underscores_in_line(line: &str, out: &mut String) {
    let chars: Vec<char> = line.chars().collect();
    let len = chars.len();
    let mut i = 0usize;

    while i < len {
        let ch = chars[i];

        // Preserve existing backslash escapes verbatim.
        if ch == '\\' && i + 1 < len {
            out.push(ch);
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }

        // Preserve inline code spans (`...`, ``...``).
        if ch == '`' {
            let start = i;
            while i < len && chars[i] == '`' {
                i += 1;
            }
            let tick_len = i - start;
            for _ in 0..tick_len {
                out.push('`');
            }
            // Scan until matching closing backtick run of exact same length.
            let mut found = false;
            while i < len {
                if chars[i] == '`' {
                    let close_start = i;
                    while i < len && chars[i] == '`' {
                        i += 1;
                    }
                    let close_len = i - close_start;
                    for _ in 0..close_len {
                        out.push('`');
                    }
                    if close_len == tick_len {
                        found = true;
                        break;
                    }
                } else {
                    out.push(chars[i]);
                    i += 1;
                }
            }
            let _ = found;
            continue;
        }

        // Preserve Markdown link destinations `](...)` verbatim so URLs with underscores aren't altered.
        if ch == ']' && i + 1 < len && chars[i + 1] == '(' {
            out.push(']');
            out.push('(');
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                let c = chars[i];
                if c == '\\' && i + 1 < len {
                    out.push(c);
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if c == '(' {
                    depth += 1;
                } else if c == ')' {
                    depth -= 1;
                }
                out.push(c);
                i += 1;
            }
            continue;
        }

        if ch == '_' {
            let start = i;
            while i < len && chars[i] == '_' {
                i += 1;
            }
            let run_len = i - start;

            // Escape:
            // 1) 4+ consecutive underscores (`____`): never valid emphasis syntax, always fill-in blanks.
            // 2) 2..=3 underscores strictly bounded on BOTH sides by start/end/punctuation/whitespace
            //    (e.g. `填空：___、___。`), which cannot wrap emphasis text.
            let prev_is_boundary = start == 0 || is_separator_or_punct(chars[start - 1]);
            let next_is_boundary = i == len || is_separator_or_punct(chars[i]);
            let should_escape =
                run_len >= 4 || (run_len >= 2 && prev_is_boundary && next_is_boundary);

            if should_escape {
                for _ in 0..run_len {
                    out.push('\\');
                    out.push('_');
                }
            } else {
                for _ in 0..run_len {
                    out.push('_');
                }
            }
            continue;
        }

        out.push(ch);
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_plain_text(md: &str) -> String {
        let mut s = String::new();
        for ev in Parser::new_ext(md, Options::all()) {
            if let Event::Text(t) | Event::Code(t) = ev {
                s.push_str(&t);
            }
        }
        s
    }

    #[test]
    fn preserves_underscore_blanks_and_valid_emphasis() {
        // Fill-in-the-blank cases should retain every single underscore.
        assert_eq!(
            extract_plain_text(&prepare_markdown_for_render("____、____")),
            "____、____"
        );
        assert_eq!(
            extract_plain_text(&prepare_markdown_for_render("填空：____、____。")),
            "填空：____、____。"
        );
        assert_eq!(
            extract_plain_text(&prepare_markdown_for_render("1. 答案是____、____、____")),
            "答案是____、____、____"
        );
        assert_eq!(
            extract_plain_text(&prepare_markdown_for_render("填空：___、___。")),
            "填空：___、___。"
        );

        // Normal emphasis must remain intact.
        let bold_prepared = prepare_markdown_for_render("__加粗__ 与 _斜体_ 与 ___粗斜体___");
        assert_eq!(bold_prepared, "__加粗__ 与 _斜体_ 与 ___粗斜体___");

        // Code spans, fenced blocks, links, and thematic breaks must remain untouched.
        assert_eq!(
            prepare_markdown_for_render("行内 `____、____` 代码"),
            "行内 `____、____` 代码"
        );
        assert_eq!(
            prepare_markdown_for_render("```rust\nlet x = \"____、____\";\n```\n"),
            "```rust\nlet x = \"____、____\";\n```\n"
        );
        assert_eq!(
            prepare_markdown_for_render("[链接](https://example.com/a____b)"),
            "[链接](https://example.com/a____b)"
        );
        assert_eq!(prepare_markdown_for_render("___\n"), "___\n");
    }
}
