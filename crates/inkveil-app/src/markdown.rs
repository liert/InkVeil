use std::ops::Range;

use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};

/// A heading entry extracted in memory for the Table of Contents sidebar.
#[derive(Debug, Clone)]
pub struct TocItem {
    pub level: u8,
    pub text: String,
    /// 1-based line number in the Markdown document.
    pub line: usize,
    /// Index of the corresponding top-level block in [`MarkdownBlock`] list.
    pub block_index: usize,
}

/// A top-level Markdown block mapped into the OS-locked rendered Markdown buffer.
#[derive(Debug, Clone)]
pub struct MarkdownBlock {
    pub byte_range: Range<usize>,
    /// 1-based inclusive line range matching both raw and prepared Markdown.
    pub start_line: usize,
    pub end_line: usize,
}

/// One in-document case-insensitive search match (kept strictly in RAM).
#[derive(Debug, Clone)]
pub struct DocSearchMatch {
    /// 1-based line number where the match occurs.
    pub line: usize,
    /// Short preview snippet around the matched text.
    pub snippet: String,
}

/// Compute 1-based line number for a byte offset inside `text`.
fn line_number_at_offset(text: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(text.len());
    text[..clamped].bytes().filter(|&b| b == b'\n').count() + 1
}

/// Parse prepared Markdown into top-level blocks and clickable TOC entries.
/// Every `MarkdownBlock::byte_range` slices directly into `prepared_md` (no extra plaintext copies).
pub fn parse_markdown_structure(prepared_md: &str) -> (Vec<TocItem>, Vec<MarkdownBlock>) {
    let mut toc = Vec::new();
    let mut blocks = Vec::new();

    let mut depth = 0usize;
    let mut block_start: Option<usize> = None;
    let mut heading_level: Option<u8> = None;
    let mut heading_text = String::new();
    let mut heading_start_byte = 0usize;

    let parser = Parser::new_ext(prepared_md, Options::all()).into_offset_iter();
    for (event, range) in parser {
        match event {
            Event::Start(tag) => {
                if depth == 0 {
                    block_start = Some(range.start);
                }
                if let Tag::Heading { level, .. } = tag {
                    heading_level = Some(match level {
                        HeadingLevel::H1 => 1,
                        HeadingLevel::H2 => 2,
                        HeadingLevel::H3 => 3,
                        HeadingLevel::H4 => 4,
                        HeadingLevel::H5 => 5,
                        HeadingLevel::H6 => 6,
                    });
                    heading_text.clear();
                    heading_start_byte = range.start;
                }
                depth += 1;
            }
            Event::Text(text) | Event::Code(text) if heading_level.is_some() => {
                heading_text.push_str(&text);
            }
            Event::End(tag_end) => {
                depth = depth.saturating_sub(1);
                if matches!(tag_end, TagEnd::Heading(_))
                    && let Some(level) = heading_level.take()
                {
                    let trimmed = heading_text.trim().to_string();
                    if !trimmed.is_empty() {
                        toc.push(TocItem {
                            level,
                            text: trimmed,
                            line: line_number_at_offset(prepared_md, heading_start_byte),
                            block_index: blocks.len(),
                        });
                    }
                    heading_text.clear();
                }
                if depth == 0
                    && let Some(start) = block_start.take()
                {
                    let end = range.end.min(prepared_md.len());
                    if start < end {
                        let start_line = line_number_at_offset(prepared_md, start);
                        let end_byte = end.saturating_sub(1).max(start);
                        let end_line = line_number_at_offset(prepared_md, end_byte);
                        blocks.push(MarkdownBlock {
                            byte_range: start..end,
                            start_line,
                            end_line,
                        });
                    }
                }
            }
            Event::Rule if depth == 0 => {
                let start = range.start.min(prepared_md.len());
                let end = range.end.min(prepared_md.len());
                if start < end {
                    let line = line_number_at_offset(prepared_md, start);
                    blocks.push(MarkdownBlock {
                        byte_range: start..end,
                        start_line: line,
                        end_line: line,
                    });
                }
            }
            _ => {}
        }
    }

    if blocks.is_empty() && !prepared_md.is_empty() {
        let total_lines = prepared_md.lines().count().max(1);
        blocks.push(MarkdownBlock {
            byte_range: 0..prepared_md.len(),
            start_line: 1,
            end_line: total_lines,
        });
    }

    (toc, blocks)
}

/// Detect whether a Markdown document uses reference-style link definitions (`[id]: url`),
/// in which case single-pass rendering preserves cross-block link resolution.
pub fn has_reference_link_definitions(markdown: &str) -> bool {
    markdown.lines().any(|line| {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix('[')
            && let Some(close) = rest.find("]:")
        {
            return close > 0 && !rest[..close].contains('[');
        }
        false
    })
}

/// Case-insensitive in-memory search across document lines (supports Unicode & CJK).
pub fn find_document_matches(content: &str, query: &str) -> Vec<DocSearchMatch> {
    let q = query.trim();
    if q.is_empty() {
        return Vec::new();
    }
    let needle = q.to_lowercase();
    let mut matches = Vec::new();

    for (idx, line) in content.lines().enumerate() {
        let lower = line.to_lowercase();
        let mut search_from = 0usize;
        while let Some(pos) = lower[search_from..].find(&needle) {
            let abs_pos = search_from + pos;
            let snippet = build_match_snippet(line, &lower, abs_pos, needle.len());
            matches.push(DocSearchMatch {
                line: idx + 1,
                snippet,
            });
            search_from = abs_pos + needle.len().max(1);
            if matches.len() >= 1000 {
                return matches;
            }
        }
    }

    matches
}

fn build_match_snippet(
    orig_line: &str,
    lower_line: &str,
    match_start: usize,
    match_len: usize,
) -> String {
    // Map character count from lowercased line safely back to original line chars.
    let prefix_chars = lower_line[..match_start].chars().count();
    let match_chars = lower_line[match_start..match_start + match_len]
        .chars()
        .count();
    let orig_chars: Vec<char> = orig_line.chars().collect();

    let start_ch = prefix_chars.saturating_sub(14);
    let end_ch = (prefix_chars + match_chars + 22).min(orig_chars.len());
    let mut out = String::new();
    if start_ch > 0 {
        out.push('…');
    }
    for &c in &orig_chars[start_ch..end_ch] {
        out.push(c);
    }
    if end_ch < orig_chars.len() {
        out.push('…');
    }
    out.trim().to_string()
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
            let closing_len = trimmed_start.chars().take_while(|&c| c == fence_ch).count();
            if closing_len >= fence_len && trimmed_start[closing_len..].trim().is_empty() {
                in_fence = None;
            }
            continue;
        }

        if let Some(first_ch) = trimmed_start.chars().next()
            && (first_ch == '`' || first_ch == '~')
        {
            let fence_len = trimmed_start.chars().take_while(|&c| c == first_ch).count();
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
    fn parses_blocks_toc_lines_and_finds_unicode_matches() {
        let md = "# 第一章\n\n这是第一段内容，包含 InkVeil 关键词。\n\n## 第二节\n\n```rust\nlet x = 1;\n```\n\n另一段也有 inkveil 出现。\n";
        let prepared = prepare_markdown_for_render(md);
        let (toc, blocks) = parse_markdown_structure(&prepared);
        assert_eq!(toc.len(), 2);
        assert_eq!(toc[0].text, "第一章");
        assert_eq!(toc[0].line, 1);
        assert_eq!(toc[1].text, "第二节");
        assert_eq!(toc[1].line, 5);
        assert!(blocks.len() >= 5);
        assert!(prepared[blocks[toc[1].block_index].byte_range.clone()].contains("第二节"));

        let matches = find_document_matches(md, "INKVEIL");
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].line, 3);
        assert_eq!(matches[1].line, 11);
        assert!(matches[0].snippet.contains("InkVeil"));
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
