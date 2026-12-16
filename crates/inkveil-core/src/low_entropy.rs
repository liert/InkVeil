use std::collections::HashMap;
use std::sync::OnceLock;

use blake2::{Blake2b512, Digest};

use crate::error::{InkVeilError, Result};
use crate::format::SALT_LEN;
use crate::wordlists::EncodingLanguage;

/// Re-export English wordlist for backward compatibility.
pub use crate::wordlists::WORDLIST_EN as WORDLIST;

fn reverse_lookup_words(lang: EncodingLanguage) -> &'static HashMap<&'static str, u8> {
    static EN: OnceLock<HashMap<&'static str, u8>> = OnceLock::new();
    static FR: OnceLock<HashMap<&'static str, u8>> = OnceLock::new();
    static ES: OnceLock<HashMap<&'static str, u8>> = OnceLock::new();
    static DE: OnceLock<HashMap<&'static str, u8>> = OnceLock::new();

    let slot = match lang {
        EncodingLanguage::English => &EN,
        EncodingLanguage::French => &FR,
        EncodingLanguage::Spanish => &ES,
        EncodingLanguage::German => &DE,
        EncodingLanguage::Chinese | EncodingLanguage::Japanese | EncodingLanguage::Korean => {
            unreachable!("single-char scripts use reverse_lookup_chars")
        }
    };

    slot.get_or_init(|| {
        let mut map = HashMap::with_capacity(256);
        for (idx, &word) in lang.words().iter().enumerate() {
            map.insert(word, idx as u8);
        }
        map
    })
}

fn reverse_lookup_chars(lang: EncodingLanguage) -> &'static HashMap<char, u8> {
    static ZH: OnceLock<HashMap<char, u8>> = OnceLock::new();
    static JA: OnceLock<HashMap<char, u8>> = OnceLock::new();
    static KO: OnceLock<HashMap<char, u8>> = OnceLock::new();

    let slot = match lang {
        EncodingLanguage::Chinese => &ZH,
        EncodingLanguage::Japanese => &JA,
        EncodingLanguage::Korean => &KO,
        _ => unreachable!("Latin wordlists use reverse_lookup_words"),
    };

    slot.get_or_init(|| {
        let mut map = HashMap::with_capacity(256);
        for (idx, &s) in lang.words().iter().enumerate() {
            if let Some(ch) = s.chars().next() {
                map.insert(ch, idx as u8);
            }
        }
        map
    })
}

/// Derive a 13-byte whitening mask from the random 16-byte salt using BLAKE2b-512
/// with a domain separation tag.
pub fn derive_header_mask_with_domain(domain: &[u8], salt: &[u8; SALT_LEN]) -> [u8; 13] {
    let mut hasher = Blake2b512::new();
    hasher.update(domain);
    hasher.update(salt);
    let digest = hasher.finalize();
    let mut mask = [0u8; 13];
    mask.copy_from_slice(&digest[..13]);
    mask
}

/// Derive a 13-byte whitening mask for v2 single-file containers.
pub fn derive_header_mask(salt: &[u8; SALT_LEN]) -> [u8; 13] {
    derive_header_mask_with_domain(b"inkveil-v2-header-mask", salt)
}

/// Raw binary size of each encrypted Vault page before low-entropy encoding (4 KiB).
pub const VAULT_RAW_PAGE_LEN: usize = 4096;

/// Exact fixed on-disk byte size of each low-entropy Vault page (24 KiB).
/// Allows variable-length natural words across all supported languages while keeping
/// exact `page_id * VAULT_DISK_PAGE_LEN` seek offsets for O(1) incremental writes.
pub const VAULT_DISK_PAGE_LEN: usize = 24_576;

/// Bijectively encode raw container bytes into low-entropy natural-looking text
/// using the specified [`EncodingLanguage`].
pub fn encode_low_entropy_lang(bytes: &[u8], lang: EncodingLanguage) -> String {
    match lang {
        EncodingLanguage::Chinese => encode_zh_stream(bytes),
        EncodingLanguage::Japanese => encode_ja_stream(bytes),
        EncodingLanguage::Korean => encode_ko_stream(bytes),
        EncodingLanguage::English
        | EncodingLanguage::French
        | EncodingLanguage::Spanish
        | EncodingLanguage::German => encode_latin_stream(bytes, lang),
    }
}

/// Bijectively encode raw container bytes using the default English wordlist.
pub fn encode_low_entropy(bytes: &[u8]) -> String {
    encode_low_entropy_lang(bytes, EncodingLanguage::English)
}

fn encode_latin_stream(bytes: &[u8], lang: EncodingLanguage) -> String {
    let words = lang.words();
    let mut out = String::with_capacity(bytes.len() * 5);
    let mut line_words = 0usize;
    let mut para_lines = 0usize;

    for (idx, &b) in bytes.iter().enumerate() {
        if line_words > 0 {
            out.push(' ');
        }
        out.push_str(words[usize::from(b)]);
        line_words += 1;

        let target_line_len = 12 + ((idx / 13) % 4);
        if line_words >= target_line_len {
            out.push('.');
            out.push('\n');
            line_words = 0;
            para_lines += 1;
            if para_lines >= 5 && idx + 1 < bytes.len() {
                out.push('\n');
                para_lines = 0;
            }
        }
    }

    if line_words > 0 {
        out.push('.');
        out.push('\n');
    }

    out
}

fn encode_zh_stream(bytes: &[u8]) -> String {
    let chars = EncodingLanguage::Chinese.words();
    let mut out = String::with_capacity(bytes.len() * 4);
    let mut line_chars = 0usize;
    let mut para_lines = 0usize;

    for (idx, &b) in bytes.iter().enumerate() {
        out.push_str(chars[usize::from(b)]);
        line_chars += 1;

        if line_chars == 8 && idx + 1 < bytes.len() {
            out.push('，');
        }
        let target_len = 16 + ((idx / 17) % 4);
        if line_chars >= target_len {
            out.push('。');
            out.push('\n');
            line_chars = 0;
            para_lines += 1;
            if para_lines >= 4 && idx + 1 < bytes.len() {
                out.push('\n');
                para_lines = 0;
            }
        }
    }

    if line_chars > 0 {
        out.push('。');
        out.push('\n');
    }

    out
}

fn encode_ja_stream(bytes: &[u8]) -> String {
    let chars = EncodingLanguage::Japanese.words();
    let mut out = String::with_capacity(bytes.len() * 4);
    let mut line_chars = 0usize;
    let mut para_lines = 0usize;

    for (idx, &b) in bytes.iter().enumerate() {
        out.push_str(chars[usize::from(b)]);
        line_chars += 1;

        if line_chars == 8 && idx + 1 < bytes.len() {
            out.push('、');
        }
        let target_len = 16 + ((idx / 17) % 4);
        if line_chars >= target_len {
            out.push('。');
            out.push('\n');
            line_chars = 0;
            para_lines += 1;
            if para_lines >= 4 && idx + 1 < bytes.len() {
                out.push('\n');
                para_lines = 0;
            }
        }
    }

    if line_chars > 0 {
        out.push('。');
        out.push('\n');
    }

    out
}

fn encode_ko_stream(bytes: &[u8]) -> String {
    let syllables = EncodingLanguage::Korean.words();
    let mut out = String::with_capacity(bytes.len() * 4);
    let mut line_syl = 0usize;
    let mut word_syl = 0usize;
    let mut para_lines = 0usize;

    for (idx, &b) in bytes.iter().enumerate() {
        out.push_str(syllables[usize::from(b)]);
        line_syl += 1;
        word_syl += 1;

        let target_line = 14 + ((idx / 15) % 4);
        if line_syl >= target_line {
            out.push('.');
            out.push('\n');
            line_syl = 0;
            word_syl = 0;
            para_lines += 1;
            if para_lines >= 4 && idx + 1 < bytes.len() {
                out.push('\n');
                para_lines = 0;
            }
        } else {
            let target_word = 2 + (idx % 2);
            if word_syl >= target_word && idx + 1 < bytes.len() {
                out.push(' ');
                word_syl = 0;
            }
        }
    }

    if line_syl > 0 {
        out.push('.');
        out.push('\n');
    }

    out
}

/// Encode a fixed 4096-byte binary page into an exact 24,576-byte low-entropy page
/// in the selected [`EncodingLanguage`].
pub fn encode_fixed_page_lang(
    raw: &[u8; VAULT_RAW_PAGE_LEN],
    lang: EncodingLanguage,
) -> Result<Vec<u8>> {
    match lang {
        EncodingLanguage::Chinese => encode_fixed_page_zh(raw),
        EncodingLanguage::Japanese => encode_fixed_page_ja(raw),
        EncodingLanguage::Korean => encode_fixed_page_ko(raw),
        EncodingLanguage::English
        | EncodingLanguage::French
        | EncodingLanguage::Spanish
        | EncodingLanguage::German => encode_fixed_page_latin(raw, lang),
    }
}

/// Encode a fixed 4096-byte binary page using the default English wordlist.
pub fn encode_fixed_page(raw: &[u8; VAULT_RAW_PAGE_LEN]) -> Result<Vec<u8>> {
    encode_fixed_page_lang(raw, EncodingLanguage::English)
}

fn next_rand_byte(buf: &mut [u8; 256], pos: &mut usize) -> Result<u8> {
    if *pos >= buf.len() {
        getrandom::fill(buf).map_err(|e| InkVeilError::RandomGenerationFailed(e.to_string()))?;
        *pos = 0;
    }
    let b = buf[*pos];
    *pos += 1;
    Ok(b)
}

fn encode_fixed_page_latin(
    raw: &[u8; VAULT_RAW_PAGE_LEN],
    lang: EncodingLanguage,
) -> Result<Vec<u8>> {
    let words = lang.words();
    let mut out = String::with_capacity(VAULT_DISK_PAGE_LEN);
    let mut line_words = 0usize;
    let mut para_lines = 0usize;
    let mut word_idx = 0usize;

    let push_word = |out: &mut String,
                     word: &str,
                     line_words: &mut usize,
                     para_lines: &mut usize,
                     word_idx: &mut usize| {
        if *line_words > 0 {
            out.push(' ');
        }
        out.push_str(word);
        *line_words += 1;
        *word_idx += 1;

        let target_line_len = 12 + ((*word_idx / 13) % 4);
        if *line_words >= target_line_len {
            out.push('.');
            out.push('\n');
            *line_words = 0;
            *para_lines += 1;
            if *para_lines >= 5 {
                out.push('\n');
                *para_lines = 0;
            }
        }
    };

    for &b in raw {
        push_word(
            &mut out,
            words[usize::from(b)],
            &mut line_words,
            &mut para_lines,
            &mut word_idx,
        );
    }

    let mut rng_buf = [0u8; 256];
    let mut rng_pos = rng_buf.len();

    while VAULT_DISK_PAGE_LEN.saturating_sub(out.len()) > 14 {
        let rb = next_rand_byte(&mut rng_buf, &mut rng_pos)?;
        let word = words[usize::from(rb)];
        let needed_if_wrap = (if line_words > 0 { 1 } else { 0 }) + word.len() + 3;
        if out.len() + needed_if_wrap > VAULT_DISK_PAGE_LEN {
            break;
        }
        push_word(
            &mut out,
            word,
            &mut line_words,
            &mut para_lines,
            &mut word_idx,
        );
    }

    // Pick a 3-letter filler word from this language's own wordlist so the page remains 100% native.
    let w3 = words
        .iter()
        .copied()
        .find(|w| w.len() == 3)
        .unwrap_or("the");
    let w4 = words
        .iter()
        .copied()
        .find(|w| w.len() == 4)
        .unwrap_or("that");

    let rem = VAULT_DISK_PAGE_LEN - out.len();
    if rem > 0 {
        if line_words > 0 {
            match rem {
                1 => out.push('\n'),
                2 => out.push_str(".\n"),
                3 => out.push_str(".\n\n"),
                4 => out.push_str(".\n\n\n"),
                5 => {
                    out.push(' ');
                    out.push_str(w3);
                    out.push('\n');
                }
                6 => {
                    out.push(' ');
                    out.push_str(w3);
                    out.push_str(".\n");
                }
                7 => {
                    out.push(' ');
                    out.push_str(w4);
                    out.push_str(".\n");
                }
                8 => {
                    out.push(' ');
                    out.push_str(w4);
                    out.push_str(".\n\n");
                }
                9 => {
                    out.push(' ');
                    out.push_str(w3);
                    out.push(' ');
                    out.push_str(w3);
                    out.push('\n');
                }
                10 => {
                    out.push(' ');
                    out.push_str(w3);
                    out.push(' ');
                    out.push_str(w3);
                    out.push_str(".\n");
                }
                11 => {
                    out.push(' ');
                    out.push_str(w4);
                    out.push(' ');
                    out.push_str(w3);
                    out.push_str(".\n");
                }
                12 => {
                    out.push(' ');
                    out.push_str(w4);
                    out.push(' ');
                    out.push_str(w4);
                    out.push_str(".\n");
                }
                13 => {
                    out.push(' ');
                    out.push_str(w4);
                    out.push(' ');
                    out.push_str(w4);
                    out.push_str(".\n\n");
                }
                14 => {
                    out.push(' ');
                    out.push_str(w3);
                    out.push(' ');
                    out.push_str(w3);
                    out.push(' ');
                    out.push_str(w3);
                    out.push_str(".\n");
                }
                _ => unreachable!("remaining bytes bounded to <= 14"),
            }
        } else {
            match rem {
                1 => out.push('\n'),
                2 => out.push_str("\n\n"),
                3 => out.push_str("\n\n\n"),
                4 => {
                    out.push_str(w3);
                    out.push('\n');
                }
                5 => {
                    out.push_str(w3);
                    out.push_str(".\n");
                }
                6 => {
                    out.push_str(w4);
                    out.push_str(".\n");
                }
                7 => {
                    out.push_str(w4);
                    out.push_str(".\n\n");
                }
                8 => {
                    out.push_str(w3);
                    out.push(' ');
                    out.push_str(w3);
                    out.push('\n');
                }
                9 => {
                    out.push_str(w3);
                    out.push(' ');
                    out.push_str(w3);
                    out.push_str(".\n");
                }
                10 => {
                    out.push_str(w4);
                    out.push(' ');
                    out.push_str(w3);
                    out.push_str(".\n");
                }
                11 => {
                    out.push_str(w4);
                    out.push(' ');
                    out.push_str(w4);
                    out.push_str(".\n");
                }
                12 => {
                    out.push_str(w4);
                    out.push(' ');
                    out.push_str(w4);
                    out.push_str(".\n\n");
                }
                13 => {
                    out.push_str(w3);
                    out.push(' ');
                    out.push_str(w3);
                    out.push(' ');
                    out.push_str(w3);
                    out.push_str(".\n");
                }
                14 => {
                    out.push_str(w4);
                    out.push(' ');
                    out.push_str(w3);
                    out.push(' ');
                    out.push_str(w3);
                    out.push_str(".\n");
                }
                _ => unreachable!("remaining bytes bounded to <= 14"),
            }
        }
    }

    debug_assert_eq!(out.len(), VAULT_DISK_PAGE_LEN);
    Ok(out.into_bytes())
}

fn encode_fixed_page_zh(raw: &[u8; VAULT_RAW_PAGE_LEN]) -> Result<Vec<u8>> {
    let chars = EncodingLanguage::Chinese.words();
    let mut out = String::with_capacity(VAULT_DISK_PAGE_LEN);
    let mut line_chars = 0usize;
    let mut para_lines = 0usize;
    let mut idx = 0usize;

    let push_ch = |out: &mut String,
                   ch: &str,
                   line_chars: &mut usize,
                   para_lines: &mut usize,
                   idx: &mut usize| {
        out.push_str(ch);
        *line_chars += 1;
        *idx += 1;
        if *line_chars == 8 {
            out.push('，');
        }
        let target_len = 16 + ((*idx / 17) % 4);
        if *line_chars >= target_len {
            out.push('。');
            out.push('\n');
            *line_chars = 0;
            *para_lines += 1;
            if *para_lines >= 4 {
                out.push('\n');
                *para_lines = 0;
            }
        }
    };

    for &b in raw {
        push_ch(
            &mut out,
            chars[usize::from(b)],
            &mut line_chars,
            &mut para_lines,
            &mut idx,
        );
    }

    let mut rng_buf = [0u8; 256];
    let mut rng_pos = rng_buf.len();
    while VAULT_DISK_PAGE_LEN.saturating_sub(out.len()) > 14 {
        let rb = next_rand_byte(&mut rng_buf, &mut rng_pos)?;
        // Max bytes added by one push_ch: 3 (hanzi) + 3 ('。') + 2 ("\n\n") = 8 bytes.
        if out.len() + 8 > VAULT_DISK_PAGE_LEN {
            break;
        }
        push_ch(
            &mut out,
            chars[usize::from(rb)],
            &mut line_chars,
            &mut para_lines,
            &mut idx,
        );
    }

    // Exact UTF-8 padding for remaining 1..=14 bytes (each Hanzi/'。' is 3 bytes, '\n' is 1 byte).
    let rem = VAULT_DISK_PAGE_LEN - out.len();
    match rem {
        0 => {}
        1 => out.push('\n'),
        2 => out.push_str("\n\n"),
        3 => out.push('。'),
        4 => out.push_str("。\n"),
        5 => out.push_str("。\n\n"),
        6 => out.push_str("的一"),
        7 => out.push_str("的。\n"),
        8 => out.push_str("的。\n\n"),
        9 => out.push_str("的一是"),
        10 => out.push_str("的一。\n"),
        11 => out.push_str("的一。\n\n"),
        12 => out.push_str("的一是在"),
        13 => out.push_str("的一是。\n"),
        14 => out.push_str("的一是。\n\n"),
        _ => unreachable!("remaining bytes bounded to <= 14"),
    }

    debug_assert_eq!(out.len(), VAULT_DISK_PAGE_LEN);
    Ok(out.into_bytes())
}

fn encode_fixed_page_ja(raw: &[u8; VAULT_RAW_PAGE_LEN]) -> Result<Vec<u8>> {
    let chars = EncodingLanguage::Japanese.words();
    let mut out = String::with_capacity(VAULT_DISK_PAGE_LEN);
    let mut line_chars = 0usize;
    let mut para_lines = 0usize;
    let mut idx = 0usize;

    let push_ch = |out: &mut String,
                   ch: &str,
                   line_chars: &mut usize,
                   para_lines: &mut usize,
                   idx: &mut usize| {
        out.push_str(ch);
        *line_chars += 1;
        *idx += 1;
        if *line_chars == 8 {
            out.push('、');
        }
        let target_len = 16 + ((*idx / 17) % 4);
        if *line_chars >= target_len {
            out.push('。');
            out.push('\n');
            *line_chars = 0;
            *para_lines += 1;
            if *para_lines >= 4 {
                out.push('\n');
                *para_lines = 0;
            }
        }
    };

    for &b in raw {
        push_ch(
            &mut out,
            chars[usize::from(b)],
            &mut line_chars,
            &mut para_lines,
            &mut idx,
        );
    }

    let mut rng_buf = [0u8; 256];
    let mut rng_pos = rng_buf.len();
    while VAULT_DISK_PAGE_LEN.saturating_sub(out.len()) > 14 {
        let rb = next_rand_byte(&mut rng_buf, &mut rng_pos)?;
        if out.len() + 8 > VAULT_DISK_PAGE_LEN {
            break;
        }
        push_ch(
            &mut out,
            chars[usize::from(rb)],
            &mut line_chars,
            &mut para_lines,
            &mut idx,
        );
    }

    let rem = VAULT_DISK_PAGE_LEN - out.len();
    match rem {
        0 => {}
        1 => out.push('\n'),
        2 => out.push_str("\n\n"),
        3 => out.push('。'),
        4 => out.push_str("。\n"),
        5 => out.push_str("。\n\n"),
        6 => out.push_str("あい"),
        7 => out.push_str("あ。\n"),
        8 => out.push_str("あ。\n\n"),
        9 => out.push_str("あいう"),
        10 => out.push_str("あい。\n"),
        11 => out.push_str("あい。\n\n"),
        12 => out.push_str("あいうえ"),
        13 => out.push_str("あいう。\n"),
        14 => out.push_str("あいう。\n\n"),
        _ => unreachable!("remaining bytes bounded to <= 14"),
    }

    debug_assert_eq!(out.len(), VAULT_DISK_PAGE_LEN);
    Ok(out.into_bytes())
}

fn encode_fixed_page_ko(raw: &[u8; VAULT_RAW_PAGE_LEN]) -> Result<Vec<u8>> {
    let syllables = EncodingLanguage::Korean.words();
    let mut out = String::with_capacity(VAULT_DISK_PAGE_LEN);
    let mut line_syl = 0usize;
    let mut word_syl = 0usize;
    let mut para_lines = 0usize;
    let mut idx = 0usize;

    let push_syl = |out: &mut String,
                    syl: &str,
                    line_syl: &mut usize,
                    word_syl: &mut usize,
                    para_lines: &mut usize,
                    idx: &mut usize| {
        out.push_str(syl);
        *line_syl += 1;
        *word_syl += 1;
        *idx += 1;
        let target_line = 14 + ((*idx / 15) % 4);
        if *line_syl >= target_line {
            out.push('.');
            out.push('\n');
            *line_syl = 0;
            *word_syl = 0;
            *para_lines += 1;
            if *para_lines >= 4 {
                out.push('\n');
                *para_lines = 0;
            }
        } else {
            let target_word = 2 + (*idx % 2);
            if *word_syl >= target_word {
                out.push(' ');
                *word_syl = 0;
            }
        }
    };

    for &b in raw {
        push_syl(
            &mut out,
            syllables[usize::from(b)],
            &mut line_syl,
            &mut word_syl,
            &mut para_lines,
            &mut idx,
        );
    }

    let mut rng_buf = [0u8; 256];
    let mut rng_pos = rng_buf.len();
    while VAULT_DISK_PAGE_LEN.saturating_sub(out.len()) > 14 {
        let rb = next_rand_byte(&mut rng_buf, &mut rng_pos)?;
        // Max bytes added by one push_syl: 3 (Hangul) + 1 ('.') + 2 ("\n\n") = 6 bytes.
        if out.len() + 6 > VAULT_DISK_PAGE_LEN {
            break;
        }
        push_syl(
            &mut out,
            syllables[usize::from(rb)],
            &mut line_syl,
            &mut word_syl,
            &mut para_lines,
            &mut idx,
        );
    }

    // Exact UTF-8 padding for remaining 1..=14 bytes (each Hangul syllable is 3 bytes).
    let rem = VAULT_DISK_PAGE_LEN - out.len();
    match rem {
        0 => {}
        1 => out.push('\n'),
        2 => out.push_str(".\n"),
        3 => out.push_str(".\n\n"),
        4 => out.push_str("가\n"),
        5 => out.push_str("가.\n"),
        6 => out.push_str("가.\n\n"),
        7 => out.push_str("가나\n"),
        8 => out.push_str("가나.\n"),
        9 => out.push_str("가나.\n\n"),
        10 => out.push_str("가나다\n"),
        11 => out.push_str("가나다.\n"),
        12 => out.push_str("가나다.\n\n"),
        13 => out.push_str("가 나 다.\n"),
        14 => out.push_str("가나다라.\n"),
        _ => unreachable!("remaining bytes bounded to <= 14"),
    }

    debug_assert_eq!(out.len(), VAULT_DISK_PAGE_LEN);
    Ok(out.into_bytes())
}

fn is_hanzi(c: char) -> bool {
    ('\u{4E00}'..='\u{9FFF}').contains(&c)
}

fn is_kana(c: char) -> bool {
    ('\u{3040}'..='\u{30FF}').contains(&c)
}

fn is_hangul(c: char) -> bool {
    ('\u{AC00}'..='\u{D7A3}').contains(&c)
}

fn is_ignored_cjk_char(c: char) -> bool {
    c.is_whitespace() || matches!(c, '，' | '。' | '、' | '；' | '：' | '.' | ',' | ';' | ':')
}

fn decode_single_char_stream(
    text: &str,
    lang: EncodingLanguage,
    limit: Option<usize>,
) -> Result<Vec<u8>> {
    let map = reverse_lookup_chars(lang);
    let cap = limit.unwrap_or(text.len() / 3);
    let mut out = Vec::with_capacity(cap);

    for ch in text.chars() {
        if is_ignored_cjk_char(ch) {
            continue;
        }
        let Some(&byte) = map.get(&ch) else {
            return Err(InkVeilError::InvalidMagic);
        };
        out.push(byte);
        if let Some(max_len) = limit
            && out.len() == max_len
        {
            return Ok(out);
        }
    }

    if let Some(max_len) = limit
        && out.len() < max_len
    {
        return Err(InkVeilError::CorruptedContainer);
    }
    if out.is_empty() {
        return Err(InkVeilError::CorruptedContainer);
    }
    Ok(out)
}

fn try_decode_latin_stream(
    text: &str,
    lang: EncodingLanguage,
    limit: Option<usize>,
) -> Result<Vec<u8>> {
    let map = reverse_lookup_words(lang);
    let cap = limit.unwrap_or(text.len() / 4);
    let mut out = Vec::with_capacity(cap);

    for raw_token in text.split_whitespace() {
        let token = raw_token.trim_matches(|c: char| matches!(c, '.' | ',' | ';' | ':'));
        if token.is_empty() {
            continue;
        }
        let Some(&byte) = map.get(token) else {
            return Err(InkVeilError::InvalidMagic);
        };
        out.push(byte);
        if let Some(max_len) = limit
            && out.len() == max_len
        {
            return Ok(out);
        }
    }

    if let Some(max_len) = limit
        && out.len() < max_len
    {
        return Err(InkVeilError::CorruptedContainer);
    }
    if out.is_empty() {
        return Err(InkVeilError::CorruptedContainer);
    }
    Ok(out)
}

/// Auto-detect encoding language and decode low-entropy text bytes back to raw container bytes.
pub fn decode_low_entropy_with_lang(data: &[u8]) -> Result<(Vec<u8>, EncodingLanguage)> {
    let text = std::str::from_utf8(data).map_err(|_| InkVeilError::InvalidMagic)?;
    let first = text
        .chars()
        .find(|&c| !is_ignored_cjk_char(c))
        .ok_or(InkVeilError::CorruptedContainer)?;

    if text.chars().take(128).any(is_kana) {
        let raw = decode_single_char_stream(text, EncodingLanguage::Japanese, None)?;
        return Ok((raw, EncodingLanguage::Japanese));
    }
    if is_hanzi(first) {
        if let Ok(raw) = decode_single_char_stream(text, EncodingLanguage::Chinese, None) {
            return Ok((raw, EncodingLanguage::Chinese));
        }
        let raw = decode_single_char_stream(text, EncodingLanguage::Japanese, None)?;
        return Ok((raw, EncodingLanguage::Japanese));
    }
    if is_hangul(first) {
        let raw = decode_single_char_stream(text, EncodingLanguage::Korean, None)?;
        return Ok((raw, EncodingLanguage::Korean));
    }
    if first.is_ascii_alphabetic() {
        for lang in EncodingLanguage::LATIN_ALL {
            if let Ok(raw) = try_decode_latin_stream(text, lang, None) {
                return Ok((raw, lang));
            }
        }
    }
    Err(InkVeilError::InvalidMagic)
}

/// Decode low-entropy text bytes back into raw binary container bytes (auto-detecting language).
pub fn decode_low_entropy(data: &[u8]) -> Result<Vec<u8>> {
    Ok(decode_low_entropy_with_lang(data)?.0)
}

/// Auto-detect encoding language and decode the first 4096 bytes of a fixed 24,576-byte Vault page.
pub fn decode_fixed_page_with_lang(
    disk_page: &[u8],
) -> Result<([u8; VAULT_RAW_PAGE_LEN], EncodingLanguage)> {
    if disk_page.len() != VAULT_DISK_PAGE_LEN {
        return Err(InkVeilError::CorruptedContainer);
    }
    let text = std::str::from_utf8(disk_page).map_err(|_| InkVeilError::InvalidMagic)?;
    let first = text
        .chars()
        .find(|&c| !is_ignored_cjk_char(c))
        .ok_or(InkVeilError::CorruptedContainer)?;

    let (vec, lang) = if text.chars().take(128).any(is_kana) {
        (
            decode_single_char_stream(text, EncodingLanguage::Japanese, Some(VAULT_RAW_PAGE_LEN))?,
            EncodingLanguage::Japanese,
        )
    } else if is_hanzi(first) {
        if let Ok(v) =
            decode_single_char_stream(text, EncodingLanguage::Chinese, Some(VAULT_RAW_PAGE_LEN))
        {
            (v, EncodingLanguage::Chinese)
        } else {
            (
                decode_single_char_stream(
                    text,
                    EncodingLanguage::Japanese,
                    Some(VAULT_RAW_PAGE_LEN),
                )?,
                EncodingLanguage::Japanese,
            )
        }
    } else if is_hangul(first) {
        (
            decode_single_char_stream(text, EncodingLanguage::Korean, Some(VAULT_RAW_PAGE_LEN))?,
            EncodingLanguage::Korean,
        )
    } else if first.is_ascii_alphabetic() {
        let mut found = None;
        for lang in EncodingLanguage::LATIN_ALL {
            if let Ok(v) = try_decode_latin_stream(text, lang, Some(VAULT_RAW_PAGE_LEN)) {
                found = Some((v, lang));
                break;
            }
        }
        found.ok_or(InkVeilError::InvalidMagic)?
    } else {
        return Err(InkVeilError::InvalidMagic);
    };

    let raw: [u8; VAULT_RAW_PAGE_LEN] = vec
        .try_into()
        .map_err(|_| InkVeilError::CorruptedContainer)?;
    Ok((raw, lang))
}

/// Decode the first `VAULT_RAW_PAGE_LEN` (4096) bytes from a fixed 24,576-byte Vault page.
pub fn decode_fixed_page(disk_page: &[u8]) -> Result<[u8; VAULT_RAW_PAGE_LEN]> {
    Ok(decode_fixed_page_with_lang(disk_page)?.0)
}

/// Compute Shannon information entropy in bits/byte (`0.0 ..= 8.0`).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}
