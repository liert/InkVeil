use std::collections::HashMap;
use std::sync::OnceLock;

use blake2::{Blake2b512, Digest};

use crate::error::{InkVeilError, Result};
use crate::format::SALT_LEN;

/// 256 distinct common short lowercase English words (3–4 ASCII letters each).
///
/// Encoding arbitrary ciphertext bytes through this bijective 256-word table yields
/// pure printable ASCII prose-like text with Shannon entropy ~4.20 bits/byte
/// (matching natural English documents and staying well below typical 6.5–7.5
/// high-entropy encrypted-file detection thresholds), while preserving 100% of
/// the underlying cryptographic security (Argon2id + XChaCha20-Poly1305 AEAD).
pub const WORDLIST: [&str; 256] = [
    "the", "and", "for", "are", "but", "not", "you", "all", "can", "had", "her", "was", "one",
    "our", "out", "day", "get", "has", "him", "his", "how", "man", "new", "now", "old", "see",
    "two", "way", "who", "did", "its", "let", "put", "say", "she", "too", "use", "may", "any",
    "big", "end", "far", "few", "got", "low", "own", "run", "set", "top", "try", "ask", "men",
    "off", "red", "ten", "war", "yes", "yet", "add", "age", "air", "arm", "art", "bad", "bag",
    "bar", "bed", "bit", "box", "boy", "bus", "buy", "car", "cat", "cup", "cut", "dog", "dry",
    "ear", "eat", "egg", "eye", "fan", "fat", "fit", "fly", "fun", "gas", "god", "gun", "hat",
    "hit", "hot", "ice", "ill", "job", "joy", "key", "kid", "law", "lay", "leg", "lie", "lip",
    "lot", "mad", "map", "mix", "mud", "net", "nor", "oil", "pan", "pay", "pen", "per", "pet",
    "pie", "pin", "pit", "pop", "pot", "raw", "rid", "row", "rub", "sad", "sea", "sit", "six",
    "sky", "son", "sun", "tax", "tea", "tie", "tip", "toe", "ton", "toy", "van", "web", "wet",
    "win", "that", "with", "have", "this", "will", "your", "from", "they", "know", "want", "been",
    "good", "much", "some", "time", "very", "when", "come", "here", "just", "like", "long", "make",
    "many", "more", "only", "over", "such", "take", "than", "them", "well", "were", "what", "work",
    "year", "also", "back", "call", "came", "case", "city", "cold", "cool", "cost", "dark", "data",
    "date", "dead", "deal", "deep", "door", "down", "draw", "drop", "each", "east", "easy", "edge",
    "else", "even", "ever", "face", "fact", "fail", "fair", "fall", "farm", "fast", "fear", "feel",
    "feet", "file", "fill", "film", "find", "fine", "fire", "firm", "fish", "five", "flat", "flow",
    "food", "foot", "form", "four", "free", "full", "fund", "gain", "game", "gate", "gave", "girl",
    "give", "glad", "goal", "goes", "gold", "gone", "gray", "grew", "grow", "hair", "half", "hall",
    "hand", "hang", "hard", "head", "hear",
];

fn reverse_lookup() -> &'static HashMap<&'static str, u8> {
    static MAP: OnceLock<HashMap<&'static str, u8>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut map = HashMap::with_capacity(256);
        for (idx, &word) in WORDLIST.iter().enumerate() {
            map.insert(word, idx as u8);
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
/// Allows variable-length natural English words inside each page while keeping
/// exact `page_id * VAULT_DISK_PAGE_LEN` seek offsets for O(1) incremental writes.
pub const VAULT_DISK_PAGE_LEN: usize = 24_576;

/// Encode a fixed 4096-byte binary page into an exact 24,576-byte low-entropy ASCII page
/// using variable-length English words plus natural English filler words to reach the exact
/// slot size (zero magic markers, zero explicit end-of-page sentinel, Shannon entropy ~4.20).
pub fn encode_fixed_page(raw: &[u8; VAULT_RAW_PAGE_LEN]) -> Result<Vec<u8>> {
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
            WORDLIST[usize::from(b)],
            &mut line_words,
            &mut para_lines,
            &mut word_idx,
        );
    }

    // Pad remaining page capacity with random natural English filler words.
    // The decoder stops after reading exactly VAULT_RAW_PAGE_LEN words, ignoring filler.
    let mut rng_buf = [0u8; 256];
    let mut rng_pos = rng_buf.len();

    let next_rand_byte = |buf: &mut [u8; 256], pos: &mut usize| -> Result<u8> {
        if *pos >= buf.len() {
            getrandom::fill(buf)
                .map_err(|e| InkVeilError::RandomGenerationFailed(e.to_string()))?;
            *pos = 0;
        }
        let b = buf[*pos];
        *pos += 1;
        Ok(b)
    };

    // Keep adding normal filler words until we are within 14 bytes of the exact slot size.
    while VAULT_DISK_PAGE_LEN.saturating_sub(out.len()) > 14 {
        let rb = next_rand_byte(&mut rng_buf, &mut rng_pos)?;
        let word = WORDLIST[usize::from(rb)];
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

    // Close the final bytes cleanly to hit exact VAULT_DISK_PAGE_LEN (24,576 bytes).
    let rem = VAULT_DISK_PAGE_LEN - out.len();
    if rem > 0 {
        if line_words > 0 {
            // We are mid-line; finish cleanly with optional short word(s) + ".\n" or padding newlines.
            match rem {
                1 => out.push('\n'),
                2 => out.push_str(".\n"),
                3 => out.push_str(".\n\n"),
                4 => out.push_str(".\n\n\n"),
                5 => out.push_str(" a.\n\n"), // Note: 'a' is never decoded because it's past word 4096
                6 => out.push_str(" the.\n"),
                7 => out.push_str(" that.\n"),
                8 => out.push_str(" the.\n\n\n"),
                9 => out.push_str(" the it.\n"),
                10 => out.push_str(" and for.\n"),
                11 => out.push_str(" that was.\n"),
                12 => out.push_str(" with that.\n"),
                13 => out.push_str(" and for is.\n"),
                14 => out.push_str(" that with a.\n"),
                _ => unreachable!("remaining bytes bounded to <= 14"),
            }
        } else {
            // We are at the start of a fresh line (previous char was '\n').
            match rem {
                1 => out.push('\n'),
                2 => out.push_str("\n\n"),
                3 => out.push_str("\n\n\n"),
                4 => out.push_str("ok.\n"),
                5 => out.push_str("the.\n"),
                6 => out.push_str("that.\n"),
                7 => out.push_str("the a.\n"),
                8 => out.push_str("the is.\n"),
                9 => out.push_str("the and.\n"),
                10 => out.push_str("that and.\n"),
                11 => out.push_str("that with.\n"),
                12 => out.push_str("the and it.\n"),
                13 => out.push_str("the and for.\n"),
                14 => out.push_str("that and for.\n"),
                _ => unreachable!("remaining bytes bounded to <= 14"),
            }
        }
    }

    debug_assert_eq!(out.len(), VAULT_DISK_PAGE_LEN);
    Ok(out.into_bytes())
}

/// Decode the first `VAULT_RAW_PAGE_LEN` (4096) bytes from a fixed 24,576-byte low-entropy page,
/// automatically ignoring all natural-English filler words at the end of the page.
pub fn decode_fixed_page(disk_page: &[u8]) -> Result<[u8; VAULT_RAW_PAGE_LEN]> {
    if disk_page.len() != VAULT_DISK_PAGE_LEN {
        return Err(InkVeilError::CorruptedContainer);
    }
    let text = std::str::from_utf8(disk_page).map_err(|_| InkVeilError::InvalidMagic)?;
    let map = reverse_lookup();
    let mut raw = [0u8; VAULT_RAW_PAGE_LEN];
    let mut count = 0usize;

    for raw_token in text.split_whitespace() {
        let token = raw_token.trim_matches(|c: char| matches!(c, '.' | ',' | ';' | ':'));
        if token.is_empty() {
            continue;
        }
        let Some(&byte) = map.get(token) else {
            return Err(InkVeilError::InvalidMagic);
        };
        raw[count] = byte;
        count += 1;
        if count == VAULT_RAW_PAGE_LEN {
            return Ok(raw);
        }
    }

    Err(InkVeilError::CorruptedContainer)
}

/// Bijectively encode raw container bytes into low-entropy ASCII prose (~4.2 bits/byte).
pub fn encode_low_entropy(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 5);
    let mut line_words = 0usize;
    let mut para_lines = 0usize;

    for (idx, &b) in bytes.iter().enumerate() {
        if line_words > 0 {
            out.push(' ');
        }
        out.push_str(WORDLIST[usize::from(b)]);
        line_words += 1;

        // Vary line length subtly (12..=15 words) using deterministic position pattern
        // so line structure looks natural while remaining 100% lossless on decode.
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

/// Decode low-entropy ASCII word-encoded bytes back into raw binary container bytes.
pub fn decode_low_entropy(data: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(data).map_err(|_| InkVeilError::InvalidMagic)?;
    let map = reverse_lookup();
    let mut out = Vec::with_capacity(data.len() / 4);

    for raw_token in text.split_whitespace() {
        let token = raw_token.trim_matches(|c: char| matches!(c, '.' | ',' | ';' | ':'));
        if token.is_empty() {
            continue;
        }
        let Some(&byte) = map.get(token) else {
            return Err(InkVeilError::InvalidMagic);
        };
        out.push(byte);
    }

    if out.is_empty() {
        return Err(InkVeilError::CorruptedContainer);
    }

    Ok(out)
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
