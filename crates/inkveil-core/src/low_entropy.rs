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

/// Derive a 13-byte whitening mask from the random 16-byte salt using BLAKE2b-512.
/// This masks the v2 version & KDF parameter bytes so no static prefix pattern ever
/// appears at the beginning of low-entropy containers.
pub fn derive_header_mask(salt: &[u8; SALT_LEN]) -> [u8; 13] {
    let mut hasher = Blake2b512::new();
    hasher.update(b"inkveil-v2-header-mask");
    hasher.update(salt);
    let digest = hasher.finalize();
    let mut mask = [0u8; 13];
    mask.copy_from_slice(&digest[..13]);
    mask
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
