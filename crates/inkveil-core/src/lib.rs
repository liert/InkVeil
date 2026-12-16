pub mod crypto;
pub mod document;
pub mod error;
pub mod format;
pub mod low_entropy;
pub mod memlock;

pub use crypto::{
    SessionKey, decrypt_document, decrypt_document_with_session, encrypt_document,
    encrypt_document_with_format, encrypt_document_with_session, encrypt_markdown_file,
    encrypt_markdown_file_with_format, inspect_file, open_encrypted_file,
    open_encrypted_file_with_session, rekey_and_save_file, rekey_and_save_file_with_format,
    save_encrypted_file, save_encrypted_file_with_session,
};
pub use document::{DocType, InMemoryDocument};
pub use error::{InkVeilError, Result};
pub use format::{
    ContainerFormat, ContainerHeader, FILE_EXTENSION, FORMAT_VERSION, FORMAT_VERSION_V1,
    FORMAT_VERSION_V2, FileInspection, KdfParams, MAGIC,
};
pub use low_entropy::shannon_entropy;
pub use memlock::{
    LockedSecret, LockedUtf8, ProcessHardeningReport, harden_process, with_desktop_portal_access,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn wordlist_has_256_unique_lowercase_ascii_words() {
        let set: HashSet<&str> = low_entropy::WORDLIST.iter().copied().collect();
        assert_eq!(set.len(), 256);
        for w in low_entropy::WORDLIST {
            assert!((2..=5).contains(&w.len()));
            assert!(w.bytes().all(|b| b.is_ascii_lowercase()));
        }
    }

    #[test]
    fn round_trip_low_entropy_v2_has_natural_text_entropy_and_no_magic() {
        let doc = InMemoryDocument::new_markdown(
            "机密笔记",
            "# InkVeil 墨隐\n\n".repeat(40)
                + "这是一段**仅在内存中解密**的低熵隐蔽加密 Markdown 内容。\n",
        );
        let password = "correct-horse-battery-staple";
        let encrypted = encrypt_document(&doc, password, KdfParams::fast_for_test()).unwrap();

        // Must be pure printable ASCII text with NO `INKVEIL` magic and NO plaintext leak.
        let text = std::str::from_utf8(&encrypted).expect("v2 container must be valid UTF-8/ASCII");
        assert!(text.is_ascii());
        assert!(!text.contains("INKVEIL"));
        assert!(!text.contains("机密笔记"));
        assert!(!text.contains("仅在内存中解密"));

        // Shannon entropy must stay well below typical encrypted-file thresholds (~4.2 bits/byte).
        let entropy = shannon_entropy(&encrypted);
        assert!(
            entropy < 4.5,
            "expected low-entropy container < 4.5 bits/byte, got {entropy:.4}"
        );

        let decrypted = decrypt_document(&encrypted, password).unwrap();
        assert_eq!(decrypted.doc_type, DocType::Markdown);
        assert_eq!(decrypted.title, doc.title);
        assert_eq!(decrypted.content, doc.content);
    }

    #[test]
    fn round_trip_legacy_binary_v1_still_works() {
        let doc = InMemoryDocument::new_markdown("V1 Legacy", "# Legacy binary container");
        let encrypted = encrypt_document_with_format(
            &doc,
            "pass-v1",
            KdfParams::fast_for_test(),
            ContainerFormat::BinaryV1,
        )
        .unwrap();
        assert_eq!(&encrypted[0..8], MAGIC);

        let decrypted = decrypt_document(&encrypted, "pass-v1").unwrap();
        assert_eq!(decrypted.title, doc.title);
        assert_eq!(decrypted.content, doc.content);
    }

    #[test]
    fn wrong_password_is_rejected() {
        let doc = InMemoryDocument::new_markdown("Secret", "# Top Secret");
        let encrypted = encrypt_document(&doc, "pass1", KdfParams::fast_for_test()).unwrap();
        let err = decrypt_document(&encrypted, "pass2").unwrap_err();
        assert!(matches!(err, InkVeilError::DecryptionFailed));
    }

    #[test]
    fn tampered_header_or_ciphertext_is_rejected() {
        let doc = InMemoryDocument::new_markdown("Secret", "# Integrity Test");
        let encrypted = encrypt_document_with_format(
            &doc,
            "secret123",
            KdfParams::fast_for_test(),
            ContainerFormat::BinaryV1,
        )
        .unwrap();

        let mut tampered_ct = encrypted.clone();
        let last = tampered_ct.len() - 1;
        tampered_ct[last] ^= 0x01;
        assert!(matches!(
            decrypt_document(&tampered_ct, "secret123").unwrap_err(),
            InkVeilError::DecryptionFailed
        ));

        let mut tampered_hdr = encrypted.clone();
        tampered_hdr[40] ^= 0xFF;
        assert!(matches!(
            decrypt_document(&tampered_hdr, "secret123").unwrap_err(),
            InkVeilError::DecryptionFailed
        ));

        // Also test tampering a single word inside a v2 low-entropy container.
        let enc_v2 = encrypt_document(&doc, "secret123", KdfParams::fast_for_test()).unwrap();
        let mut words: Vec<String> = std::str::from_utf8(&enc_v2)
            .unwrap()
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        let last_idx = words.len() - 1;
        words[last_idx] = if words[last_idx].starts_with("the") {
            "and.".to_string()
        } else {
            "the.".to_string()
        };
        let tampered_v2 = words.join(" ").into_bytes();
        assert!(matches!(
            decrypt_document(&tampered_v2, "secret123").unwrap_err(),
            InkVeilError::DecryptionFailed
        ));
    }

    #[test]
    fn unique_ciphertext_and_prefix_for_same_plaintext_and_password() {
        let doc = InMemoryDocument::new_markdown("Same", "Same content");
        let c1 = encrypt_document(&doc, "pw", KdfParams::fast_for_test()).unwrap();
        let c2 = encrypt_document(&doc, "pw", KdfParams::fast_for_test()).unwrap();
        // Random salt + masked metadata + random nonce guarantees unique output & prefix every time.
        assert_ne!(c1, c2);
        assert_ne!(&c1[..20], &c2[..20]);
    }

    #[test]
    fn wipe_clears_memory_content() {
        let mut doc = InMemoryDocument::new_markdown("Title", "Sensitive content");
        doc.wipe();
        assert!(doc.title.is_empty());
        assert!(doc.content.is_empty());
    }

    #[test]
    fn session_key_reencrypts_with_fresh_nonce_without_passphrase() {
        let doc1 = InMemoryDocument::new_markdown("Draft", "# V1");
        let encrypted_v1 = encrypt_document(&doc1, "my-pass", KdfParams::fast_for_test()).unwrap();

        let (mut decrypted, session_key) =
            decrypt_document_with_session(&encrypted_v1, "my-pass").unwrap();
        assert_eq!(decrypted.content, "# V1");
        assert_eq!(session_key.format(), ContainerFormat::LowEntropyV2);

        decrypted.content = "# V2 updated in RAM".to_string();
        let encrypted_v2 = encrypt_document_with_session(&decrypted, &session_key).unwrap();
        let encrypted_v2_again = encrypt_document_with_session(&decrypted, &session_key).unwrap();

        assert_ne!(encrypted_v2, encrypted_v2_again);
        let hdr_v1 = ContainerHeader::parse(&encrypted_v1).unwrap();
        let hdr_v2 = ContainerHeader::parse(&encrypted_v2).unwrap();
        assert_eq!(hdr_v1.salt, hdr_v2.salt);
        assert_ne!(hdr_v1.nonce, hdr_v2.nonce);

        let reloaded = decrypt_document(&encrypted_v2, "my-pass").unwrap();
        assert_eq!(reloaded.content, "# V2 updated in RAM");
    }

    #[test]
    fn locked_secret_wipes_and_hardens_process() {
        let report = harden_process();
        #[cfg(target_os = "linux")]
        assert!(report.core_dump_disabled);

        let mut raw = [0xAAu8; 32];
        let mut locked = LockedSecret::from_bytes_zeroizing(&mut raw);
        assert_eq!(raw, [0u8; 32]);
        assert_eq!(locked.as_bytes(), &[0xAAu8; 32]);
        locked.wipe();
        assert_eq!(locked.as_bytes(), &[0u8; 32]);

        let mut locked_text = LockedUtf8::from_string("机密正文测试".to_string());
        assert_eq!(locked_text.as_str(), "机密正文测试");
        locked_text.wipe();
        assert!(locked_text.as_str().bytes().all(|b| b == 0));
    }
}
