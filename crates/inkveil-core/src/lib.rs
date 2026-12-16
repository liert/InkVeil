pub mod crypto;
pub mod document;
pub mod error;
pub mod format;
pub mod low_entropy;
pub mod memlock;
pub mod vault;
pub mod wordlists;

pub use crypto::{
    SessionKey, decrypt_document, decrypt_document_with_session, encrypt_document,
    encrypt_document_with_format, encrypt_document_with_options, encrypt_document_with_session,
    encrypt_markdown_file, encrypt_markdown_file_with_format, encrypt_markdown_file_with_options,
    inspect_file, open_encrypted_file, open_encrypted_file_with_session, rekey_and_save_file,
    rekey_and_save_file_with_format, rekey_and_save_file_with_options, save_encrypted_file,
    save_encrypted_file_with_session,
};
pub use document::{DocType, InMemoryDocument};
pub use error::{InkVeilError, Result};
pub use format::{
    ContainerFormat, ContainerHeader, FILE_EXTENSION, FORMAT_VERSION, FORMAT_VERSION_V1,
    FORMAT_VERSION_V2, FileInspection, KdfParams, MAGIC,
};
pub use low_entropy::{
    VAULT_DISK_PAGE_LEN, VAULT_RAW_PAGE_LEN, decode_fixed_page_with_lang,
    decode_low_entropy_with_lang, encode_fixed_page_lang, encode_low_entropy_lang, shannon_entropy,
};
pub use memlock::{
    LockedSecret, LockedUtf8, ProcessHardeningReport, harden_process, with_desktop_portal_access,
};
pub use vault::{
    IncrementalSaveReport, PagedVault, VAULT_FORMAT_VERSION, VaultDocEntry, VaultIndex,
    VaultInspection, normalize_folder_path,
};
pub use wordlists::EncodingLanguage;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn all_language_wordlists_have_256_unique_valid_entries() {
        for lang in EncodingLanguage::ALL {
            let words = lang.words();
            let set: HashSet<&str> = words.iter().copied().collect();
            assert_eq!(
                set.len(),
                256,
                "wordlist for {} must have 256 unique entries",
                lang.code()
            );
            for w in words {
                assert!(!w.is_empty());
                if lang.is_single_char_script() {
                    assert_eq!(w.chars().count(), 1, "expected 1 char for {}", lang.code());
                    assert_eq!(w.len(), 3, "expected 3 UTF-8 bytes for {}", lang.code());
                } else {
                    assert!(
                        (2..=4).contains(&w.len()),
                        "word '{w}' in {} must be 2..=4 ASCII bytes",
                        lang.code()
                    );
                    assert!(
                        w.bytes().all(|b| b.is_ascii_lowercase()),
                        "word '{w}' in {} must be lowercase ASCII",
                        lang.code()
                    );
                }
            }
        }
    }

    #[test]
    fn round_trip_v2_all_languages_and_auto_detect() {
        let doc = InMemoryDocument::new_markdown(
            "多语言编码测试",
            "# Multi-Language Low-Entropy Test\n\n".repeat(12) + "机密正文仅在内存中解密。\n",
        );
        for lang in EncodingLanguage::ALL {
            let encrypted = encrypt_document_with_options(
                &doc,
                "multi-lang-pass",
                KdfParams::fast_for_test(),
                ContainerFormat::LowEntropyV2,
                lang,
            )
            .unwrap();

            let text = std::str::from_utf8(&encrypted).expect("v2 output must be valid UTF-8");
            assert!(!text.contains("INKVEIL"));
            assert!(!text.contains("多语言编码测试"));
            assert!(!text.contains("机密正文仅在内存中解密"));

            let header = ContainerHeader::parse(&encrypted).unwrap();
            assert_eq!(header.format, ContainerFormat::LowEntropyV2);
            assert_eq!(
                header.language,
                Some(lang),
                "auto-detect failed for {}",
                lang.code()
            );

            let (decrypted, session_key) =
                decrypt_document_with_session(&encrypted, "multi-lang-pass").unwrap();
            assert_eq!(session_key.language(), lang);
            assert_eq!(decrypted.title, doc.title);
            assert_eq!(decrypted.content, doc.content);
        }
    }

    #[test]
    fn fixed_page_codec_all_languages_exact_slot_and_auto_detect() {
        for lang in EncodingLanguage::ALL {
            for seed in 0u8..4 {
                let mut raw = [0u8; VAULT_RAW_PAGE_LEN];
                for (i, b) in raw.iter_mut().enumerate() {
                    *b = ((i as u32 * 53 + u32::from(seed) * 97) & 0xFF) as u8;
                }
                let encoded = encode_fixed_page_lang(&raw, lang).unwrap();
                assert_eq!(encoded.len(), VAULT_DISK_PAGE_LEN);
                assert!(std::str::from_utf8(&encoded).is_ok());

                let (decoded, detected) = decode_fixed_page_with_lang(&encoded).unwrap();
                assert_eq!(
                    detected,
                    lang,
                    "fixed page language detect failed for {}",
                    lang.code()
                );
                assert_eq!(decoded, raw);
            }
        }
    }

    #[test]
    fn paged_vault_multilanguage_round_trip_and_rekey_language_switch() {
        let tmp_dir =
            std::env::temp_dir().join(format!("inkveil_vault_lang_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let vault_path = tmp_dir.join("notes_zh.txt");

        let mut vault = PagedVault::create_with_language(
            &vault_path,
            "中文编码知识库",
            "pass-zh",
            KdfParams::fast_for_test(),
            EncodingLanguage::Chinese,
        )
        .unwrap();
        assert_eq!(vault.language(), EncodingLanguage::Chinese);

        let doc = InMemoryDocument::new_markdown("秘密计划", "# 中文编码库测试\n\n正文内容。");
        let (doc_id, _) = vault.create_document("归档", &doc).unwrap();
        drop(vault);

        let info = PagedVault::inspect(&vault_path).unwrap();
        assert_eq!(info.language, EncodingLanguage::Chinese);

        let mut reopened = PagedVault::open(&vault_path, "pass-zh").unwrap();
        assert_eq!(reopened.language(), EncodingLanguage::Chinese);
        assert_eq!(reopened.read_document(doc_id).unwrap().content, doc.content);

        // Rotate password and switch Vault encoding dictionary to Japanese.
        reopened
            .change_password_with_language(
                "pass-ja",
                KdfParams::fast_for_test(),
                EncodingLanguage::Japanese,
            )
            .unwrap();
        assert_eq!(reopened.language(), EncodingLanguage::Japanese);
        drop(reopened);

        let info_ja = PagedVault::inspect(&vault_path).unwrap();
        assert_eq!(info_ja.language, EncodingLanguage::Japanese);
        let reopened_ja = PagedVault::open(&vault_path, "pass-ja").unwrap();
        assert_eq!(reopened_ja.language(), EncodingLanguage::Japanese);
        assert_eq!(
            reopened_ja.read_document(doc_id).unwrap().content,
            doc.content
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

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
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        assert!(report.core_dump_disabled);
        let _ = report;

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

    #[test]
    fn fixed_page_low_entropy_codec_exact_slot_and_low_entropy() {
        for seed in 0u8..8 {
            let mut raw = [0u8; VAULT_RAW_PAGE_LEN];
            for (i, b) in raw.iter_mut().enumerate() {
                *b = ((i as u32 * 37 + u32::from(seed) * 101) & 0xFF) as u8;
            }
            let encoded = low_entropy::encode_fixed_page(&raw).unwrap();
            assert_eq!(encoded.len(), VAULT_DISK_PAGE_LEN);
            assert!(encoded.is_ascii());
            let ent = shannon_entropy(&encoded);
            assert!(ent < 4.5, "expected fixed page entropy < 4.5, got {ent:.4}");
            let decoded = low_entropy::decode_fixed_page(&encoded).unwrap();
            assert_eq!(decoded, raw);
        }
    }

    #[test]
    fn paged_vault_cow_incremental_write_multipage_and_recovery() {
        use std::io::{Read, Seek, SeekFrom, Write};

        let tmp_dir =
            std::env::temp_dir().join(format!("inkveil_vault_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let vault_path = tmp_dir.join("notes.txt");

        // 1. Create Vault & add folders + multi-page doc A + small doc B.
        let mut vault = PagedVault::create(
            &vault_path,
            "我的机密知识库",
            "vault-pass-1",
            KdfParams::fast_for_test(),
        )
        .unwrap();
        vault.create_folder("工作/架构").unwrap();

        let long_content = "# 超长设计文档\n\n".to_string()
            + &"这是一段跨越多个加密数据页的机密 Markdown 内容。".repeat(300);
        let doc_a = InMemoryDocument::new_markdown("核心架构.md", long_content.clone());
        let (id_a, rep_a) = vault.create_document("工作/架构", &doc_a).unwrap();
        assert!(
            rep_a.doc_pages_written >= 4,
            "long doc should span multiple pages"
        );

        let doc_b = InMemoryDocument::new_markdown("日常笔记.md", "# 初始版本");
        let (id_b, _) = vault.create_document("", &doc_b).unwrap();

        // Snapshot raw disk bytes of Doc A's pages BEFORE editing Doc B.
        let doc_a_pages = vault.get_doc_entry(id_a).unwrap().pages.clone();
        let read_raw_disk_pages = |pages: &[u32]| -> Vec<Vec<u8>> {
            let mut f = std::fs::File::open(&vault_path).unwrap();
            pages
                .iter()
                .map(|&pid| {
                    let mut buf = vec![0u8; VAULT_DISK_PAGE_LEN];
                    f.seek(SeekFrom::Start(u64::from(pid) * VAULT_DISK_PAGE_LEN as u64))
                        .unwrap();
                    f.read_exact(&mut buf).unwrap();
                    buf
                })
                .collect()
        };
        let doc_a_disk_before = read_raw_disk_pages(&doc_a_pages);

        // 2. Update ONLY Doc B; verify Doc A's pages on disk are 100% untouched byte-for-byte!
        let doc_b_v2 = InMemoryDocument::new_markdown("日常笔记.md", "# 修改后的版本 V2");
        let rep_b = vault.update_document(id_b, &doc_b_v2, None).unwrap();
        assert_eq!(rep_b.doc_pages_written, 1);

        let doc_a_disk_after = read_raw_disk_pages(&doc_a_pages);
        assert_eq!(
            doc_a_disk_before, doc_a_disk_after,
            "updating Doc B must NOT touch Doc A's pages on disk"
        );

        // Verify entire file is pure ASCII low-entropy text with zero plaintext/title leakage.
        let inspection = PagedVault::inspect(&vault_path).unwrap();
        assert!(inspection.shannon_entropy < 4.5);
        let full_disk = std::fs::read_to_string(&vault_path).unwrap();
        assert!(!full_disk.contains("INKVEIL"));
        assert!(!full_disk.contains("核心架构"));
        assert!(!full_disk.contains("我的机密知识库"));

        // 3. Reopen from disk and verify both documents and folders.
        drop(vault);
        let mut reopened = PagedVault::open(&vault_path, "vault-pass-1").unwrap();
        assert_eq!(reopened.name(), "我的机密知识库");
        assert_eq!(reopened.docs().len(), 2);
        assert_eq!(reopened.read_document(id_a).unwrap().content, long_content);
        assert_eq!(
            reopened.read_document(id_b).unwrap().content,
            "# 修改后的版本 V2"
        );

        // 4. Delete Doc A and verify its pages return to free_pages & get reused on next create.
        let total_before_del = reopened.total_pages();
        reopened.delete_document(id_a).unwrap();
        assert!(reopened.free_page_count() >= doc_a_pages.len());

        let doc_c = InMemoryDocument::new_markdown("复用页测试", "# Reused");
        let (id_c, _) = reopened.create_document("", &doc_c).unwrap();
        assert_eq!(
            reopened.total_pages(),
            total_before_del,
            "freed pages should be reused without growing file"
        );

        // 5. Simulate power-loss corruption of the active root slot -> fallback to standby root slot!
        let doc_c_v2 = InMemoryDocument::new_markdown("复用页测试", "# Power-loss test");
        reopened.update_document(id_c, &doc_c_v2, None).unwrap();
        drop(reopened);

        // Corrupt Page 0 (Root Slot A) completely with spaces; Vault must still open via Root Slot B!
        {
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&vault_path)
                .unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&vec![b' '; VAULT_DISK_PAGE_LEN]).unwrap();
            f.sync_all().unwrap();
        }
        let mut recovered = PagedVault::open(&vault_path, "vault-pass-1").unwrap();
        assert!(!recovered.docs().is_empty());

        // 6. Change Vault master password and verify old password rejected & new password works.
        recovered
            .change_password("vault-pass-new", KdfParams::fast_for_test())
            .unwrap();
        drop(recovered);

        assert!(PagedVault::open(&vault_path, "vault-pass-1").is_err());
        let reopened_new = PagedVault::open(&vault_path, "vault-pass-new").unwrap();
        assert_eq!(
            reopened_new.read_document(id_b).unwrap().content,
            "# 修改后的版本 V2"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
