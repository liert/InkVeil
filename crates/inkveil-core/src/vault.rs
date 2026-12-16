use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use blake2::{Blake2b512, Digest};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::KEY_LEN;
use crate::document::{DocType, InMemoryDocument};
use crate::error::{InkVeilError, Result};
use crate::format::{KdfParams, NONCE_LEN, SALT_LEN, TAG_LEN};
use crate::low_entropy::{
    VAULT_DISK_PAGE_LEN, VAULT_RAW_PAGE_LEN, decode_fixed_page, decode_fixed_page_with_lang,
    derive_header_mask_with_domain, encode_fixed_page_lang, shannon_entropy,
};
use crate::memlock::LockedSecret;
use crate::wordlists::EncodingLanguage;

/// Container format version for v3 paged single-file low-entropy Vaults.
pub const VAULT_FORMAT_VERSION: u8 = 3;

const VAULT_HEADER_MASK_DOMAIN: &[u8] = b"inkveil-v3-vault-mask";
const ROOT_HDR_LEN: usize = SALT_LEN + 13 + NONCE_LEN; // 53 bytes
const ROOT_PLAINTEXT_LEN: usize = VAULT_RAW_PAGE_LEN - ROOT_HDR_LEN - TAG_LEN; // 4027 bytes
const DATA_PLAINTEXT_LEN: usize = VAULT_RAW_PAGE_LEN - NONCE_LEN - TAG_LEN; // 4056 bytes
const FIRST_CHUNK_PAYLOAD_CAP: usize = DATA_PLAINTEXT_LEN - 4; // 4052 bytes (4-byte total length prefix)

/// Metadata stored inside the encrypted root slot (Page 0 or Page 1).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RootMeta {
    generation: u64,
    total_pages: u32,
    index_pages: Vec<u32>,
    index_generation: u64,
    vault_name: String,
}

impl RootMeta {
    fn wipe(&mut self) {
        self.vault_name.zeroize();
        self.index_pages.clear();
    }
}

/// Entry describing one encrypted document stored inside a paged Vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultDocEntry {
    pub id: u64,
    /// Virtual folder path (e.g. `""` for root, `"工作/设计"` for nested folders).
    pub folder: String,
    /// True document title (strictly encrypted inside the Vault index, never on disk).
    pub title: String,
    pub doc_type: DocType,
    /// Ordered list of page IDs belonging to this document (grows arbitrarily).
    pub pages: Vec<u32>,
    /// Monotonic per-document generation bound into each data page's AEAD AAD.
    pub doc_generation: u64,
    /// Approximate plaintext byte length for UI display.
    pub content_bytes: u64,
}

impl VaultDocEntry {
    fn wipe(&mut self) {
        self.folder.zeroize();
        self.title.zeroize();
        self.pages.clear();
    }
}

/// Full in-memory Vault index (stored encrypted across `index_pages`, zeroized on lock/drop).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultIndex {
    pub next_doc_id: u64,
    pub folders: Vec<String>,
    pub docs: Vec<VaultDocEntry>,
    pub free_pages: Vec<u32>,
}

impl VaultIndex {
    fn new_empty() -> Self {
        Self {
            next_doc_id: 1,
            folders: Vec::new(),
            docs: Vec::new(),
            free_pages: Vec::new(),
        }
    }

    fn wipe(&mut self) {
        for f in &mut self.folders {
            f.zeroize();
        }
        self.folders.clear();
        for d in &mut self.docs {
            d.wipe();
        }
        self.docs.clear();
        self.free_pages.clear();
    }
}

/// Public unencrypted inspection summary of a v3 paged single-file Vault.
#[derive(Debug, Clone)]
pub struct VaultInspection {
    pub version: u8,
    pub language: EncodingLanguage,
    pub kdf: KdfParams,
    pub total_disk_pages: u64,
    pub file_size: u64,
    pub shannon_entropy: f64,
}

/// Summary returned after an incremental CoW write operation.
#[derive(Debug, Clone, Copy)]
pub struct IncrementalSaveReport {
    pub doc_pages_written: usize,
    pub index_pages_written: usize,
    pub total_pages_written: usize,
    pub total_vault_pages: u32,
}

/// Open in-memory handle to a v3 single-file paged low-entropy CoW Vault.
///
/// Security & performance properties:
/// - Single file on disk; all real filenames, folder hierarchy, and document contents are encrypted.
/// - Every page is a fixed 24 KiB low-entropy ASCII word slot (~4.20 bits/byte, zero magic header).
/// - Modifying a document uses Copy-on-Write (`seek` + localized page writes + alternating Root Slot A/B)
///   so only the modified document's pages, index page(s), and 1 root slot are written (~3 pages total).
/// - Master key lives strictly in `LockedSecret<32>` (`mlock` / `VirtualLock`); zeroized on wipe/drop.
pub struct PagedVault {
    path: PathBuf,
    master_key: LockedSecret<KEY_LEN>,
    salt: [u8; SALT_LEN],
    kdf: KdfParams,
    language: EncodingLanguage,
    active_slot: u8,
    root: RootMeta,
    index: VaultIndex,
}

impl PagedVault {
    /// Create a brand-new single-file paged low-entropy Vault on disk using the default English wordlist.
    pub fn create(
        path: impl AsRef<Path>,
        vault_name: impl Into<String>,
        password: &str,
        kdf: KdfParams,
    ) -> Result<Self> {
        Self::create_with_language(path, vault_name, password, kdf, EncodingLanguage::default())
    }

    /// Create a brand-new single-file paged low-entropy Vault on disk with an explicit encoding language.
    pub fn create_with_language(
        path: impl AsRef<Path>,
        vault_name: impl Into<String>,
        password: &str,
        kdf: KdfParams,
        language: EncodingLanguage,
    ) -> Result<Self> {
        if password.is_empty() {
            return Err(InkVeilError::EmptyPassword);
        }
        kdf.validate()?;

        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut salt = [0u8; SALT_LEN];
        fill_random(&mut salt)?;
        let master_key = derive_master_key(password.as_bytes(), &salt, kdf)?;

        let index = VaultIndex::new_empty();
        let mut root = RootMeta {
            generation: 1,
            total_pages: 3, // Page 0 (Slot A), Page 1 (Slot B), Page 2 (initial index page)
            index_pages: vec![2],
            index_generation: 1,
            vault_name: vault_name.into(),
        };

        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)?;

        // Write initial encrypted index page at Page 2.
        write_index_pages(
            &mut file,
            &master_key,
            &salt,
            &index,
            &root.index_pages,
            root.index_generation,
            language,
        )?;

        // Write Root Slot A (Page 0) with generation 1 and initialize Slot B (Page 1) with generation 0.
        write_root_slot(&mut file, 0, &master_key, &salt, kdf, &root, language)?;
        let mut standby_root = root.clone();
        standby_root.generation = 0;
        write_root_slot(
            &mut file,
            1,
            &master_key,
            &salt,
            kdf,
            &standby_root,
            language,
        )?;
        standby_root.wipe();

        file.sync_all()?;

        // Ensure root name is clean.
        if root.vault_name.trim().is_empty() {
            root.vault_name = "未命名加密库".to_string();
        }

        Ok(Self {
            path,
            master_key,
            salt,
            kdf,
            language,
            active_slot: 0,
            root,
            index,
        })
    }

    /// Open and authenticate an existing v3 paged single-file Vault purely in memory.
    /// Reads only Root Slots (Pages 0 & 1) and Index Pages; document contents are NOT decrypted
    /// until explicitly requested via [`Self::read_document`].
    pub fn open(path: impl AsRef<Path>, password: &str) -> Result<Self> {
        if password.is_empty() {
            return Err(InkVeilError::EmptyPassword);
        }
        let path = path.as_ref().to_path_buf();
        let mut file = File::open(&path)?;
        let file_len = file.metadata()?.len();
        if file_len < (2 * VAULT_DISK_PAGE_LEN) as u64 {
            return Err(InkVeilError::CorruptedContainer);
        }

        // Read both root slots (Page 0 and Page 1) and choose the valid slot with highest generation.
        let mut slot0_disk = vec![0u8; VAULT_DISK_PAGE_LEN];
        let mut slot1_disk = vec![0u8; VAULT_DISK_PAGE_LEN];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut slot0_disk)?;
        file.read_exact(&mut slot1_disk)?;

        let slot0_dec = decode_fixed_page_with_lang(&slot0_disk);
        let slot1_dec = decode_fixed_page_with_lang(&slot1_disk);

        // Parse salt, KDF & detected encoding language from whichever slot has a valid v3 header first.
        let (salt, kdf, language) = slot0_dec
            .as_ref()
            .ok()
            .and_then(|(r, lang)| parse_root_header(r).ok().map(|(s, k)| (s, k, *lang)))
            .or_else(|| {
                slot1_dec
                    .as_ref()
                    .ok()
                    .and_then(|(r, lang)| parse_root_header(r).ok().map(|(s, k)| (s, k, *lang)))
            })
            .ok_or(InkVeilError::InvalidMagic)?;

        let master_key = derive_master_key(password.as_bytes(), &salt, kdf)?;

        let decoded0 = slot0_dec
            .ok()
            .and_then(|(r, _)| decrypt_root_slot(&r, 0, &master_key).ok());
        let decoded1 = slot1_dec
            .ok()
            .and_then(|(r, _)| decrypt_root_slot(&r, 1, &master_key).ok());

        let (active_slot, root) = match (decoded0, decoded1) {
            (Some(r0), Some(r1)) => {
                if r1.generation > r0.generation {
                    (1u8, r1)
                } else {
                    (0u8, r0)
                }
            }
            (Some(r0), None) => (0u8, r0),
            (None, Some(r1)) => (1u8, r1),
            (None, None) => return Err(InkVeilError::DecryptionFailed),
        };

        let index = read_index_pages(
            &mut file,
            &master_key,
            &salt,
            &root.index_pages,
            root.index_generation,
        )?;

        Ok(Self {
            path,
            master_key,
            salt,
            kdf,
            language,
            active_slot,
            root,
            index,
        })
    }

    /// Inspect whether a file on disk is a valid v3 paged low-entropy Vault without decrypting it.
    pub fn inspect(path: impl AsRef<Path>) -> Result<VaultInspection> {
        let path = path.as_ref();
        let meta = fs::metadata(path)?;
        let file_size = meta.len();
        if file_size < (2 * VAULT_DISK_PAGE_LEN) as u64
            || !file_size.is_multiple_of(VAULT_DISK_PAGE_LEN as u64)
        {
            return Err(InkVeilError::InvalidMagic);
        }

        let mut file = File::open(path)?;
        let mut slot0_disk = vec![0u8; VAULT_DISK_PAGE_LEN];
        let mut slot1_disk = vec![0u8; VAULT_DISK_PAGE_LEN];
        file.read_exact(&mut slot0_disk)?;
        file.read_exact(&mut slot1_disk)?;

        let (_salt, kdf, language) = decode_fixed_page_with_lang(&slot0_disk)
            .ok()
            .and_then(|(r, lang)| parse_root_header(&r).ok().map(|(s, k)| (s, k, lang)))
            .or_else(|| {
                decode_fixed_page_with_lang(&slot1_disk)
                    .ok()
                    .and_then(|(r, lang)| parse_root_header(&r).ok().map(|(s, k)| (s, k, lang)))
            })
            .ok_or(InkVeilError::InvalidMagic)?;

        // Measure Shannon entropy across up to the first 128 KiB (fast even for huge vaults).
        let sample_len = (file_size as usize).min(128 * 1024);
        let mut sample = vec![0u8; sample_len];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut sample)?;
        let entropy = shannon_entropy(&sample);

        Ok(VaultInspection {
            version: VAULT_FORMAT_VERSION,
            language,
            kdf,
            total_disk_pages: file_size / (VAULT_DISK_PAGE_LEN as u64),
            file_size,
            shannon_entropy: entropy,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn name(&self) -> &str {
        &self.root.vault_name
    }

    pub fn language(&self) -> EncodingLanguage {
        self.language
    }

    pub fn is_memory_locked(&self) -> bool {
        self.master_key.is_locked()
    }

    pub fn total_pages(&self) -> u32 {
        self.root.total_pages
    }

    pub fn free_page_count(&self) -> usize {
        self.index.free_pages.len()
    }

    pub fn folders(&self) -> &[String] {
        &self.index.folders
    }

    pub fn docs(&self) -> &[VaultDocEntry] {
        &self.index.docs
    }

    pub fn get_doc_entry(&self, doc_id: u64) -> Option<&VaultDocEntry> {
        self.index.docs.iter().find(|d| d.id == doc_id)
    }

    /// Decrypt and read a single document's contents on demand strictly in memory.
    pub fn read_document(&self, doc_id: u64) -> Result<InMemoryDocument> {
        let entry = self
            .get_doc_entry(doc_id)
            .ok_or(InkVeilError::CorruptedContainer)?;
        let mut file = File::open(&self.path)?;
        let doc_key = derive_doc_key(&self.master_key, doc_id);
        let payload = read_page_chain(
            &mut file,
            &doc_key,
            &self.salt,
            b"DOC",
            doc_id,
            &entry.pages,
            entry.doc_generation,
        )?;
        let doc: InMemoryDocument = serde_json::from_slice(payload.as_slice())
            .map_err(|e| InkVeilError::PayloadSerialization(e.to_string()))?;
        Ok(doc)
    }

    /// Create a new virtual folder inside the encrypted index (only writes index + 1 root slot).
    pub fn create_folder(&mut self, folder_path: impl AsRef<str>) -> Result<IncrementalSaveReport> {
        let normalized = normalize_folder_path(folder_path.as_ref());
        if normalized.is_empty() {
            return Ok(IncrementalSaveReport {
                doc_pages_written: 0,
                index_pages_written: 0,
                total_pages_written: 0,
                total_vault_pages: self.root.total_pages,
            });
        }
        if !self.index.folders.contains(&normalized) {
            self.index.folders.push(normalized);
            self.index.folders.sort();
        }
        self.commit_index_only()
    }

    /// Add a new Markdown document into the Vault using CoW localized page writes.
    pub fn create_document(
        &mut self,
        folder: impl AsRef<str>,
        doc: &InMemoryDocument,
    ) -> Result<(u64, IncrementalSaveReport)> {
        let doc_id = self.index.next_doc_id;
        let report = self.create_document_with_id(doc_id, folder, doc)?;
        Ok((doc_id, report))
    }

    fn create_document_with_id(
        &mut self,
        doc_id: u64,
        folder: impl AsRef<str>,
        doc: &InMemoryDocument,
    ) -> Result<IncrementalSaveReport> {
        let folder_norm = normalize_folder_path(folder.as_ref());
        if !folder_norm.is_empty() && !self.index.folders.contains(&folder_norm) {
            self.index.folders.push(folder_norm.clone());
            self.index.folders.sort();
        }

        let doc_generation = 1u64;

        let payload = Zeroizing::new(
            serde_json::to_vec(doc)
                .map_err(|e| InkVeilError::PayloadSerialization(e.to_string()))?,
        );
        let needed_pages = pages_needed_for_payload(payload.len());

        let mut file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        let mut next_total_pages = self.root.total_pages;
        let mut next_free = self.index.free_pages.clone();
        let doc_pages = allocate_pages(&mut next_free, &mut next_total_pages, needed_pages);

        let doc_key = derive_doc_key(&self.master_key, doc_id);
        write_page_chain(
            &mut file,
            &doc_key,
            &self.salt,
            b"DOC",
            doc_id,
            &doc_pages,
            doc_generation,
            &payload,
            self.language,
        )?;

        let mut next_index = self.index.clone();
        next_index.next_doc_id = next_index.next_doc_id.max(doc_id + 1);
        next_index.free_pages = next_free;
        next_index.docs.push(VaultDocEntry {
            id: doc_id,
            folder: folder_norm,
            title: doc.title.clone(),
            doc_type: doc.doc_type.clone(),
            pages: doc_pages.clone(),
            doc_generation,
            content_bytes: doc.content.len() as u64,
        });

        self.commit_cow_transaction(&mut file, next_index, next_total_pages, doc_pages.len())
    }

    /// Update an existing document's content (and optional title/folder) via CoW localized writes.
    /// Only writes the modified document's pages + index page(s) + 1 alternating Root Slot!
    pub fn update_document(
        &mut self,
        doc_id: u64,
        doc: &InMemoryDocument,
        new_folder: Option<&str>,
    ) -> Result<IncrementalSaveReport> {
        let entry_idx = self
            .index
            .docs
            .iter()
            .position(|d| d.id == doc_id)
            .ok_or(InkVeilError::CorruptedContainer)?;

        let old_pages = self.index.docs[entry_idx].pages.clone();
        let next_doc_gen = self.index.docs[entry_idx].doc_generation + 1;

        let payload = Zeroizing::new(
            serde_json::to_vec(doc)
                .map_err(|e| InkVeilError::PayloadSerialization(e.to_string()))?,
        );
        let needed_pages = pages_needed_for_payload(payload.len());

        let mut file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        let mut next_total_pages = self.root.total_pages;
        let mut next_free = self.index.free_pages.clone();

        // CoW: allocate brand-new pages BEFORE retiring old_pages so crash never corrupts old data.
        let new_doc_pages = allocate_pages(&mut next_free, &mut next_total_pages, needed_pages);

        let doc_key = derive_doc_key(&self.master_key, doc_id);
        write_page_chain(
            &mut file,
            &doc_key,
            &self.salt,
            b"DOC",
            doc_id,
            &new_doc_pages,
            next_doc_gen,
            &payload,
            self.language,
        )?;

        // Old document pages become reusable in the NEXT generation's free pool.
        next_free.extend(old_pages);

        let mut next_index = self.index.clone();
        next_index.free_pages = next_free;
        if let Some(folder) = new_folder {
            let norm = normalize_folder_path(folder);
            if !norm.is_empty() && !next_index.folders.contains(&norm) {
                next_index.folders.push(norm.clone());
                next_index.folders.sort();
            }
            next_index.docs[entry_idx].folder = norm;
        }
        next_index.docs[entry_idx].title = doc.title.clone();
        next_index.docs[entry_idx].doc_type = doc.doc_type.clone();
        next_index.docs[entry_idx].pages = new_doc_pages.clone();
        next_index.docs[entry_idx].doc_generation = next_doc_gen;
        next_index.docs[entry_idx].content_bytes = doc.content.len() as u64;

        self.commit_cow_transaction(&mut file, next_index, next_total_pages, new_doc_pages.len())
    }

    /// Delete a document from the Vault and recycle its encrypted pages back into the free pool.
    pub fn delete_document(&mut self, doc_id: u64) -> Result<IncrementalSaveReport> {
        let entry_idx = self
            .index
            .docs
            .iter()
            .position(|d| d.id == doc_id)
            .ok_or(InkVeilError::CorruptedContainer)?;

        let mut file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        let mut next_index = self.index.clone();
        let removed = next_index.docs.remove(entry_idx);
        next_index.free_pages.extend(removed.pages);

        self.commit_cow_transaction(&mut file, next_index, self.root.total_pages, 0)
    }

    /// Rotate the Vault master passphrase (fresh Salt, fresh Nonces, re-encrypts all active documents
    /// atomically into a new temp file and replaces the Vault file on disk), preserving the encoding language.
    pub fn change_password(&mut self, new_password: &str, new_kdf: KdfParams) -> Result<()> {
        self.change_password_with_language(new_password, new_kdf, self.language)
    }

    /// Rotate the Vault master passphrase and optionally switch the low-entropy encoding language.
    pub fn change_password_with_language(
        &mut self,
        new_password: &str,
        new_kdf: KdfParams,
        language: EncodingLanguage,
    ) -> Result<()> {
        if new_password.is_empty() {
            return Err(InkVeilError::EmptyPassword);
        }
        new_kdf.validate()?;

        let tmp_path = {
            let mut os = self.path.as_os_str().to_os_string();
            os.push(".rekey.tmp");
            PathBuf::from(os)
        };

        let mut fresh = Self::create_with_language(
            &tmp_path,
            self.root.vault_name.clone(),
            new_password,
            new_kdf,
            language,
        )?;
        for folder in &self.index.folders {
            fresh.create_folder(folder)?;
        }
        for entry in &self.index.docs {
            let doc = self.read_document(entry.id)?;
            fresh.create_document_with_id(entry.id, &entry.folder, &doc)?;
        }
        fresh.index.next_doc_id = self.index.next_doc_id.max(fresh.index.next_doc_id);
        fresh.commit_index_only()?;

        // Replace target Vault file atomically with the freshly re-encrypted Vault.
        if let Err(err) = fs::rename(&tmp_path, &self.path) {
            #[cfg(windows)]
            {
                if self.path.exists() {
                    fs::remove_file(&self.path)?;
                    fs::rename(&tmp_path, &self.path)?;
                } else {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(InkVeilError::Io(err));
                }
            }
            #[cfg(not(windows))]
            {
                let _ = fs::remove_file(&tmp_path);
                return Err(InkVeilError::Io(err));
            }
        }

        // Swap live state cleanly so old master key and index are wiped on drop.
        fresh.path = self.path.clone();
        let mut old = std::mem::replace(self, fresh);
        old.wipe();
        Ok(())
    }

    fn commit_index_only(&mut self) -> Result<IncrementalSaveReport> {
        let mut file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        let next_index = self.index.clone();
        self.commit_cow_transaction(&mut file, next_index, self.root.total_pages, 0)
    }

    /// Persist a new index into CoW-allocated index pages, sync data & index pages,
    /// and atomically flip the alternating Root Slot (A <-> B).
    fn commit_cow_transaction(
        &mut self,
        file: &mut File,
        mut next_index: VaultIndex,
        mut next_total_pages: u32,
        doc_pages_written: usize,
    ) -> Result<IncrementalSaveReport> {
        let old_index_pages = self.root.index_pages.clone();
        let next_index_gen = self.root.index_generation + 1;

        // Estimate pages required for serialized index (iterate once if adding old_index_pages changes count).
        next_index
            .free_pages
            .extend(old_index_pages.iter().copied());
        let mut index_bytes = Zeroizing::new(
            serde_json::to_vec(&next_index)
                .map_err(|e| InkVeilError::PayloadSerialization(e.to_string()))?,
        );
        let needed_idx_pages = pages_needed_for_payload(index_bytes.len());

        // Allocate new index pages strictly NOT overlapping with `old_index_pages` (true CoW).
        let mut allocated_idx_pages = Vec::with_capacity(needed_idx_pages);
        let mut remaining_free = Vec::with_capacity(next_index.free_pages.len());
        for pid in next_index.free_pages.drain(..) {
            if allocated_idx_pages.len() < needed_idx_pages && !old_index_pages.contains(&pid) {
                allocated_idx_pages.push(pid);
            } else {
                remaining_free.push(pid);
            }
        }
        while allocated_idx_pages.len() < needed_idx_pages {
            allocated_idx_pages.push(next_total_pages);
            next_total_pages += 1;
        }
        next_index.free_pages = remaining_free;

        // Re-serialize final index after removing newly allocated index pages from free_pages.
        index_bytes = Zeroizing::new(
            serde_json::to_vec(&next_index)
                .map_err(|e| InkVeilError::PayloadSerialization(e.to_string()))?,
        );
        if pages_needed_for_payload(index_bytes.len()) > allocated_idx_pages.len() {
            allocated_idx_pages.push(next_total_pages);
            next_total_pages += 1;
        }

        // 1. Write new index pages.
        write_index_pages(
            file,
            &self.master_key,
            &self.salt,
            &next_index,
            &allocated_idx_pages,
            next_index_gen,
            self.language,
        )?;

        // 2. Sync all newly written data + index pages BEFORE flipping the root slot.
        file.sync_all()?;

        // 3. Flip to the alternate Root Slot (0 <-> 1) with incremented generation.
        let next_slot = 1 - self.active_slot;
        let next_root = RootMeta {
            generation: self.root.generation + 1,
            total_pages: next_total_pages,
            index_pages: allocated_idx_pages.clone(),
            index_generation: next_index_gen,
            vault_name: self.root.vault_name.clone(),
        };
        write_root_slot(
            file,
            next_slot,
            &self.master_key,
            &self.salt,
            self.kdf,
            &next_root,
            self.language,
        )?;
        file.sync_all()?;

        self.active_slot = next_slot;
        self.root = next_root;
        self.index = next_index;

        let index_pages_written = allocated_idx_pages.len();
        Ok(IncrementalSaveReport {
            doc_pages_written,
            index_pages_written,
            total_pages_written: doc_pages_written + index_pages_written + 1,
            total_vault_pages: self.root.total_pages,
        })
    }

    /// Immediately wipe master key, salt, vault name, and full index from RAM.
    pub fn wipe(&mut self) {
        self.master_key.wipe();
        self.salt.zeroize();
        self.root.wipe();
        self.index.wipe();
    }
}

impl Drop for PagedVault {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn fill_random(dest: &mut [u8]) -> Result<()> {
    getrandom::fill(dest).map_err(|e| InkVeilError::RandomGenerationFailed(e.to_string()))
}

fn derive_master_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
) -> Result<LockedSecret<KEY_LEN>> {
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(KEY_LEN))
        .map_err(|e| InkVeilError::InvalidKdfParams(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = LockedSecret::<KEY_LEN>::new_zeroed();
    argon2
        .hash_password_into(password, salt, key.as_bytes_mut())
        .map_err(|e| InkVeilError::KeyDerivationFailed(e.to_string()))?;
    Ok(key)
}

fn derive_subkey(
    master_key: &LockedSecret<KEY_LEN>,
    domain: &[u8],
    id: Option<u64>,
) -> Zeroizing<[u8; KEY_LEN]> {
    let mut hasher = Blake2b512::new();
    hasher.update(domain);
    hasher.update(master_key.as_bytes());
    if let Some(v) = id {
        hasher.update(v.to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut sub = Zeroizing::new([0u8; KEY_LEN]);
    sub.copy_from_slice(&digest[..KEY_LEN]);
    sub
}

fn derive_root_key(master_key: &LockedSecret<KEY_LEN>) -> Zeroizing<[u8; KEY_LEN]> {
    derive_subkey(master_key, b"inkveil-vault-root-v3", None)
}

fn derive_index_key(master_key: &LockedSecret<KEY_LEN>) -> Zeroizing<[u8; KEY_LEN]> {
    derive_subkey(master_key, b"inkveil-vault-index-v3", None)
}

fn derive_doc_key(master_key: &LockedSecret<KEY_LEN>, doc_id: u64) -> Zeroizing<[u8; KEY_LEN]> {
    derive_subkey(master_key, b"inkveil-vault-doc-v3", Some(doc_id))
}

fn parse_root_header(raw: &[u8; VAULT_RAW_PAGE_LEN]) -> Result<([u8; SALT_LEN], KdfParams)> {
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&raw[0..16]);

    let mask = derive_header_mask_with_domain(VAULT_HEADER_MASK_DOMAIN, &salt);
    let mut meta = [0u8; 13];
    for i in 0..13 {
        meta[i] = raw[16 + i] ^ mask[i];
    }

    let version = meta[0];
    if version != VAULT_FORMAT_VERSION {
        return Err(InkVeilError::InvalidMagic);
    }

    let kdf = KdfParams {
        m_cost_kib: u32::from_le_bytes(meta[1..5].try_into().unwrap()),
        t_cost: u32::from_le_bytes(meta[5..9].try_into().unwrap()),
        p_cost: u32::from_le_bytes(meta[9..13].try_into().unwrap()),
    };
    kdf.validate()?;
    Ok((salt, kdf))
}

fn write_root_slot(
    file: &mut File,
    slot_id: u8,
    master_key: &LockedSecret<KEY_LEN>,
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
    root: &RootMeta,
    language: EncodingLanguage,
) -> Result<()> {
    let mut meta = [0u8; 13];
    meta[0] = VAULT_FORMAT_VERSION;
    meta[1..5].copy_from_slice(&kdf.m_cost_kib.to_le_bytes());
    meta[5..9].copy_from_slice(&kdf.t_cost.to_le_bytes());
    meta[9..13].copy_from_slice(&kdf.p_cost.to_le_bytes());

    let mut nonce_bytes = [0u8; NONCE_LEN];
    fill_random(&mut nonce_bytes)?;

    let mut aad = Vec::with_capacity(ROOT_HDR_LEN + 1);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&meta);
    aad.extend_from_slice(&nonce_bytes);
    aad.push(slot_id);

    let json = Zeroizing::new(
        serde_json::to_vec(root).map_err(|e| InkVeilError::PayloadSerialization(e.to_string()))?,
    );
    if json.len() + 4 > ROOT_PLAINTEXT_LEN {
        return Err(InkVeilError::PayloadSerialization(
            "根页元数据超出单页上限".to_string(),
        ));
    }

    let mut pt = Zeroizing::new(vec![0u8; ROOT_PLAINTEXT_LEN]);
    pt[0..4].copy_from_slice(&(json.len() as u32).to_le_bytes());
    pt[4..4 + json.len()].copy_from_slice(&json);
    fill_random(&mut pt[4 + json.len()..])?;

    let root_key = derive_root_key(master_key);
    let cipher = XChaCha20Poly1305::new((&*root_key).into());
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: pt.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| InkVeilError::EncryptionFailed)?;

    let mask = derive_header_mask_with_domain(VAULT_HEADER_MASK_DOMAIN, salt);
    let mut raw = [0u8; VAULT_RAW_PAGE_LEN];
    raw[0..16].copy_from_slice(salt);
    for i in 0..13 {
        raw[16 + i] = meta[i] ^ mask[i];
    }
    raw[29..53].copy_from_slice(&nonce_bytes);
    raw[53..].copy_from_slice(&ct);

    write_disk_page(file, u32::from(slot_id), &raw, language)
}

fn decrypt_root_slot(
    raw: &[u8; VAULT_RAW_PAGE_LEN],
    slot_id: u8,
    master_key: &LockedSecret<KEY_LEN>,
) -> Result<RootMeta> {
    let (salt, kdf) = parse_root_header(raw)?;
    let mut meta = [0u8; 13];
    meta[0] = VAULT_FORMAT_VERSION;
    meta[1..5].copy_from_slice(&kdf.m_cost_kib.to_le_bytes());
    meta[5..9].copy_from_slice(&kdf.t_cost.to_le_bytes());
    meta[9..13].copy_from_slice(&kdf.p_cost.to_le_bytes());

    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&raw[29..53]);

    let mut aad = Vec::with_capacity(ROOT_HDR_LEN + 1);
    aad.extend_from_slice(&salt);
    aad.extend_from_slice(&meta);
    aad.extend_from_slice(&nonce_bytes);
    aad.push(slot_id);

    let root_key = derive_root_key(master_key);
    let cipher = XChaCha20Poly1305::new((&*root_key).into());
    let nonce = XNonce::from(nonce_bytes);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &raw[53..],
                    aad: &aad,
                },
            )
            .map_err(|_| InkVeilError::DecryptionFailed)?,
    );

    if pt.len() < 4 {
        return Err(InkVeilError::CorruptedContainer);
    }
    let len = u32::from_le_bytes(pt[0..4].try_into().unwrap()) as usize;
    if 4 + len > pt.len() {
        return Err(InkVeilError::CorruptedContainer);
    }
    let root: RootMeta = serde_json::from_slice(&pt[4..4 + len])
        .map_err(|e| InkVeilError::PayloadSerialization(e.to_string()))?;
    Ok(root)
}

fn write_index_pages(
    file: &mut File,
    master_key: &LockedSecret<KEY_LEN>,
    salt: &[u8; SALT_LEN],
    index: &VaultIndex,
    index_pages: &[u32],
    index_generation: u64,
    language: EncodingLanguage,
) -> Result<()> {
    let payload = Zeroizing::new(
        serde_json::to_vec(index).map_err(|e| InkVeilError::PayloadSerialization(e.to_string()))?,
    );
    let index_key = derive_index_key(master_key);
    write_page_chain(
        file,
        &index_key,
        salt,
        b"IDX",
        0,
        index_pages,
        index_generation,
        &payload,
        language,
    )
}

fn read_index_pages(
    file: &mut File,
    master_key: &LockedSecret<KEY_LEN>,
    salt: &[u8; SALT_LEN],
    index_pages: &[u32],
    index_generation: u64,
) -> Result<VaultIndex> {
    let index_key = derive_index_key(master_key);
    let payload = read_page_chain(
        file,
        &index_key,
        salt,
        b"IDX",
        0,
        index_pages,
        index_generation,
    )?;
    let index: VaultIndex = serde_json::from_slice(payload.as_slice())
        .map_err(|e| InkVeilError::PayloadSerialization(e.to_string()))?;
    Ok(index)
}

#[allow(clippy::too_many_arguments)]
fn write_page_chain(
    file: &mut File,
    key: &Zeroizing<[u8; KEY_LEN]>,
    salt: &[u8; SALT_LEN],
    kind: &[u8; 3],
    object_id: u64,
    pages: &[u32],
    generation: u64,
    payload: &[u8],
    language: EncodingLanguage,
) -> Result<()> {
    if pages.is_empty() {
        return Err(InkVeilError::CorruptedContainer);
    }
    let total_seqs = pages.len() as u32;
    let cipher = XChaCha20Poly1305::new((&**key).into());

    let mut offset = 0usize;
    for (seq_idx, &page_id) in pages.iter().enumerate() {
        let mut pt = Zeroizing::new(vec![0u8; DATA_PLAINTEXT_LEN]);
        if seq_idx == 0 {
            pt[0..4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            let take = payload.len().min(FIRST_CHUNK_PAYLOAD_CAP);
            pt[4..4 + take].copy_from_slice(&payload[..take]);
            fill_random(&mut pt[4 + take..])?;
            offset = take;
        } else {
            let remaining = payload.len().saturating_sub(offset);
            let take = remaining.min(DATA_PLAINTEXT_LEN);
            if take > 0 {
                pt[..take].copy_from_slice(&payload[offset..offset + take]);
                offset += take;
            }
            fill_random(&mut pt[take..])?;
        }

        let mut nonce_bytes = [0u8; NONCE_LEN];
        fill_random(&mut nonce_bytes)?;
        let aad = build_page_aad(
            kind,
            salt,
            page_id,
            object_id,
            seq_idx as u32,
            total_seqs,
            generation,
        );

        let ct = cipher
            .encrypt(
                &XNonce::from(nonce_bytes),
                Payload {
                    msg: pt.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| InkVeilError::EncryptionFailed)?;

        let mut raw = [0u8; VAULT_RAW_PAGE_LEN];
        raw[0..NONCE_LEN].copy_from_slice(&nonce_bytes);
        raw[NONCE_LEN..].copy_from_slice(&ct);

        write_disk_page(file, page_id, &raw, language)?;
    }

    Ok(())
}

fn read_page_chain(
    file: &mut File,
    key: &Zeroizing<[u8; KEY_LEN]>,
    salt: &[u8; SALT_LEN],
    kind: &[u8; 3],
    object_id: u64,
    pages: &[u32],
    generation: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    if pages.is_empty() {
        return Err(InkVeilError::CorruptedContainer);
    }
    let total_seqs = pages.len() as u32;
    let cipher = XChaCha20Poly1305::new((&**key).into());

    let mut assembled = Zeroizing::new(Vec::new());
    let mut expected_total_len = 0usize;

    for (seq_idx, &page_id) in pages.iter().enumerate() {
        let raw = read_disk_page(file, page_id)?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&raw[0..NONCE_LEN]);
        let aad = build_page_aad(
            kind,
            salt,
            page_id,
            object_id,
            seq_idx as u32,
            total_seqs,
            generation,
        );

        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    &XNonce::from(nonce_bytes),
                    Payload {
                        msg: &raw[NONCE_LEN..],
                        aad: &aad,
                    },
                )
                .map_err(|_| InkVeilError::DecryptionFailed)?,
        );

        if seq_idx == 0 {
            expected_total_len = u32::from_le_bytes(pt[0..4].try_into().unwrap()) as usize;
            let take = expected_total_len.min(FIRST_CHUNK_PAYLOAD_CAP);
            assembled.reserve(expected_total_len);
            assembled.extend_from_slice(&pt[4..4 + take]);
        } else {
            let need = expected_total_len.saturating_sub(assembled.len());
            let take = need.min(DATA_PLAINTEXT_LEN);
            assembled.extend_from_slice(&pt[..take]);
        }
    }

    if assembled.len() != expected_total_len {
        return Err(InkVeilError::CorruptedContainer);
    }
    Ok(assembled)
}

fn build_page_aad(
    kind: &[u8; 3],
    salt: &[u8; SALT_LEN],
    page_id: u32,
    object_id: u64,
    seq: u32,
    total_seqs: u32,
    generation: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(3 + SALT_LEN + 4 + 8 + 4 + 4 + 8);
    aad.extend_from_slice(kind);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&page_id.to_le_bytes());
    aad.extend_from_slice(&object_id.to_le_bytes());
    aad.extend_from_slice(&seq.to_le_bytes());
    aad.extend_from_slice(&total_seqs.to_le_bytes());
    aad.extend_from_slice(&generation.to_le_bytes());
    aad
}

fn write_disk_page(
    file: &mut File,
    page_id: u32,
    raw: &[u8; VAULT_RAW_PAGE_LEN],
    language: EncodingLanguage,
) -> Result<()> {
    let encoded = encode_fixed_page_lang(raw, language)?;
    let offset = u64::from(page_id) * (VAULT_DISK_PAGE_LEN as u64);
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&encoded)?;
    Ok(())
}

fn read_disk_page(file: &mut File, page_id: u32) -> Result<[u8; VAULT_RAW_PAGE_LEN]> {
    let offset = u64::from(page_id) * (VAULT_DISK_PAGE_LEN as u64);
    file.seek(SeekFrom::Start(offset))?;
    let mut disk = vec![0u8; VAULT_DISK_PAGE_LEN];
    file.read_exact(&mut disk)?;
    decode_fixed_page(&disk)
}

fn pages_needed_for_payload(payload_len: usize) -> usize {
    if payload_len <= FIRST_CHUNK_PAYLOAD_CAP {
        1
    } else {
        let rest = payload_len - FIRST_CHUNK_PAYLOAD_CAP;
        1 + rest.div_ceil(DATA_PLAINTEXT_LEN)
    }
}

fn allocate_pages(free_pages: &mut Vec<u32>, total_pages: &mut u32, count: usize) -> Vec<u32> {
    let mut pages = Vec::with_capacity(count);
    for _ in 0..count {
        if let Some(pid) = free_pages.pop() {
            pages.push(pid);
        } else {
            pages.push(*total_pages);
            *total_pages += 1;
        }
    }
    pages
}

pub fn normalize_folder_path(raw: &str) -> String {
    raw.split(['/', '\\'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}
