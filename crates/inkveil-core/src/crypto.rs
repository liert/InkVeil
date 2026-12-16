use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::{Zeroize, Zeroizing};

use crate::document::InMemoryDocument;
use crate::error::{InkVeilError, Result};
use crate::format::{
    ContainerFormat, ContainerHeader, FORMAT_VERSION_V1, FORMAT_VERSION_V2, FileInspection,
    HEADER_V1_LEN, HEADER_V2_LEN, KdfParams, NONCE_LEN, SALT_LEN, parse_container,
};
use crate::low_entropy::{encode_low_entropy_lang, shannon_entropy};
use crate::memlock::LockedSecret;
use crate::wordlists::EncodingLanguage;

pub const KEY_LEN: usize = 32;

/// RAM-only session key derived from a user passphrase via Argon2id.
///
/// Security properties:
/// - The raw passphrase is NEVER stored in `SessionKey`; only the derived 256-bit key is kept.
/// - The 32-byte key lives in [`LockedSecret<32>`] pinned to physical RAM (`mlock` / `VirtualLock`)
///   so the OS does not swap it to disk.
/// - Every save operation with this `SessionKey` generates a fresh random 192-bit `XChaCha20-Poly1305`
///   nonce, avoiding nonce reuse while allowing instant `Ctrl+S` re-encryption without re-entering
///   the passphrase.
/// - Dropping or calling [`Self::wipe`] zeroes the key and salt before releasing locked pages.
pub struct SessionKey {
    key: LockedSecret<KEY_LEN>,
    salt: [u8; SALT_LEN],
    kdf: KdfParams,
    format: ContainerFormat,
    language: EncodingLanguage,
}

impl SessionKey {
    /// Derive a new `SessionKey` with explicit container format and low-entropy encoding language.
    pub fn derive_fresh_with_options(
        password: &str,
        kdf: KdfParams,
        format: ContainerFormat,
        language: EncodingLanguage,
    ) -> Result<Self> {
        if password.is_empty() {
            return Err(InkVeilError::EmptyPassword);
        }
        let mut salt = [0u8; SALT_LEN];
        fill_random(&mut salt)?;
        let key = derive_key_locked(password.as_bytes(), &salt, kdf)?;
        Ok(Self {
            key,
            salt,
            kdf,
            format,
            language,
        })
    }

    /// Derive a new `SessionKey` with a freshly generated random salt and container format.
    pub fn derive_fresh_with_format(
        password: &str,
        kdf: KdfParams,
        format: ContainerFormat,
    ) -> Result<Self> {
        Self::derive_fresh_with_options(password, kdf, format, EncodingLanguage::default())
    }

    /// Derive a new `SessionKey` using the default low-entropy v2 container format.
    pub fn derive_fresh(password: &str, kdf: KdfParams) -> Result<Self> {
        Self::derive_fresh_with_format(password, kdf, ContainerFormat::default())
    }

    /// Derive a `SessionKey` using an existing container header's salt, KDF parameters, format, and language.
    pub fn derive_for_header(password: &str, header: &ContainerHeader) -> Result<Self> {
        if password.is_empty() {
            return Err(InkVeilError::EmptyPassword);
        }
        let key = derive_key_locked(password.as_bytes(), &header.salt, header.kdf)?;
        Ok(Self {
            key,
            salt: header.salt,
            kdf: header.kdf,
            format: header.format,
            language: header.language.unwrap_or_default(),
        })
    }

    /// Returns `true` if the underlying 32-byte key pages are locked in physical RAM.
    pub fn is_memory_locked(&self) -> bool {
        self.key.is_locked()
    }

    pub fn kdf_params(&self) -> KdfParams {
        self.kdf
    }

    pub fn format(&self) -> ContainerFormat {
        self.format
    }

    pub fn set_format(&mut self, format: ContainerFormat) {
        self.format = format;
    }

    pub fn language(&self) -> EncodingLanguage {
        self.language
    }

    pub fn set_language(&mut self, language: EncodingLanguage) {
        self.language = language;
    }

    /// Explicitly wipe key material and salt from memory.
    pub fn wipe(&mut self) {
        self.key.wipe();
        self.salt.zeroize();
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKey")
            .field("memory_locked", &self.key.is_locked())
            .field("format", &self.format)
            .field("language", &self.language)
            .field("kdf", &self.kdf)
            .finish()
    }
}

/// Derive a 256-bit symmetric key directly into a physical-RAM-locked [`LockedSecret<32>`].
fn derive_key_locked(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
) -> Result<LockedSecret<KEY_LEN>> {
    if password.is_empty() {
        return Err(InkVeilError::EmptyPassword);
    }
    kdf.validate()?;

    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(KEY_LEN))
        .map_err(|e| InkVeilError::InvalidKdfParams(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = LockedSecret::<KEY_LEN>::new_zeroed();
    argon2
        .hash_password_into(password, salt, key.as_bytes_mut())
        .map_err(|e| InkVeilError::KeyDerivationFailed(e.to_string()))?;

    Ok(key)
}

/// Fill a byte slice with cryptographically secure random bytes from the OS CSPRNG.
fn fill_random(dest: &mut [u8]) -> Result<()> {
    getrandom::fill(dest).map_err(|e| InkVeilError::RandomGenerationFailed(e.to_string()))
}

/// Encrypt an [`InMemoryDocument`] using an existing RAM-only [`SessionKey`].
/// Always generates a brand-new 192-bit random nonce so repeated saves remain IND-CPA secure.
pub fn encrypt_document_with_session(
    doc: &InMemoryDocument,
    session_key: &SessionKey,
) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    fill_random(&mut nonce_bytes)?;

    // Serialize document into a Zeroizing buffer so intermediate plaintext JSON is wiped on drop.
    let plaintext = Zeroizing::new(
        serde_json::to_vec(doc).map_err(|e| InkVeilError::PayloadSerialization(e.to_string()))?,
    );

    let cipher = XChaCha20Poly1305::new(session_key.key.as_bytes().into());
    let nonce = XNonce::from(nonce_bytes);

    match session_key.format {
        ContainerFormat::BinaryV1 => {
            let header = ContainerHeader {
                version: FORMAT_VERSION_V1,
                format: ContainerFormat::BinaryV1,
                language: None,
                kdf: session_key.kdf,
                salt: session_key.salt,
                nonce: nonce_bytes,
            };
            let header_bytes = header.to_v1_bytes();
            let ciphertext = cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: plaintext.as_slice(),
                        aad: &header_bytes,
                    },
                )
                .map_err(|_| InkVeilError::EncryptionFailed)?;

            let mut out = Vec::with_capacity(HEADER_V1_LEN + ciphertext.len());
            out.extend_from_slice(&header_bytes);
            out.extend_from_slice(&ciphertext);
            Ok(out)
        }
        ContainerFormat::LowEntropyV2 => {
            let header = ContainerHeader {
                version: FORMAT_VERSION_V2,
                format: ContainerFormat::LowEntropyV2,
                language: Some(session_key.language),
                kdf: session_key.kdf,
                salt: session_key.salt,
                nonce: nonce_bytes,
            };
            let (wire_header, aad_header) = header.to_v2_bytes();
            let ciphertext = cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: plaintext.as_slice(),
                        aad: &aad_header,
                    },
                )
                .map_err(|_| InkVeilError::EncryptionFailed)?;

            let mut raw = Vec::with_capacity(HEADER_V2_LEN + ciphertext.len());
            raw.extend_from_slice(&wire_header);
            raw.extend_from_slice(&ciphertext);

            let encoded = encode_low_entropy_lang(&raw, session_key.language);
            Ok(encoded.into_bytes())
        }
    }
}

/// Encrypt an [`InMemoryDocument`] with explicit container format and low-entropy encoding language.
pub fn encrypt_document_with_options(
    doc: &InMemoryDocument,
    password: &str,
    kdf: KdfParams,
    format: ContainerFormat,
    language: EncodingLanguage,
) -> Result<Vec<u8>> {
    let session_key = SessionKey::derive_fresh_with_options(password, kdf, format, language)?;
    encrypt_document_with_session(doc, &session_key)
}

/// Encrypt an [`InMemoryDocument`] with an explicit container format entirely in memory.
pub fn encrypt_document_with_format(
    doc: &InMemoryDocument,
    password: &str,
    kdf: KdfParams,
    format: ContainerFormat,
) -> Result<Vec<u8>> {
    encrypt_document_with_options(doc, password, kdf, format, EncodingLanguage::default())
}

/// Encrypt an [`InMemoryDocument`] into raw container bytes using the default low-entropy v2 format.
pub fn encrypt_document(doc: &InMemoryDocument, password: &str, kdf: KdfParams) -> Result<Vec<u8>> {
    encrypt_document_with_format(doc, password, kdf, ContainerFormat::default())
}

/// Decrypt raw container bytes (auto-detects v1 binary or v2 low-entropy text) entirely in memory
/// and return both the decrypted document and the RAM-locked [`SessionKey`].
pub fn decrypt_document_with_session(
    container_bytes: &[u8],
    password: &str,
) -> Result<(InMemoryDocument, SessionKey)> {
    if password.is_empty() {
        return Err(InkVeilError::EmptyPassword);
    }

    let parsed = parse_container(container_bytes)?;
    let session_key = SessionKey::derive_for_header(password, &parsed.header)?;
    let cipher = XChaCha20Poly1305::new(session_key.key.as_bytes().into());
    let nonce = XNonce::from(parsed.header.nonce);

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &parsed.ciphertext,
                    aad: &parsed.aad,
                },
            )
            .map_err(|_| InkVeilError::DecryptionFailed)?,
    );

    let doc: InMemoryDocument = serde_json::from_slice(plaintext.as_slice())
        .map_err(|e| InkVeilError::PayloadSerialization(e.to_string()))?;

    Ok((doc, session_key))
}

/// Decrypt raw container bytes entirely in memory (drops the derived key immediately).
pub fn decrypt_document(container_bytes: &[u8], password: &str) -> Result<InMemoryDocument> {
    let (doc, _session_key) = decrypt_document_with_session(container_bytes, password)?;
    Ok(doc)
}

/// Inspect an encrypted file's header metadata and Shannon entropy without decrypting its contents.
pub fn inspect_file(path: &Path) -> Result<FileInspection> {
    let data = fs::read(path)?;
    let file_size = data.len() as u64;
    let entropy = shannon_entropy(&data);
    let header = ContainerHeader::parse(&data)?;
    Ok(FileInspection {
        header,
        file_size,
        shannon_entropy: entropy,
    })
}

/// Read an encrypted file from disk and decrypt it purely in memory.
pub fn open_encrypted_file(path: &Path, password: &str) -> Result<InMemoryDocument> {
    let ciphertext_bytes = fs::read(path)?;
    decrypt_document(&ciphertext_bytes, password)
}

/// Read an encrypted file from disk, decrypt purely in memory, and return
/// the RAM-locked [`SessionKey`] for instant re-encryption during the session.
pub fn open_encrypted_file_with_session(
    path: &Path,
    password: &str,
) -> Result<(InMemoryDocument, SessionKey)> {
    let ciphertext_bytes = fs::read(path)?;
    decrypt_document_with_session(&ciphertext_bytes, password)
}

/// Atomically write strictly encrypted ciphertext bytes to disk.
fn write_ciphertext_atomic(path: &Path, encrypted_bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp_path = {
        let mut os = path.as_os_str().to_os_string();
        os.push(".tmp");
        std::path::PathBuf::from(os)
    };

    {
        let mut file = File::create(&tmp_path)?;
        file.write_all(encrypted_bytes)?;
        file.sync_all()?;
    }

    // On Windows, fs::rename fails if destination exists; handle cross-platform replacement safely.
    if let Err(err) = fs::rename(&tmp_path, path) {
        #[cfg(windows)]
        {
            if path.exists() {
                fs::remove_file(path)?;
                fs::rename(&tmp_path, path)?;
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(InkVeilError::Io(err));
    }

    Ok(())
}

/// Encrypt an [`InMemoryDocument`] using a RAM-only [`SessionKey`] and atomically write
/// ONLY ciphertext to disk (fresh random nonce every save).
pub fn save_encrypted_file_with_session(
    path: &Path,
    doc: &InMemoryDocument,
    session_key: &SessionKey,
) -> Result<()> {
    let encrypted_bytes = encrypt_document_with_session(doc, session_key)?;
    write_ciphertext_atomic(path, &encrypted_bytes)
}

/// Encrypt an [`InMemoryDocument`] with a fresh random salt & nonce from `password`
/// using explicit [`ContainerFormat`] and [`EncodingLanguage`], atomically write ONLY ciphertext to disk,
/// and return the new RAM-locked [`SessionKey`].
pub fn rekey_and_save_file_with_options(
    path: &Path,
    doc: &InMemoryDocument,
    new_password: &str,
    kdf: KdfParams,
    format: ContainerFormat,
    language: EncodingLanguage,
) -> Result<SessionKey> {
    let session_key = SessionKey::derive_fresh_with_options(new_password, kdf, format, language)?;
    save_encrypted_file_with_session(path, doc, &session_key)?;
    Ok(session_key)
}

/// Encrypt an [`InMemoryDocument`] with a fresh random salt & nonce from `password`
/// using an explicit [`ContainerFormat`], atomically write ONLY ciphertext to disk,
/// and return the new RAM-locked [`SessionKey`].
pub fn rekey_and_save_file_with_format(
    path: &Path,
    doc: &InMemoryDocument,
    new_password: &str,
    kdf: KdfParams,
    format: ContainerFormat,
) -> Result<SessionKey> {
    rekey_and_save_file_with_options(
        path,
        doc,
        new_password,
        kdf,
        format,
        EncodingLanguage::default(),
    )
}

/// Encrypt an [`InMemoryDocument`] with the default low-entropy v2 format.
pub fn rekey_and_save_file(
    path: &Path,
    doc: &InMemoryDocument,
    new_password: &str,
    kdf: KdfParams,
) -> Result<SessionKey> {
    rekey_and_save_file_with_format(path, doc, new_password, kdf, ContainerFormat::default())
}

/// Encrypt an [`InMemoryDocument`] and atomically write ONLY ciphertext to disk.
pub fn save_encrypted_file(
    path: &Path,
    doc: &InMemoryDocument,
    password: &str,
    kdf: KdfParams,
) -> Result<()> {
    let _ = rekey_and_save_file(path, doc, password, kdf)?;
    Ok(())
}

/// Import a plaintext Markdown file from disk, encrypt it in memory with explicit format & language,
/// and save as an encrypted container.
pub fn encrypt_markdown_file_with_options(
    input_md_path: &Path,
    output_path: &Path,
    password: &str,
    kdf: KdfParams,
    format: ContainerFormat,
    language: EncodingLanguage,
) -> Result<()> {
    let raw_md = Zeroizing::new(fs::read_to_string(input_md_path)?);
    let title = input_md_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Untitled")
        .to_string();

    let doc = InMemoryDocument::new_markdown(title, raw_md.as_str());
    let _ = rekey_and_save_file_with_options(output_path, &doc, password, kdf, format, language)?;
    Ok(())
}

/// Import a plaintext Markdown file from disk, encrypt it in memory with an explicit format,
/// and save as an encrypted container.
pub fn encrypt_markdown_file_with_format(
    input_md_path: &Path,
    output_path: &Path,
    password: &str,
    kdf: KdfParams,
    format: ContainerFormat,
) -> Result<()> {
    encrypt_markdown_file_with_options(
        input_md_path,
        output_path,
        password,
        kdf,
        format,
        EncodingLanguage::default(),
    )
}

/// Import a plaintext Markdown file from disk and encrypt it using the default low-entropy v2 format.
pub fn encrypt_markdown_file(
    input_md_path: &Path,
    output_path: &Path,
    password: &str,
    kdf: KdfParams,
) -> Result<()> {
    encrypt_markdown_file_with_format(
        input_md_path,
        output_path,
        password,
        kdf,
        ContainerFormat::default(),
    )
}
