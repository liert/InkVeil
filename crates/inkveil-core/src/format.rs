use crate::error::{InkVeilError, Result};
use crate::low_entropy::{decode_low_entropy_with_lang, derive_header_mask};
use crate::wordlists::EncodingLanguage;

/// Default file extension for InkVeil encrypted files.
pub const FILE_EXTENSION: &str = "inkveil";

/// 8-byte magic header identifying a legacy v1 compact binary InkVeil container.
pub const MAGIC: &[u8; 8] = b"INKVEIL\0";

/// Legacy v1 compact binary format version.
pub const FORMAT_VERSION_V1: u8 = 1;

/// Current v2 headerless low-entropy text format version.
pub const FORMAT_VERSION_V2: u8 = 2;

/// Alias for the latest container format version.
pub const FORMAT_VERSION: u8 = FORMAT_VERSION_V2;

/// Argon2id salt length in bytes.
pub const SALT_LEN: usize = 16;

/// XChaCha20-Poly1305 extended nonce length in bytes.
pub const NONCE_LEN: usize = 24;

/// V1 fixed header length:
/// Magic (8) + Version (1) + m_cost (4) + t_cost (4) + p_cost (4) + Salt (16) + Nonce (24) = 61 bytes.
pub const HEADER_V1_LEN: usize = 8 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;

/// V2 headerless binary core header length (before low-entropy text encoding):
/// Salt (16) + MaskedMeta (13: version(1)+m(4)+t(4)+p(4)) + Nonce (24) = 53 bytes.
pub const HEADER_V2_LEN: usize = SALT_LEN + 13 + NONCE_LEN;

/// Poly1305 authentication tag length.
pub const TAG_LEN: usize = 16;

/// On-disk serialization format of an InkVeil encrypted container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ContainerFormat {
    /// v2: Headerless (no `INKVEIL\0` magic), salt-masked metadata, encoded into
    /// low-entropy ASCII word stream (~4.2 bits/byte Shannon entropy) to avoid
    /// high-entropy encrypted-file heuristics without masquerading as another file format.
    #[default]
    LowEntropyV2,
    /// v1: Compact raw binary container with `INKVEIL\0` magic (~7.95 bits/byte entropy).
    BinaryV1,
}

impl ContainerFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::LowEntropyV2 => "低熵隐蔽文本 (v2 · 无魔数头)",
            Self::BinaryV1 => "紧凑二进制 (v1)",
        }
    }
}

/// Argon2id KDF parameters stored in the authenticated container header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory size in KiB (default: 65536 KiB = 64 MiB).
    pub m_cost_kib: u32,
    /// Number of iterations (default: 3).
    pub t_cost: u32,
    /// Degree of parallelism (default: 1).
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // OWASP recommended strong interactive Argon2id baseline:
        // 64 MiB memory, 3 iterations, 1 lane.
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    /// Fast parameters for unit tests only (not recommended for production files).
    #[cfg(test)]
    pub fn fast_for_test() -> Self {
        Self {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    pub fn validate(&self) -> Result<()> {
        // Guard against maliciously huge or invalid header KDF parameters (DoS protection).
        if self.m_cost_kib < 8 || self.m_cost_kib > 1_048_576 {
            return Err(InkVeilError::InvalidKdfParams(format!(
                "m_cost_kib={} 超出安全范围 [8, 1048576]",
                self.m_cost_kib
            )));
        }
        if self.t_cost < 1 || self.t_cost > 64 {
            return Err(InkVeilError::InvalidKdfParams(format!(
                "t_cost={} 超出安全范围 [1, 64]",
                self.t_cost
            )));
        }
        if self.p_cost < 1 || self.p_cost > 16 {
            return Err(InkVeilError::InvalidKdfParams(format!(
                "p_cost={} 超出安全范围 [1, 16]",
                self.p_cost
            )));
        }
        Ok(())
    }
}

/// Parsed container header (supports both v1 binary and v2 low-entropy text formats).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerHeader {
    pub version: u8,
    pub format: ContainerFormat,
    /// Detected low-entropy encoding language (`Some(...)` for v2, `None` for v1 binary).
    pub language: Option<EncodingLanguage>,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

/// Decoded container split into parsed header, exact AAD bytes, and raw ciphertext+tag bytes.
pub(crate) struct ParsedContainer {
    pub header: ContainerHeader,
    pub aad: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Inspection metadata returned without decrypting the document payload.
#[derive(Debug, Clone)]
pub struct FileInspection {
    pub header: ContainerHeader,
    pub file_size: u64,
    pub shannon_entropy: f64,
}

impl ContainerHeader {
    pub fn to_v1_bytes(&self) -> [u8; HEADER_V1_LEN] {
        let mut buf = [0u8; HEADER_V1_LEN];
        buf[0..8].copy_from_slice(MAGIC);
        buf[8] = FORMAT_VERSION_V1;
        buf[9..13].copy_from_slice(&self.kdf.m_cost_kib.to_le_bytes());
        buf[13..17].copy_from_slice(&self.kdf.t_cost.to_le_bytes());
        buf[17..21].copy_from_slice(&self.kdf.p_cost.to_le_bytes());
        buf[21..37].copy_from_slice(&self.salt);
        buf[37..61].copy_from_slice(&self.nonce);
        buf
    }

    /// Serialize v2 header: returns `(wire_bytes_masked, aad_bytes_unmasked)`.
    pub fn to_v2_bytes(&self) -> ([u8; HEADER_V2_LEN], [u8; HEADER_V2_LEN]) {
        let mut meta = [0u8; 13];
        meta[0] = FORMAT_VERSION_V2;
        meta[1..5].copy_from_slice(&self.kdf.m_cost_kib.to_le_bytes());
        meta[5..9].copy_from_slice(&self.kdf.t_cost.to_le_bytes());
        meta[9..13].copy_from_slice(&self.kdf.p_cost.to_le_bytes());

        let mut aad = [0u8; HEADER_V2_LEN];
        aad[0..16].copy_from_slice(&self.salt);
        aad[16..29].copy_from_slice(&meta);
        aad[29..53].copy_from_slice(&self.nonce);

        let mask = derive_header_mask(&self.salt);
        let mut wire = aad;
        for i in 0..13 {
            wire[16 + i] ^= mask[i];
        }

        (wire, aad)
    }

    /// Auto-detect and parse either a v1 binary container or a v2 low-entropy text container.
    pub fn parse(data: &[u8]) -> Result<Self> {
        Ok(parse_container(data)?.header)
    }
}

pub(crate) fn parse_container(data: &[u8]) -> Result<ParsedContainer> {
    if data.len() >= MAGIC.len() && &data[0..8] == MAGIC {
        parse_v1_binary(data)
    } else {
        let (raw, lang) = decode_low_entropy_with_lang(data)?;
        parse_v2_raw(&raw, lang)
    }
}

fn parse_v1_binary(data: &[u8]) -> Result<ParsedContainer> {
    if data.len() < HEADER_V1_LEN + TAG_LEN {
        return Err(InkVeilError::CorruptedContainer);
    }
    let version = data[8];
    if version != FORMAT_VERSION_V1 {
        return Err(InkVeilError::UnsupportedVersion(version));
    }

    let kdf = KdfParams {
        m_cost_kib: u32::from_le_bytes(data[9..13].try_into().unwrap()),
        t_cost: u32::from_le_bytes(data[13..17].try_into().unwrap()),
        p_cost: u32::from_le_bytes(data[17..21].try_into().unwrap()),
    };
    kdf.validate()?;

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&data[21..37]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&data[37..61]);

    Ok(ParsedContainer {
        header: ContainerHeader {
            version,
            format: ContainerFormat::BinaryV1,
            language: None,
            kdf,
            salt,
            nonce,
        },
        aad: data[..HEADER_V1_LEN].to_vec(),
        ciphertext: data[HEADER_V1_LEN..].to_vec(),
    })
}

fn parse_v2_raw(raw: &[u8], language: EncodingLanguage) -> Result<ParsedContainer> {
    if raw.len() < HEADER_V2_LEN + TAG_LEN {
        return Err(InkVeilError::CorruptedContainer);
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&raw[0..16]);

    let mask = derive_header_mask(&salt);
    let mut meta = [0u8; 13];
    for i in 0..13 {
        meta[i] = raw[16 + i] ^ mask[i];
    }

    let version = meta[0];
    if version != FORMAT_VERSION_V2 {
        return Err(InkVeilError::UnsupportedVersion(version));
    }

    let kdf = KdfParams {
        m_cost_kib: u32::from_le_bytes(meta[1..5].try_into().unwrap()),
        t_cost: u32::from_le_bytes(meta[5..9].try_into().unwrap()),
        p_cost: u32::from_le_bytes(meta[9..13].try_into().unwrap()),
    };
    kdf.validate()?;

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&raw[29..53]);

    let mut aad = Vec::with_capacity(HEADER_V2_LEN);
    aad.extend_from_slice(&salt);
    aad.extend_from_slice(&meta);
    aad.extend_from_slice(&nonce);

    Ok(ParsedContainer {
        header: ContainerHeader {
            version,
            format: ContainerFormat::LowEntropyV2,
            language: Some(language),
            kdf,
            salt,
            nonce,
        },
        aad,
        ciphertext: raw[HEADER_V2_LEN..].to_vec(),
    })
}
