use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Supported document types inside an InkVeil encrypted container.
/// Designed for future extensibility beyond Markdown (e.g. plain text, images, PDFs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocType {
    Markdown,
    PlainText,
}

/// Encrypted payload stored inside the `.inkveil` container.
/// Zeroized on drop so decrypted plaintext does not linger in memory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InMemoryDocument {
    pub doc_type: DocType,
    pub title: String,
    pub content: String,
}

impl InMemoryDocument {
    pub fn new_markdown(title: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            doc_type: DocType::Markdown,
            title: title.into(),
            content: content.into(),
        }
    }

    /// Explicitly overwrite sensitive strings in memory.
    pub fn wipe(&mut self) {
        self.title.zeroize();
        self.content.zeroize();
    }
}

impl Drop for InMemoryDocument {
    fn drop(&mut self) {
        self.wipe();
    }
}
