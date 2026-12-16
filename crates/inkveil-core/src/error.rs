use thiserror::Error;

/// Unified error type for InkVeil core cryptographic & container operations.
#[derive(Debug, Error)]
pub enum InkVeilError {
    #[error("无效的文件格式：不是合法的 InkVeil 加密文件")]
    InvalidMagic,

    #[error("不支持的容器版本: v{0}")]
    UnsupportedVersion(u8),

    #[error("加密文件已损坏或数据不完整")]
    CorruptedContainer,

    #[error("密码不能为空")]
    EmptyPassword,

    #[error("无效的 Argon2 密钥派生参数: {0}")]
    InvalidKdfParams(String),

    #[error("密钥派生失败: {0}")]
    KeyDerivationFailed(String),

    #[error("加密失败")]
    EncryptionFailed,

    #[error("解密失败：密码错误或密文已被篡改")]
    DecryptionFailed,

    #[error("随机数生成失败: {0}")]
    RandomGenerationFailed(String),

    #[error("文档负载序列化/反序列化失败: {0}")]
    PayloadSerialization(String),

    #[error("I/O 错误: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, InkVeilError>;
