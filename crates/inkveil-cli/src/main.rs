use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use inkveil_core::{
    ContainerFormat, EncodingLanguage, FILE_EXTENSION, InMemoryDocument, KdfParams, PagedVault,
    encrypt_markdown_file_with_options, inspect_file, open_encrypted_file,
};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    /// v2 低熵隐蔽文本格式（无魔数头，香农熵 ~4.2 bits/byte，默认）
    LowEntropy,
    /// v1 紧凑二进制格式（带 INKVEIL 魔数头，体积更小，熵 ~7.95 bits/byte）
    Binary,
}

impl From<FormatArg> for ContainerFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::LowEntropy => ContainerFormat::LowEntropyV2,
            FormatArg::Binary => ContainerFormat::BinaryV1,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LangArg {
    /// English 英文短词表（默认）
    En,
    /// 简体中文常用汉字表
    Zh,
    /// 日本語假名+常用汉字表
    Ja,
    /// 한국어 常用韩语音节表
    Ko,
    /// Français 法语短词表
    Fr,
    /// Español 西班牙语短词表
    Es,
    /// Deutsch 德语短词表
    De,
}

impl From<LangArg> for EncodingLanguage {
    fn from(value: LangArg) -> Self {
        match value {
            LangArg::En => EncodingLanguage::English,
            LangArg::Zh => EncodingLanguage::Chinese,
            LangArg::Ja => EncodingLanguage::Japanese,
            LangArg::Ko => EncodingLanguage::Korean,
            LangArg::Fr => EncodingLanguage::French,
            LangArg::Es => EncodingLanguage::Spanish,
            LangArg::De => EncodingLanguage::German,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "inkveil-cli",
    version,
    about = "InkVeil (墨隐) 命令行工具 — 支持单文件加密、单文件分页低熵加密库 (Vault) 与纯内存校验"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 将本地 Markdown 文件加密为单文件 InkVeil 容器（默认 v2 低熵无魔数头文本格式）
    Encrypt {
        /// 输入的明文 Markdown 文件路径
        input: PathBuf,
        /// 输出的加密文件路径（默认与输入同目录同名，后缀替换为 .inkveil）
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// 存储格式：low-entropy（默认，低熵文本）或 binary（v1 紧凑二进制）
        #[arg(short, long, value_enum, default_value_t = FormatArg::LowEntropy)]
        format: FormatArg,
        /// 低熵编码语言表：en / zh / ja / ko / fr / es / de（仅 low-entropy 格式生效）
        #[arg(short, long, value_enum, default_value_t = LangArg::En)]
        lang: LangArg,
        /// 通过命令行直接传入密码（仅推荐自动化测试；交互使用请省略该参数）
        #[arg(short, long)]
        password: Option<String>,
    },
    /// 创建一个新的单文件分页低熵加密库（v3 CoW Paged Vault）
    VaultInit {
        /// 输出加密库文件路径（支持任意后缀如 notes.txt / vault.inkveil）
        output: PathBuf,
        /// 加密库名称（仅存于密文内部）
        #[arg(short, long, default_value = "我的加密知识库")]
        name: String,
        /// 低熵编码语言表：en / zh / ja / ko / fr / es / de
        #[arg(short, long, value_enum, default_value_t = LangArg::En)]
        lang: LangArg,
        /// 通过命令行直接传入主密码（交互使用请省略该参数）
        #[arg(short, long)]
        password: Option<String>,
    },
    /// 将本地 Markdown 文件增量加密导入到现有的单文件加密库中
    VaultImport {
        /// 目标加密库文件路径
        vault: PathBuf,
        /// 要导入的本地 Markdown 文件
        input: PathBuf,
        /// 库内虚拟文件夹路径（例如 "工作/设计"，默认根目录）
        #[arg(short, long, default_value = "")]
        folder: String,
        /// 主密码（交互使用请省略该参数）
        #[arg(short, long)]
        password: Option<String>,
    },
    /// 查看加密文件或加密库的容器格式、参数与香农信息熵（不解密）
    Inspect {
        /// 加密文件或加密库路径
        file: PathBuf,
    },
    /// 在内存中验证加密文件或加密库的密码及完整性（不会写入任何明文文件）
    Verify {
        /// 加密文件或加密库路径
        file: PathBuf,
        /// 通过命令行直接传入密码（交互使用请省略该参数）
        #[arg(short, long)]
        password: Option<String>,
    },
}

fn prompt_password(confirm: bool) -> Result<Zeroizing<String>, String> {
    let pw = Zeroizing::new(
        rpassword::prompt_password("请输入密码: ").map_err(|e| format!("读取密码失败: {e}"))?,
    );
    if pw.is_empty() {
        return Err("密码不能为空".to_string());
    }
    if confirm {
        let pw2 = Zeroizing::new(
            rpassword::prompt_password("请再次确认密码: ")
                .map_err(|e| format!("读取密码失败: {e}"))?,
        );
        if *pw != *pw2 {
            return Err("两次输入的密码不一致".to_string());
        }
    }
    Ok(pw)
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Encrypt {
            input,
            output,
            format,
            lang,
            password,
        } => {
            let out_path = output.unwrap_or_else(|| input.with_extension(FILE_EXTENSION));
            let pw = match password {
                Some(p) => Zeroizing::new(p),
                None => prompt_password(true)?,
            };
            let container_format: ContainerFormat = format.into();
            let encoding_lang: EncodingLanguage = lang.into();
            encrypt_markdown_file_with_options(
                &input,
                &out_path,
                &pw,
                KdfParams::default(),
                container_format,
                encoding_lang,
            )
            .map_err(|e| e.to_string())?;
            let info = inspect_file(&out_path).map_err(|e| e.to_string())?;
            println!("加密成功: {} -> {}", input.display(), out_path.display());
            let lang_desc = info
                .header
                .language
                .map(|l| format!(" | 编码语言: {}", l.label()))
                .unwrap_or_default();
            println!(
                "格式: {}{} | 文件大小: {} bytes | 香农信息熵: {:.3} bits/byte",
                info.header.format.label(),
                lang_desc,
                info.file_size,
                info.shannon_entropy
            );
            println!("提示: 原明文文件未自动删除，如需彻底无痕请自行安全清理原文件。");
        }
        Commands::VaultInit {
            output,
            name,
            lang,
            password,
        } => {
            let pw = match password {
                Some(p) => Zeroizing::new(p),
                None => prompt_password(true)?,
            };
            let encoding_lang: EncodingLanguage = lang.into();
            let vault = PagedVault::create_with_language(
                &output,
                name,
                &pw,
                KdfParams::default(),
                encoding_lang,
            )
            .map_err(|e| e.to_string())?;
            let info = PagedVault::inspect(&output).map_err(|e| e.to_string())?;
            println!(
                "加密库创建成功: {} (库名=\"{}\")",
                output.display(),
                vault.name()
            );
            println!(
                "格式: 单文件分页低熵加密库 (v{} · 无魔数头) | 编码语言: {} | 初始页数: {} | 文件大小: {} bytes | 香农信息熵: {:.3} bits/byte",
                info.version,
                info.language.label(),
                info.total_disk_pages,
                info.file_size,
                info.shannon_entropy
            );
        }
        Commands::VaultImport {
            vault: vault_path,
            input,
            folder,
            password,
        } => {
            let pw = match password {
                Some(p) => Zeroizing::new(p),
                None => prompt_password(false)?,
            };
            let mut vault = PagedVault::open(&vault_path, &pw).map_err(|e| e.to_string())?;
            let raw_md = Zeroizing::new(
                std::fs::read_to_string(&input).map_err(|e| format!("读取源文件失败: {e}"))?,
            );
            let title = input
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Untitled")
                .to_string();
            let doc = InMemoryDocument::new_markdown(title.clone(), raw_md.as_str());
            let (doc_id, report) = vault
                .create_document(&folder, &doc)
                .map_err(|e| e.to_string())?;
            println!(
                "导入成功: \"{}\" (id={}) -> 加密库 {}（增量写入 {} 页，总计 {} 页）",
                title,
                doc_id,
                vault_path.display(),
                report.total_pages_written,
                report.total_vault_pages
            );
        }
        Commands::Inspect { file } => {
            if let Ok(vinfo) = PagedVault::inspect(&file) {
                println!("文件: {}", file.display());
                println!(
                    "容器格式: 单文件分页低熵加密库 (v{} · CoW 定长分页 · 无魔数头)",
                    vinfo.version
                );
                println!("编码语言: {}", vinfo.language.label());
                println!("加密算法: Argon2id + BLAKE2b 子密钥 + XChaCha20-Poly1305 (AEAD)");
                println!(
                    "KDF 参数: memory={} KiB, iterations={}, parallelism={}",
                    vinfo.kdf.m_cost_kib, vinfo.kdf.t_cost, vinfo.kdf.p_cost
                );
                println!(
                    "分页数量: {} 页 (每页 24 KiB 低熵文本) | 文件大小: {} bytes",
                    vinfo.total_disk_pages, vinfo.file_size
                );
                println!("香农信息熵: {:.4} bits/byte", vinfo.shannon_entropy);
                return Ok(());
            }

            let info = inspect_file(&file).map_err(|e| e.to_string())?;
            println!("文件: {}", file.display());
            println!("容器格式: {}", info.header.format.label());
            if let Some(lang) = info.header.language {
                println!("编码语言: {}", lang.label());
            }
            println!("加密算法: Argon2id + XChaCha20-Poly1305 (AEAD)");
            println!(
                "KDF 参数: memory={} KiB, iterations={}, parallelism={}",
                info.header.kdf.m_cost_kib, info.header.kdf.t_cost, info.header.kdf.p_cost
            );
            println!("文件大小: {} bytes", info.file_size);
            println!("香农信息熵: {:.4} bits/byte", info.shannon_entropy);
        }
        Commands::Verify { file, password } => {
            let pw = match password {
                Some(p) => Zeroizing::new(p),
                None => prompt_password(false)?,
            };
            if PagedVault::inspect(&file).is_ok() {
                let vault = PagedVault::open(&file, &pw).map_err(|e| e.to_string())?;
                println!(
                    "加密库验证通过（纯内存解密并已自动清零）: 库名=\"{}\", 文件夹={} 个, 文档={} 篇, 总页数={} (空闲页={})",
                    vault.name(),
                    vault.folders().len(),
                    vault.docs().len(),
                    vault.total_pages(),
                    vault.free_page_count()
                );
                return Ok(());
            }

            let doc = open_encrypted_file(&file, &pw).map_err(|e| e.to_string())?;
            println!(
                "验证通过（纯内存解密并已自动清零）: 标题=\"{}\", 类型={:?}, 内容长度={} 字符",
                doc.title,
                doc.doc_type,
                doc.content.chars().count()
            );
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let _ = inkveil_core::harden_process();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("错误: {err}");
            ExitCode::FAILURE
        }
    }
}
