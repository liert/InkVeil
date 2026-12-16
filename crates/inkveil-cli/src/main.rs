use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use inkveil_core::{
    ContainerFormat, FILE_EXTENSION, KdfParams, encrypt_markdown_file_with_format, inspect_file,
    open_encrypted_file,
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

#[derive(Parser)]
#[command(
    name = "inkveil-cli",
    version,
    about = "InkVeil (墨隐) 命令行工具 — 将 Markdown 加密为低熵隐蔽容器或校验加密文件（明文零落盘）"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 将本地 Markdown 文件加密为 InkVeil 容器（默认 v2 低熵无魔数头文本格式）
    Encrypt {
        /// 输入的明文 Markdown 文件路径
        input: PathBuf,
        /// 输出的加密文件路径（默认与输入同目录同名，后缀替换为 .inkveil）
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// 存储格式：low-entropy（默认，熵 ~4.2）或 binary（v1 紧凑二进制）
        #[arg(short, long, value_enum, default_value_t = FormatArg::LowEntropy)]
        format: FormatArg,
        /// 通过命令行直接传入密码（仅推荐自动化测试；交互使用请省略该参数）
        #[arg(short, long)]
        password: Option<String>,
    },
    /// 查看加密文件的容器格式、参数与香农信息熵（不解密）
    Inspect {
        /// 加密文件路径
        file: PathBuf,
    },
    /// 在内存中验证加密文件密码及完整性（不会写入任何明文文件）
    Verify {
        /// 加密文件路径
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
            password,
        } => {
            let out_path = output.unwrap_or_else(|| input.with_extension(FILE_EXTENSION));
            let pw = match password {
                Some(p) => Zeroizing::new(p),
                None => prompt_password(true)?,
            };
            let container_format: ContainerFormat = format.into();
            encrypt_markdown_file_with_format(
                &input,
                &out_path,
                &pw,
                KdfParams::default(),
                container_format,
            )
            .map_err(|e| e.to_string())?;
            let info = inspect_file(&out_path).map_err(|e| e.to_string())?;
            println!("加密成功: {} -> {}", input.display(), out_path.display());
            println!(
                "格式: {} | 文件大小: {} bytes | 香农信息熵: {:.3} bits/byte",
                info.header.format.label(),
                info.file_size,
                info.shannon_entropy
            );
            println!("提示: 原明文文件未自动删除，如需彻底无痕请自行安全清理原文件。");
        }
        Commands::Inspect { file } => {
            let info = inspect_file(&file).map_err(|e| e.to_string())?;
            println!("文件: {}", file.display());
            println!("容器格式: {}", info.header.format.label());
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
