use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../../assets/icon.ico");
    println!("cargo:rerun-if-changed=../../assets/icon.png");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let icon_ico = manifest_dir.join("../../assets/icon.ico");
    let icon_ico = fs::canonicalize(&icon_ico).unwrap_or(icon_ico);
    let icon_path_rc = icon_ico.to_string_lossy().replace('\\', "\\\\");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("inkveil.rc");

    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    let ver_major = env::var("CARGO_PKG_VERSION_MAJOR").unwrap_or_else(|_| "0".to_string());
    let ver_minor = env::var("CARGO_PKG_VERSION_MINOR").unwrap_or_else(|_| "1".to_string());
    let ver_patch = env::var("CARGO_PKG_VERSION_PATCH").unwrap_or_else(|_| "0".to_string());
    let ver_commas = format!("{ver_major},{ver_minor},{ver_patch},0");

    let rc_content = format!(
        r#"1 ICON "{icon_path_rc}"

1 VERSIONINFO
FILEVERSION {ver_commas}
PRODUCTVERSION {ver_commas}
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "InkVeil Contributors"
            VALUE "FileDescription", "InkVeil - Encrypted In-Memory Markdown Viewer"
            VALUE "FileVersion", "{pkg_version}"
            VALUE "InternalName", "inkveil"
            VALUE "OriginalFilename", "inkveil.exe"
            VALUE "ProductName", "InkVeil"
            VALUE "ProductVersion", "{pkg_version}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
    );
    fs::write(&rc_path, rc_content).expect("failed to write Windows .rc resource script");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        let res_path = out_dir.join("inkveil.res");
        let rc_bin = find_windows_rc().unwrap_or_else(|| PathBuf::from("rc.exe"));
        let status = Command::new(&rc_bin)
            .args(["/nologo", "/fo"])
            .arg(&res_path)
            .arg(&rc_path)
            .status();
        if let Ok(s) = status
            && s.success()
        {
            println!("cargo:rustc-link-arg-bin=inkveil={}", res_path.display());
        } else {
            println!("cargo:warning=rc.exe not found; Windows EXE resource icon skipped");
        }
    } else {
        let obj_path = out_dir.join("inkveil_res.o");
        let windres_candidates = ["x86_64-w64-mingw32-windres", "windres"];
        let mut compiled = false;
        for tool in windres_candidates {
            let status = Command::new(tool)
                .arg(&rc_path)
                .args(["-O", "coff", "-o"])
                .arg(&obj_path)
                .status();
            if let Ok(s) = status
                && s.success()
            {
                println!("cargo:rustc-link-arg-bin=inkveil={}", obj_path.display());
                compiled = true;
                break;
            }
        }
        if !compiled {
            println!("cargo:warning=windres not found; Windows EXE resource icon skipped");
        }
    }
}

/// Locate Windows SDK `rc.exe` on MSVC hosts (such as GitHub Actions `windows-latest`)
/// where `rc.exe` lives under `Windows Kits\10\bin\<version>\x64\rc.exe` outside default PATH.
fn find_windows_rc() -> Option<PathBuf> {
    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(PathBuf::from("rc.exe"));
    }
    let kits_bin = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<PathBuf> = fs::read_dir(&kits_bin)
        .ok()?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.reverse();
    for ver_dir in versions {
        let candidate = ver_dir.join("x64").join("rc.exe");
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}
