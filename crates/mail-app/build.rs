fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into())
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    slint_build::compile_with_config("ui/app-window.slint", config)?;
    pin_ultralight_helper()?;
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        windows_resource()?;
    }
    Ok(())
}

fn pin_ultralight_helper() -> Result<(), Box<dyn std::error::Error>> {
    for var in [
        "MARU_RENDER_SHA256",
        "MARU_RENDER_SIZE",
        "MARU_RENDER_BIN",
        "MARU_REQUIRE_PINNED_HELPER",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }

    let is_windows = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");
    if !is_windows {
        println!("cargo:rustc-env=MARU_PINNED_HELPER_SHA256=");
        println!("cargo:rustc-env=MARU_PINNED_HELPER_SIZE=");
        return Ok(());
    }

    #[cfg(windows)]
    {
        pin_windows_ultralight_helper()
    }

    #[cfg(not(windows))]
    {
        let sha_env = std::env::var("MARU_RENDER_SHA256")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let size_env = std::env::var("MARU_RENDER_SIZE")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if let (Some(sha), Some(size_str)) = (sha_env, size_env) {
            if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("MARU_RENDER_SHA256 must be 64 hexadecimal characters".into());
            }
            let size: u64 = size_str
                .parse()
                .map_err(|_| "MARU_RENDER_SIZE must be a positive integer")?;
            if size == 0 {
                return Err("MARU_RENDER_SIZE must be greater than zero".into());
            }
            println!("cargo:rustc-env=MARU_PINNED_HELPER_SHA256={sha}");
            println!("cargo:rustc-env=MARU_PINNED_HELPER_SIZE={size}");
            return Ok(());
        }
        if std::env::var("MARU_REQUIRE_PINNED_HELPER").as_deref() == Ok("1") {
            return Err(
                "MARU_REQUIRE_PINNED_HELPER=1 requires MARU_RENDER_SHA256 and MARU_RENDER_SIZE"
                    .into(),
            );
        }
        println!("cargo:rustc-env=MARU_PINNED_HELPER_SHA256=");
        println!("cargo:rustc-env=MARU_PINNED_HELPER_SIZE=");
        Ok(())
    }
}

#[cfg(windows)]
fn pin_windows_ultralight_helper() -> Result<(), Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    use std::io::Read as _;
    use std::path::PathBuf;

    let sha_env = std::env::var("MARU_RENDER_SHA256")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let size_env = std::env::var("MARU_RENDER_SIZE")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    match (sha_env, size_env) {
        (Some(sha), Some(size_str)) => {
            if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("MARU_RENDER_SHA256 must be 64 hexadecimal characters".into());
            }
            let size: u64 = size_str
                .parse()
                .map_err(|_| "MARU_RENDER_SIZE must be a positive integer")?;
            if size == 0 {
                return Err("MARU_RENDER_SIZE must be greater than zero".into());
            }
            println!("cargo:rustc-env=MARU_PINNED_HELPER_SHA256={sha}");
            println!("cargo:rustc-env=MARU_PINNED_HELPER_SIZE={size}");
            return Ok(());
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err("MARU_RENDER_SHA256 and MARU_RENDER_SIZE must both be set together".into());
        }
        (None, None) => {}
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let default_release_helper = manifest_dir
        .join("..")
        .join("..")
        .join("target")
        .join("release")
        .join("ultralight")
        .join("maru-render.exe");

    let helper_path = match std::env::var_os("MARU_RENDER_BIN").filter(|v| !v.is_empty()) {
        Some(p) => Some(PathBuf::from(p)),
        None if std::env::var("PROFILE").as_deref() == Ok("release") => {
            Some(default_release_helper)
        }
        None => None,
    };

    if let Some(path) = helper_path
        && path.is_file()
    {
        println!("cargo:rerun-if-changed={}", path.display());
        let mut file = std::fs::File::open(&path)?;
        let size = file.metadata()?.len();
        if size == 0 {
            return Err(format!("Ultralight helper is empty: {}", path.display()).into());
        }
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            let _ = write!(hex, "{b:02x}");
        }
        println!("cargo:rustc-env=MARU_PINNED_HELPER_SHA256={hex}");
        println!("cargo:rustc-env=MARU_PINNED_HELPER_SIZE={size}");
        return Ok(());
    }

    if std::env::var("MARU_REQUIRE_PINNED_HELPER").as_deref() == Ok("1") {
        return Err(
            "MARU_REQUIRE_PINNED_HELPER=1 requires MARU_RENDER_SHA256/SIZE or built maru-render.exe"
                .into(),
        );
    }

    println!("cargo:rustc-env=MARU_PINNED_HELPER_SHA256=");
    println!("cargo:rustc-env=MARU_PINNED_HELPER_SIZE=");
    Ok(())
}

#[cfg(windows)]
fn windows_numeric_version() -> (u64, bool) {
    let major: u64 = env!("CARGO_PKG_VERSION_MAJOR").parse().unwrap_or(0);
    let minor: u64 = env!("CARGO_PKG_VERSION_MINOR").parse().unwrap_or(0);
    let patch: u64 = env!("CARGO_PKG_VERSION_PATCH").parse().unwrap_or(0);
    let pre = option_env!("CARGO_PKG_VERSION_PRE").unwrap_or("").trim();
    if pre.is_empty() {
        return (
            ((major & 0xffff) << 48) | ((minor & 0xffff) << 32) | ((patch & 0xffff) << 16) | 5000,
            false,
        );
    }
    let lower = pre.to_ascii_lowercase();
    let (base, rest) = if let Some(rest) = lower.strip_prefix("alpha") {
        (1000u64, rest)
    } else if let Some(rest) = lower.strip_prefix("beta") {
        (2000u64, rest)
    } else if let Some(rest) = lower.strip_prefix("rc") {
        (3000u64, rest)
    } else {
        (500u64, "")
    };
    let num = rest
        .trim_start_matches('.')
        .split('.')
        .next()
        .and_then(|part| part.parse::<u64>().ok())
        .unwrap_or(0)
        .min(999);
    let build = if base == 500 { 500 } else { base + num };
    (
        ((major & 0xffff) << 48) | ((minor & 0xffff) << 32) | ((patch & 0xffff) << 16) | build,
        true,
    )
}

#[cfg(windows)]
fn windows_resource() -> Result<(), Box<dyn std::error::Error>> {
    const ICON_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../design/logo/maru.ico");
    println!("cargo:rerun-if-changed={ICON_PATH}");
    let (packed_version, is_prerelease) = windows_numeric_version();
    let mut resource = winresource::WindowsResource::new();
    resource
        .set_icon(ICON_PATH)
        .set_version_info(winresource::VersionInfo::FILEVERSION, packed_version)
        .set_version_info(winresource::VersionInfo::PRODUCTVERSION, packed_version)
        .set("ProductName", "Maru 邮箱")
        .set("FileDescription", "Maru 邮箱")
        .set("OriginalFilename", "mail-app.exe")
        .set("FileVersion", env!("CARGO_PKG_VERSION"))
        .set("ProductVersion", env!("CARGO_PKG_VERSION"));
    if is_prerelease {
        resource.set_version_info(
            winresource::VersionInfo::FILEFLAGS,
            winresource::VersionInfo::VS_FF_PRERELEASE,
        );
    }
    resource.compile()?;
    Ok(())
}
