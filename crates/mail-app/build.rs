#[cfg(windows)]
#[path = "src/icon.rs"]
mod icon;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/app-window.slint", config)?;
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        windows_resource()?;
    }
    Ok(())
}

#[cfg(windows)]
fn windows_resource() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=src/icon.rs");
    let directory = std::env::var("OUT_DIR")?;
    let path = std::path::Path::new(&directory).join("maru.ico");
    let sizes = [16_u32, 32, 48, 64];
    let mut ico = vec![0, 0, 1, 0, sizes.len() as u8, 0];
    let mut images = Vec::new();
    for size in sizes {
        let mut bitmap = Vec::new();
        bitmap.extend(40_u32.to_le_bytes());
        bitmap.extend(size.to_le_bytes());
        bitmap.extend((size * 2).to_le_bytes());
        bitmap.extend([1, 0, 32, 0]);
        bitmap.extend([0; 24]);
        let rgba = icon::pixels(size);
        let stride = (size * 4) as usize;
        for row in rgba.chunks_exact(stride).rev() {
            for pixel in row.as_chunks::<4>().0 {
                bitmap.extend([pixel[2], pixel[1], pixel[0], pixel[3]]);
            }
        }
        let row_mask = size.div_ceil(32) * 4;
        bitmap.resize(bitmap.len() + (row_mask * size) as usize, 0);
        let offset = 6 + 16 * sizes.len() + images.len();
        ico.extend([size as u8, size as u8, 0, 0, 1, 0, 32, 0]);
        ico.extend((bitmap.len() as u32).to_le_bytes());
        ico.extend((offset as u32).to_le_bytes());
        images.extend(bitmap);
    }
    ico.extend(images);
    std::fs::write(&path, ico)?;
    let mut resource = winresource::WindowsResource::new();
    resource
        .set_icon(path.to_str().ok_or("invalid icon path")?)
        .set("ProductName", "Maru")
        .set("FileDescription", "Maru Desktop Mail")
        .set("OriginalFilename", "mail-app.exe")
        .set("FileVersion", env!("CARGO_PKG_VERSION"))
        .set("ProductVersion", env!("CARGO_PKG_VERSION"));
    resource.compile()?;
    Ok(())
}
