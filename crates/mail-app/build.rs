fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into())
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    slint_build::compile_with_config("ui/app-window.slint", config)?;
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        windows_resource()?;
    }
    Ok(())
}

#[cfg(windows)]
fn windows_resource() -> Result<(), Box<dyn std::error::Error>> {
    const ICON_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../design/logo/maru.ico");
    println!("cargo:rerun-if-changed={ICON_PATH}");
    let mut resource = winresource::WindowsResource::new();
    resource
        .set_icon(ICON_PATH)
        .set("ProductName", "Maru")
        .set("FileDescription", "Maru Desktop Mail")
        .set("OriginalFilename", "mail-app.exe")
        .set("FileVersion", env!("CARGO_PKG_VERSION"))
        .set("ProductVersion", env!("CARGO_PKG_VERSION"));
    resource.compile()?;
    Ok(())
}
