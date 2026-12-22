fn main() {
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/setup.slint", config)
        .expect("Failed to compile Slint installer UI (ui/setup.slint)");

    #[cfg(windows)]
    {
        let icon_path = "../../assets/icons/nova-archive.ico";
        if std::path::Path::new(icon_path).exists() {
            let mut res = winresource::WindowsResource::new();
            res.set_icon(icon_path);
            res.set("ProductName", "NOVA Archive Setup");
            res.set("CompanyName", "SaBou");
            res.set(
                "FileDescription",
                "NOVA Archive v0.1.0 — 64-bit Windows Setup & Uninstaller",
            );
            res.set(
                "LegalCopyright",
                "All Rights Reserved © SaBou | جميع الحقوق محفوظة © SaBou",
            );
            res.set("OriginalFilename", "NOVA-Archive-Setup-0.1.0-x64.exe");
            res.set("FileVersion", "0.1.0.0");
            res.set("ProductVersion", "0.1.0.0");
            if let Err(e) = res.compile() {
                println!("cargo:warning=winresource embedding skipped: {e}");
            }
        }
    }
}
