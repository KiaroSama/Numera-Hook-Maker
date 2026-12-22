fn main() {
    println!("cargo:rerun-if-changed=../../assets/logo.ico");
    println!("cargo:rerun-if-changed=../../assets/logo.png");

    #[cfg(windows)]
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/logo.ico");
        res.set("ProductName", "Numera Hook Maker");
        res.set("FileDescription", "Numera Hook Maker");
        res.set("CompanyName", "KiaroSama");
        res.set("OriginalFilename", "Numera Hook Maker.exe");
        res.set("InternalName", "numera-hook-maker");
        res.set("LegalCopyright", "KiaroSama");
        if let Err(err) = res.compile() {
            if std::env::var("PROFILE").as_deref() == Ok("release") {
                panic!("Could not compile release Windows resources: {err}");
            }
            println!("cargo:warning=winresource skipped: {err}");
        }
    }
}
