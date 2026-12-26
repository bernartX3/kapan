fn main() {
    println!("cargo:rerun-if-changed=assets/kapan.ico");
    if std::env::var("CARGO_CFG_WINDOWS").is_ok() {
        let mut r = winresource::WindowsResource::new();
        r.set_icon("assets/kapan.ico");
        r.set("ProductName", "Kapan");
        r.set("FileDescription", "Kapan");
        r.compile().expect("simge ve sürüm bilgisi eklenemedi");
    }
}
