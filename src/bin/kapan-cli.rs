//! Tek seferlik, salt okunur tarama: `kapan-cli [--json] [dosya ...]`

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    use kapan::text::{self, Lang};
    use kapan::win::{
        collect::Collector,
        files::{self, Scanner},
        store::Store,
        turkish_ui,
    };

    let (flags, paths): (Vec<_>, Vec<_>) =
        std::env::args_os().skip(1).partition(|a| a.to_string_lossy().starts_with("--"));
    if flags.iter().any(|f| f != "--json") {
        eprintln!("kullanım / usage: kapan-cli [--json] [dosya veya klasör / file or folder ...]");
        std::process::exit(2);
    }
    let json = !flags.is_empty();
    let config = Store::default_location()?.config();
    let lang = config.lang.unwrap_or(if turkish_ui() { Lang::Tr } else { Lang::En });
    let mut collector = Collector::default();
    let mut scanner = Scanner::new(collector.contents.clone());
    if paths.is_empty() {
        eprintln!("{}", lang.pick("Dosyaların içine bakılıyor…", "Looking inside files…"));
        scanner.pass();
    }
    let mut unread = 0;
    for p in &paths {
        unread += scanner.check(&std::path::absolute(p)?).skipped;
    }
    if unread > 0 {
        eprintln!("{unread} {}", lang.pick("dosya okunamadı veya çok büyük", "file(s) unreadable or too large"));
    }
    let mut found = collector.scan(&config)?;
    if !paths.is_empty() {
        // Dosya sorulduysa sistemin geri kalanını karıştırma.
        let asked = files::lock(&collector.contents);
        found.retain(|f| f.file.as_ref().is_some_and(|p| asked.found.contains_key(p)));
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&found)?);
        return Ok(());
    }
    if found.is_empty() {
        println!("{}", lang.pick("Şüpheli bir şey bulunamadı.", "Nothing suspicious found."));
    }
    for f in &found {
        println!("[{}] {} ({}/100)", text::level(f.level, lang), f.name, f.score);
        println!("  {}", f.file.as_deref().unwrap_or("-"));
        for r in &f.reasons {
            println!("  - {}", text::reason(r, lang));
        }
        for a in &f.autoruns {
            println!("  * {}", text::autorun(&a.kind, lang));
        }
        println!();
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Kapan yalnızca Windows'ta çalışır.");
}
