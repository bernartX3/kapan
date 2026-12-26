//! Dosyaları ÇALIŞTIRMADAN açar ve hesap çalan koda özgü izleri arar.
//!
//! Tek bir iz suçlamaya yetmez: bir müzik botu da webhook kullanır. Bulgu ancak "neyi
//! alıyor" ve "nereye yolluyor" birleşince ya da alınan şey kendi başına açıklayıcıysa çıkar.

use crate::cmdline::extension;
use crate::model::Reason;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind};
use std::io::{Cursor, Read};
use std::sync::LazyLock;

/// Bir arşivden açılacak toplam veri; zip bombalarına karşı.
const MAX_TOTAL: u64 = 400 << 20;
const MAX_ENTRY: u64 = 64 << 20;
const MAX_ENTRIES: usize = 60_000;
const MAX_DEPTH: usize = 3;

/// Desenleri derleme sırasında maskeler. Yoksa Kapan'ın kendi dosyası, içinde bu yazılar
/// geçtiği için hem kendisine hem de antivirüslere veri çalan program gibi görünürdü.
const MASK: u8 = 0x5C;
pub(crate) const fn mask<const N: usize>(s: &[u8; N]) -> [u8; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = s[i] ^ MASK;
        i += 1;
    }
    out
}

pub(crate) fn unmask(s: &[u8]) -> String {
    s.iter().map(|b| (b ^ MASK) as char).collect()
}

macro_rules! patterns {
    ($($name:ident = $text:literal),* $(,)?) => {
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        #[derive(Clone, Copy)]
        enum P { $($name),* }
        const PATTERNS: &[&[u8]] = &[$({ const M: &[u8] = &mask($text); M }),*];
    };
}

// Büyük/küçük harf fark etmez; `/` ayrıca `\` ve `\\` olarak da aranır.
patterns! {
    DiscordWord = b"discord",
    LevelDbPath = b"Local Storage/leveldb",
    LocalStorage = b"local storage",
    LevelDb = b"leveldb",
    // Discord'un şifreli token'larının başındaki sabit yazı.
    TokenPrefix = b"dQw4w9WgXcQ:",
    LoginData = b"Login Data",
    PasswordValue = b"password_value",
    EncryptedKey = b"encrypted_key",
    OsCrypt = b"os_crypt",
    Dpapi = b"cryptunprotectdata",
    JnaCrypt = b"crypt32util",
    FirefoxLogins = b"logins.json",
    FirefoxKeys = b"key4.db",
    LauncherAccounts = b"launcher_accounts.json",
    LauncherMsa = b"launcher_msa_credentials",
    EssentialAccounts = b"microsoft_accounts.json",
    SessionFabric = b"method_1674",
    SessionForge = b"func_148254_d",
    SessionForgeId = b"func_111286_b",
    SessionNew = b"m_92547_",
    Exodus = b"exodus.wallet",
    WalletDat = b"wallet.dat",
    Electrum = b"electrum/wallets",
    MetaMask = b"nkbihfbeogaeaoehlefnkodbefgpgknn",
    TelegramData = b"telegram desktop/tdata",
    SteamLogins = b"loginusers.vdf",
    Webhook = b"discord.com/api/webhooks",
    WebhookOld = b"discordapp.com/api/webhooks",
    TelegramBot = b"api.telegram.org/bot",
    Gofile = b"gofile.io/uploadfile",
    ScreenCapture = b"createscreencapture",
    NekoClient = b"dev/neko/nekoclient",
    NekoClientDot = b"dev.neko.nekoclient",
    FakeWebGl = b"libwebgl64.jar",
}

/// Bir metin biriminde (sınıf, betik, program) görülen desenler, bit kümesi olarak.
#[derive(Clone, Copy, Default)]
struct Marks {
    bits: u64,
    /// Discord'un token sakladığı klasörün yolu.
    discord_path: bool,
    /// En az bir iz ters çevrilmiş ya da base64 ile saklanmış.
    hidden: bool,
}
impl Marks {
    fn has(self, p: P) -> bool {
        self.bits >> p as u32 & 1 == 1
    }
    fn any(self, list: &[P]) -> bool {
        list.iter().any(|p| self.has(*p))
    }
}

/// Temiz bir programın ters çevirip ya da base64 ile saklamasının anlamı olmayan yazılar.
const WORTH_HIDING: &[P] = &[
    P::Webhook,
    P::WebhookOld,
    P::TelegramBot,
    P::LevelDbPath,
    P::TokenPrefix,
    P::LoginData,
    P::LauncherAccounts,
    P::NekoClient,
    P::NekoClientDot,
];

/// `text`, daha uzun bir yazının ortasındayken base64 içinde nasıl görünür? Üç olası
/// hizalamanın her biri için, komşu harflerden etkilenmeyen kısım.
fn base64_forms(text: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    (0..3).map(move |shift| {
        let bytes: Vec<u8> = std::iter::repeat_n(0, shift).chain(text.iter().copied()).collect();
        let bit = |i: usize| (bytes[i / 8] >> (7 - i % 8) & 1) as usize;
        let first = (shift * 8).div_ceil(6);
        (first..bytes.len() * 8 / 6).map(|c| ALPHABET[(c * 6..c * 6 + 6).fold(0, |n, i| n << 1 | bit(i))]).collect()
    })
}

struct Variant {
    pattern: u32,
    hidden: bool,
}

/// Bütün yazılar ve gizlenmiş halleri tek geçişte aranır.
static MATCHER: LazyLock<(AhoCorasick, Vec<Variant>)> = LazyLock::new(|| {
    let (mut needles, mut variants) = (Vec::new(), Vec::new());
    let mut add = |needle: Vec<u8>, pattern: u32, hidden: bool| {
        // .NET ve Windows programları yazıları UTF-16 olarak saklar.
        needles.push(needle.iter().flat_map(|b| [*b, 0]).collect());
        needles.push(needle);
        variants.extend([Variant { pattern, hidden }, Variant { pattern, hidden }]);
    };
    for (i, masked) in PATTERNS.iter().enumerate() {
        let i = i as u32;
        let text: String = masked.iter().map(|b| (b ^ MASK) as char).collect();
        let mut forms = vec![text.clone()];
        if text.contains('/') {
            forms.push(text.replace('/', "\\"));
            forms.push(text.replace('/', "\\\\"));
        }
        for f in forms.into_iter().map(String::into_bytes) {
            if WORTH_HIDING.iter().any(|p| *p as u32 == i) {
                add(f.iter().rev().copied().collect(), i, true);
                base64_forms(&f).for_each(|b| add(b, i, true));
            }
            add(f, i, false);
        }
    }
    let ac = AhoCorasickBuilder::new()
        .kind(Some(AhoCorasickKind::DFA))
        .ascii_case_insensitive(true)
        .build::<_, Vec<u8>>(needles);
    (ac.expect("sabit desenler"), variants)
});

/// Büyük dosyalarda ilgisiz yazılar tesadüfen bir arada bulunur; bu uzaklık içinde aranır.
const NEAR: usize = 1024;
const SMALL: usize = 256 << 10;

fn marks(data: &[u8]) -> Marks {
    let (ac, variants) = &*MATCHER;
    let mut m = Marks::default();
    let (mut discord, mut path) = (None, None);
    for f in ac.find_overlapping_iter(data) {
        let v = &variants[f.pattern().as_usize()];
        let p = v.pattern;
        m.bits |= 1 << p;
        m.hidden |= v.hidden;
        if p == P::DiscordWord as u32 {
            discord = Some(f.start());
        } else if p == P::LevelDbPath as u32 {
            path = Some(f.start());
        } else {
            continue;
        }
        m.discord_path |= matches!((discord, path), (Some(d), Some(p)) if d.abs_diff(p) <= NEAR);
    }
    let loose = m.has(P::DiscordWord) && (m.has(P::LevelDbPath) || m.has(P::LocalStorage) && m.has(P::LevelDb));
    m.discord_path |= data.len() <= SMALL && loose;
    m
}

#[derive(Default)]
struct Evidence {
    discord: bool,
    browser: bool,
    accounts: bool,
    session: bool,
    wallets: bool,
    chats: bool,
    screenshots: bool,
    neko: bool,
    hidden: bool,
    sends_to: Option<&'static str>,
}

impl Evidence {
    fn add(&mut self, m: Marks) {
        self.discord |= m.has(P::TokenPrefix) || m.discord_path;
        let decrypts = [P::EncryptedKey, P::OsCrypt, P::Dpapi, P::JnaCrypt];
        self.browser |= m.has(P::LoginData) && (m.has(P::PasswordValue) || m.any(&decrypts))
            || m.has(P::FirefoxLogins) && m.has(P::FirefoxKeys);
        self.accounts |= m.any(&[P::LauncherAccounts, P::LauncherMsa, P::EssentialAccounts]);
        self.session |= m.any(&[P::SessionFabric, P::SessionForge, P::SessionForgeId, P::SessionNew]);
        let wallets = [P::Exodus, P::WalletDat, P::Electrum, P::MetaMask];
        self.wallets |= wallets.iter().filter(|p| m.has(**p)).count() >= 2;
        self.chats |= m.any(&[P::TelegramData, P::SteamLogins]);
        self.screenshots |= m.has(P::ScreenCapture);
        self.hidden |= m.hidden;
        self.neko |= m.any(&[P::NekoClient, P::NekoClientDot, P::FakeWebGl]);
        if m.any(&[P::Webhook, P::WebhookOld]) {
            self.sends_to = Some("Discord webhook");
        } else if m.has(P::TelegramBot) {
            self.sends_to = self.sends_to.or(Some("Telegram"));
        } else if m.has(P::Gofile) {
            self.sends_to = self.sends_to.or(Some("Gofile"));
        }
    }

    fn reasons(self) -> Vec<Reason> {
        // Hesap yöneten temiz modlar kendi hesap dosyasını okur; suç, onu bir yere yollamaktır.
        let accounts = self.accounts && self.sends_to.is_some();
        let steals = self.discord || self.browser || accounts || self.wallets || self.chats || self.neko;
        // Oturumu okumak ya da webhook tek başına pek çok temiz modda vardır.
        if !(steals || self.hidden || self.session && self.sends_to.is_some()) {
            return vec![];
        }
        let mut out = Vec::new();
        let mut push = |on: bool, r: Reason| {
            if on {
                out.push(r);
            }
        };
        push(self.neko, Reason::KnownStealer { name: "Fractureiser".into() });
        push(self.discord, Reason::StealsDiscordToken);
        push(self.browser, Reason::StealsBrowserPasswords);
        push(self.accounts, Reason::StealsGameAccount);
        push(self.wallets, Reason::StealsWallets);
        push(self.chats, Reason::StealsChatApps);
        push(self.session, Reason::ReadsGameSession);
        push(self.hidden, Reason::HidesItsText);
        push(self.screenshots, Reason::TakesScreenshots);
        if let Some(s) = self.sends_to {
            out.push(Reason::SendsDataTo { service: s.into() });
        }
        out
    }
}

pub const ARCHIVES: &[&str] = &["jar", "zip"];
pub const PROGRAMS: &[&str] = &["exe", "scr", "dll"];
pub const SCRIPTS: &[&str] = &["js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "bat", "cmd", "py", "pyw"];

/// Dosyanın içeriğine bakar. `name` yalnızca türü anlamak için kullanılır.
pub fn analyse(name: &str, data: &[u8]) -> Vec<Reason> {
    let mut e = Evidence::default();
    let mut budget = MAX_TOTAL;
    visit(name, data, 0, &mut budget, &mut e);
    e.reasons()
}

fn visit(name: &str, data: &[u8], depth: usize, budget: &mut u64, e: &mut Evidence) {
    let ext = extension(name);
    if data.starts_with(b"\xCA\xFE\xBA\xBE") {
        if let Some(text) = class_strings(data) {
            e.add(marks(&text));
        }
    } else if data.starts_with(b"PK\x03\x04") {
        if depth < MAX_DEPTH {
            archive(data, depth, budget, e);
        }
    } else if data.starts_with(b"MZ") {
        e.add(marks(data));
        for script in pyinstaller_scripts(data, budget) {
            e.add(marks(&script));
        }
    } else if SCRIPTS.contains(&ext.as_str()) {
        e.add(marks(&utf8_from_any(data)));
    }
}

fn archive(data: &[u8], depth: usize, budget: &mut u64, e: &mut Evidence) {
    let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(data)) else { return };
    for i in 0..zip.len().min(MAX_ENTRIES) {
        // Şifreli veya bozuk girdiler atlanır, kalanına bakılmaya devam edilir.
        let Ok(entry) = zip.by_index(i) else { continue };
        let Ok(name) = entry.name().map(|n| n.into_owned()) else { continue };
        let ext = extension(&name);
        // "a.class/" gibi klasör taklidi yapan adlar da okunur; ayrım içeriğe göre yapılır.
        let known = [ARCHIVES, PROGRAMS, SCRIPTS].iter().any(|l| l.contains(&ext.as_str()));
        if !known && !ext.starts_with("class") && ext != "dat" && ext != "bin" && !ext.is_empty() {
            continue;
        }
        let limit = MAX_ENTRY.min(*budget);
        let mut buf = Vec::new();
        let _ = entry.take(limit).read_to_end(&mut buf);
        *budget -= buf.len() as u64;
        visit(&name, &buf, depth + 1, budget, e);
        if *budget == 0 {
            return;
        }
    }
}

/// Java sınıfının sabit havuzundaki bütün yazıları satır satır birleştirir.
fn class_strings(data: &[u8]) -> Option<Vec<u8>> {
    let u16_at = |i: usize| Some(u16::from_be_bytes(data.get(i..i + 2)?.try_into().ok()?) as usize);
    let count = u16_at(8)?;
    let (mut at, mut i, mut out) = (10, 1, Vec::new());
    while i < count {
        at += match *data.get(at)? {
            1 => {
                let len = u16_at(at + 1)?;
                out.extend_from_slice(data.get(at + 3..at + 3 + len)?);
                out.push(b'\n');
                3 + len
            }
            7 | 8 | 16 | 19 | 20 => 3,
            15 => 4,
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => 5,
            // long ve double havuzda iki yer kaplar.
            5 | 6 => {
                i += 1;
                9
            }
            _ => return None,
        };
        i += 1;
    }
    Some(out)
}

/// PyInstaller ile exe yapılmış Python programının ana betikleri. Discord token çalanların
/// çoğu böyle paketlenir ve betik sıkıştırılmış olduğu için dışarıdan görünmez.
fn pyinstaller_scripts(data: &[u8], budget: &mut u64) -> Vec<Vec<u8>> {
    const MAGIC: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
    let u32_at = |i: usize| Some(u32::from_be_bytes(data.get(i..i + 4)?.try_into().ok()?) as usize);
    let mut out = Vec::new();
    let tail = data.len().saturating_sub(1 << 20);
    let Some(cookie) = data[tail..].windows(8).rposition(|w| w == MAGIC).map(|p| p + tail) else { return out };
    let mut read = || {
        // Kurabiye 88 bayttır (Python 2.0 öncesi biçimde 24); arşivin sonu orasıdır.
        let end = if data.len() - cookie >= 88 { cookie + 88 } else { cookie + 24 };
        let start = end.checked_sub(u32_at(cookie + 8)?)?;
        let mut at = start.checked_add(u32_at(cookie + 12)?)?;
        let toc_end = at.checked_add(u32_at(cookie + 16)?)?;
        while at < toc_end {
            let size = u32_at(at)?;
            let (pos, len) = (start.checked_add(u32_at(at + 4)?)?, u32_at(at + 8)?);
            let (packed, kind) = (*data.get(at + 16)?, *data.get(at + 17)?);
            if kind == b's' {
                let raw = data.get(pos..pos.checked_add(len)?)?;
                let limit = MAX_ENTRY.min(*budget) as usize;
                let script = if packed == 1 {
                    miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(raw, limit).unwrap_or_default()
                } else {
                    raw.to_vec()
                };
                *budget -= (script.len() as u64).min(*budget);
                out.push(script);
            }
            if size < 18 {
                return None;
            }
            at += size;
        }
        Some(())
    };
    let _ = read();
    out
}

/// Not Defteri'nin UTF-16 kaydettiği betikler için.
fn utf8_from_any(data: &[u8]) -> Vec<u8> {
    match data {
        [0xFF, 0xFE, rest @ ..] => {
            let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
            String::from_utf16_lossy(&units).into_bytes()
        }
        _ => data.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Level;
    use crate::rules::{DANGER, SUSPICIOUS, weight};
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    /// Yalnızca verilen yazıları taşıyan, hiçbir şey yapmayan bir Java sınıfı.
    fn class(strings: &[&str]) -> Vec<u8> {
        let mut c = b"\xCA\xFE\xBA\xBE\0\0\0\x34".to_vec();
        // +1 havuz kuralı, +2 araya konan long (iki yer kaplar)
        c.extend((strings.len() as u16 + 3).to_be_bytes());
        c.push(5);
        c.extend([0; 8]);
        for s in strings {
            c.push(1);
            c.extend((s.len() as u16).to_be_bytes());
            c.extend(s.as_bytes());
        }
        c
    }
    fn jar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (n, d) in files {
            z.start_file(*n, SimpleFileOptions::default()).unwrap();
            z.write_all(d).unwrap();
        }
        z.finish().unwrap().into_inner()
    }
    fn level(name: &str, data: &[u8]) -> Option<Level> {
        match analyse(name, data).iter().map(weight).sum::<u32>() {
            s if s >= DANGER => Some(Level::Danger),
            s if s >= SUSPICIOUS => Some(Level::Suspicious),
            _ => None,
        }
    }
    const HOOK: &str = "https://discord.com/api/webhooks/1/x";

    #[test]
    fn mod_stealing_discord_token() {
        let c = class(&["discord", "Local Storage", "leveldb", HOOK]);
        assert_eq!(level("mod.jar", &jar(&[("a/B.class", &c)])), Some(Level::Danger));
    }

    #[test]
    fn mod_sending_minecraft_session() {
        let j = jar(&[("A.class", &class(&["method_1674"])), ("B.class", &class(&[HOOK]))]);
        assert_eq!(level("mod.jar", &j), Some(Level::Suspicious), "izler farklı sınıflarda olsa da birleşir");
    }

    #[test]
    fn stealer_inside_nested_jar() {
        let inner = jar(&[("A.class", &class(&["launcher_accounts.json", HOOK]))]);
        assert_eq!(level("mod.jar", &jar(&[("META-INF/jars/x.jar", &inner)])), Some(Level::Danger));
    }

    #[test]
    fn hidden_webhook() {
        // base64: https://discord.com/api/webhooks/1/x
        let b64 = "aHR0cHM6Ly9kaXNjb3JkLmNvbS9hcGkvd2ViaG9va3MvMS94";
        let reversed: String = HOOK.chars().rev().collect();
        // Aynı adres, başına bir ve iki harf eklenerek kaydırılmış
        let shifted = [
            "eGh0dHBzOi8vZGlzY29yZC5jb20vYXBpL3dlYmhvb2tzLzEveA==",
            "eHhodHRwczovL2Rpc2NvcmQuY29tL2FwaS93ZWJob29rcy8xL3g=",
        ];
        for s in [b64, &reversed, shifted[0], shifted[1]] {
            let r = analyse("a.jar", &jar(&[("A.class", &class(&[s]))]));
            assert!(
                r.contains(&Reason::HidesItsText) && r.iter().any(|r| matches!(r, Reason::SendsDataTo { .. })),
                "{s}"
            );
        }
    }

    #[test]
    fn fractureiser() {
        assert_eq!(level("m.jar", &jar(&[("A.class", &class(&["dev/neko/nekoclient/Client"]))])), Some(Level::Danger));
    }

    #[test]
    fn python_script_and_utf16_script() {
        let s = r#"p = r"\discord\Local Storage\leveldb"; post("https://discord.com/api/webhooks/1/x")"#;
        assert_eq!(level("a.py", s.as_bytes()), Some(Level::Danger));
        let mut wide = vec![0xFF, 0xFE];
        wide.extend(s.encode_utf16().flat_map(|u| u.to_le_bytes()));
        assert_eq!(level("a.js", &wide), Some(Level::Danger));
    }

    #[test]
    fn dotnet_program_with_utf16_strings() {
        let mut exe = b"MZ....".to_vec();
        for s in ["\\Google\\Chrome\\User Data\\Default\\Login Data", "SELECT password_value", "api.telegram.org/bot1"]
        {
            exe.extend(s.encode_utf16().flat_map(|u| u.to_le_bytes()));
        }
        assert_eq!(level("a.exe", &exe), Some(Level::Danger));
    }

    fn pyinstaller(script: &[u8]) -> Vec<u8> {
        let packed = miniz_oxide::deflate::compress_to_vec_zlib(script, 6);
        let mut toc = Vec::new();
        for n in [26u32, 0, packed.len() as u32, script.len() as u32] {
            toc.extend(n.to_be_bytes());
        }
        toc.extend(b"\x01smain\0\0\0\0");
        let mut exe = b"MZ yukleyici".to_vec();
        exe.extend(&packed);
        exe.extend(&toc);
        exe.extend(b"MEI\x0c\x0b\x0a\x0b\x0e");
        for n in [packed.len() + toc.len() + 88, packed.len(), toc.len(), 312] {
            exe.extend((n as u32).to_be_bytes());
        }
        exe.extend([0; 64]);
        exe
    }

    #[test]
    fn packed_python_program() {
        let s = b"dQw4w9WgXcQ: https://discord.com/api/webhooks/1/x";
        assert_eq!(level("a.exe", &pyinstaller(s)), Some(Level::Danger));
        assert_eq!(level("a.exe", &pyinstaller(b"print('merhaba')")), None);
    }

    #[test]
    fn innocent_files_are_quiet() {
        let c = |s: &[&str]| jar(&[("A.class", &class(s))]);
        assert_eq!(level("m.jar", &c(&["method_1674", "https://sessionserver.mojang.com"])), None, "giriş yapan mod");
        assert_eq!(level("m.jar", &c(&[HOOK])), None, "Discord'a sohbet aktaran mod");
        assert_eq!(level("m.jar", &c(&["discord", "rich presence"])), None);
        assert_eq!(level("bot.py", HOOK.as_bytes()), None);
        assert_eq!(level("m.jar", &c(&["microsoft_accounts.json", "method_1674"])), None, "hesap değiştirici mod");
        // Kendi WebView kaydını okuyan, başka bir yerinde Discord bağlantısı olan büyük program
        let mut app = br"MZ EBWebView\Default\Local Storage\leveldb os_crypt encrypted_key".to_vec();
        app.resize(1 << 20, 0);
        app.extend(b"https://discord.gg/davet");
        assert_eq!(level("app.exe", &app), None);
    }

    #[test]
    fn large_program_with_split_discord_path() {
        let mut exe = b"MZ".to_vec();
        exe.resize(1 << 20, 0);
        exe.extend(br"\discordcanary".iter().flat_map(|b| [*b, 0]));
        exe.extend(b"\0\0");
        exe.extend(br"\Local Storage\leveldb\".iter().flat_map(|b| [*b, 0]));
        assert_eq!(level("a.exe", &exe), Some(Level::Suspicious));
    }

    #[test]
    fn broken_input_does_not_panic() {
        let good = jar(&[("A.class", &class(&["discord", HOOK]))]);
        let exe = pyinstaller(b"x");
        for sample in [&good, &exe, &class(&["a", "b"])] {
            for cut in 0..sample.len() {
                analyse("a.jar", &sample[..cut]);
                let mut flipped = sample.clone();
                flipped[cut] ^= 0xFF;
                analyse("a.exe", &flipped);
            }
        }
    }
}
