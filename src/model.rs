//! Kuralların üzerinde çalıştığı veri yapıları. Burada Windows çağrısı yoktur.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

#[derive(Debug, Clone, Default)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    /// Dosya adı, örn. `svchost.exe`.
    pub name: String,
    /// Tam yol. Korumalı süreçlerde okunamayabilir.
    pub path: Option<String>,
    pub cmdline: Option<String>,
    /// Oluşturulma zamanı (FILETIME). PID'nin başka sürece geçip geçmediğini anlamak için.
    pub started: u64,
}

#[derive(Debug, Clone)]
pub struct Conn {
    pub pid: u32,
    pub remote: IpAddr,
    pub port: u16,
    pub established: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Hive {
    CurrentUser,
    LocalMachine,
}

/// Windows ile birlikte başlamanın yolları; geri almak için gereken adresi de taşır.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AutorunKind {
    RunKey {
        hive: Hive,
        subkey: String,
        value: String,
        wow64: bool,
    },
    StartupFile {
        path: String,
    },
    Task {
        path: String,
    },
    Service {
        name: String,
    },
    /// Winlogon altındaki Shell/Userinit değerleri.
    Winlogon {
        hive: Hive,
        value: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Autorun {
    pub kind: AutorunKind,
    pub label: String,
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Signature {
    Trusted {
        publisher: String,
    },
    /// İmza var ama sertifikaya güvenilmiyor (süresi geçmiş, kendinden imzalı vb.).
    Untrusted,
    /// Dosya imzalandıktan sonra değiştirilmiş.
    Tampered,
    Unsigned,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default)]
pub struct FileFacts {
    pub signature: Signature,
    pub hidden: bool,
    pub age_days: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Device {
    Camera,
    Microphone,
}

#[derive(Debug, Clone)]
pub struct CaptureUse {
    pub path: String,
    pub device: Device,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BaitKind {
    Browser,
    Discord,
    Wallet,
    /// Kapan'ın kendi tuzak listesi.
    List,
}

/// Bir programın tuzak dosyaları ya da başka uygulamaların hesap dosyalarını açması. Program çoktan kapanmış olabilir.
#[derive(Debug, Clone, Default)]
pub struct Touch {
    pub proc: Proc,
    /// Anahtar: tuzağın bulunduğu klasör.
    pub baits: BTreeMap<String, BaitKind>,
    /// Gerçek hesap dosyasını açtığı uygulamalar, örn. `Discord`.
    pub secrets: BTreeSet<String>,
}

/// Sistemin tek bir andaki fotoğrafı.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// Küçük harfli, örn. `c:\windows`.
    pub windows_dir: String,
    pub procs: Vec<Proc>,
    pub conns: Vec<Conn>,
    pub autoruns: Vec<Autorun>,
    pub captures: Vec<CaptureUse>,
    pub touches: Vec<Touch>,
    /// Anahtar: küçük harfli tam yol.
    pub files: HashMap<String, FileFacts>,
    /// Dosyaların içinde bulunan çalma işaretleri (bkz. `content`). Anahtar: tam yol.
    pub contents: HashMap<String, Vec<Reason>>,
    /// `contents` içindeki bir dosyayı açık tutan Java süreçleri.
    pub holders: HashMap<String, Vec<u32>>,
    /// Uzun süredir ya da tekrar tekrar aynı adrese bağlanan sürecler (bkz. `tracker`).
    pub persistent_pids: HashSet<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum Reason {
    Masquerade { name: String },
    Lookalike { imitates: String },
    DoubleExtension,
    ReversedName,
    TamperedSignature,
    UnsignedInUserFolder,
    RunsFromTemp,
    HiddenFile,
    NewFile { days: u64 },
    StartsWithWindows,
    HiddenScriptAutorun,
    RemoteScriptAutorun,
    ScriptAutorun,
    WinlogonHijack,
    DownloadAndRun,
    OfficeSpawnedShell { parent: String },
    HollowedTool,
    ScriptHostOnline,
    TalksToInternet { remote: String },
    PersistentConnection,
    KnownRatPort { port: u16 },
    UsesDevice { device: Device },
    NetSupportOutsideProgramFiles,
    RemoteTool { product: String, connected: bool },
    StealsDiscordToken,
    StealsBrowserPasswords,
    StealsGameAccount,
    ReadsGameSession,
    StealsWallets,
    StealsChatApps,
    SendsDataTo { service: String },
    HidesItsText,
    TakesScreenshots,
    KnownStealer { name: String },
    DiscordInjected,
    InUseBy { process: String },
    TookBait { kinds: Vec<BaitKind>, places: usize },
    OpenedSecrets { apps: Vec<String> },
    MaybeAMod,
}

impl Reason {
    /// Hesap bilgisi çalmayla ilgili mi? Kullanıcıya parola değiştirmesi söylenir.
    pub fn is_theft(&self) -> bool {
        matches!(
            self,
            Reason::StealsDiscordToken
                | Reason::StealsBrowserPasswords
                | Reason::StealsGameAccount
                | Reason::ReadsGameSession
                | Reason::StealsWallets
                | Reason::StealsChatApps
                | Reason::KnownStealer { .. }
                | Reason::DiscordInjected
                | Reason::TookBait { .. }
                | Reason::OpenedSecrets { .. }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Level {
    /// Yasal uzaktan erişim programı: zararlı değil ama kullanıcı bilmeli.
    Notice,
    Suspicious,
    Danger,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcRef {
    pub pid: u32,
    pub started: u64,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Taramalar arasında aynı bulguyu eşleştirmek için sabit anahtar.
    pub key: String,
    pub name: String,
    /// Suçlanan dosya. Windows'un kendi aracı kötüye kullanılıyorsa `None`.
    pub file: Option<String>,
    /// Yalnızca imzası doğrulanmışsa dolu.
    pub publisher: Option<String>,
    pub procs: Vec<ProcRef>,
    pub autoruns: Vec<Autorun>,
    pub reasons: Vec<Reason>,
    pub score: u32,
    pub level: Level,
}
