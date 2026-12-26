//! Veri çalan dosyaların saklandığı klasörleri dolaşır ve değişen dosyaların içine bakar.
//! Discord veya tarayıcı verilerinin kendisini hiç okumaz.

use super::{from_wide, long_path, process, sign, wide};
use crate::cmdline::{base_name, extension, tokens};
use crate::content::{ARCHIVES, PROGRAMS, SCRIPTS, analyse};
use crate::model::{Reason, Signature};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::RestartManager::*;
use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_LOWEST};
use windows::Win32::UI::Shell::*;
use windows::core::{GUID, PCWSTR, PWSTR};

/// Bundan büyük dosyalara bakılmaz; hesap çalanlar çok daha küçüktür.
const MAX_FILE: u64 = 200 << 20;
const SKIP_FOLDERS: &[&str] =
    &["node_modules", ".git", "site-packages", ".venv", "venv", "__pycache__", "$recycle.bin"];
const REPARSE_POINT: u32 = 0x400;

/// Discord'un bu dosyadaki tek satırı. Token çalanlar kendi kodunu buraya ekler ve böylece
/// Discord her açıldığında çalışır.
pub const DISCORD_CORE: &str = "module.exports = require('./core.asar');";

pub fn is_discord_core(path: &Path) -> bool {
    path.to_string_lossy().to_lowercase().ends_with(r"\discord_desktop_core\index.js")
}

#[derive(Default)]
pub struct Contents {
    /// Yalnızca işaret bulunan dosyalar.
    pub found: HashMap<String, Vec<Reason>>,
    /// İlk tur bittiyse, bugüne kadar içine bakılmış dosya sayısı.
    pub checked: Option<usize>,
}

pub type Shared = Arc<Mutex<Contents>>;

pub fn lock(s: &Shared) -> MutexGuard<'_, Contents> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Default)]
pub struct Checked {
    pub files: usize,
    pub found: usize,
    pub skipped: usize,
}

struct Root {
    path: PathBuf,
    depth: usize,
    scripts: bool,
    /// Yalnızca yolunda `mods` klasörü geçen arşivler.
    only_mods: bool,
}

pub struct Scanner {
    shared: Shared,
    seen: HashMap<PathBuf, (u64, u64)>,
}

fn known_folder(id: &GUID) -> Option<PathBuf> {
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let s = p.to_string().ok();
        CoTaskMemFree(Some(p.0 as _));
        s.map(PathBuf::from)
    }
}

fn roots() -> Vec<Root> {
    let mut out = Vec::new();
    let mut add = |path: Option<PathBuf>, depth, scripts, only_mods| {
        if let Some(path) = path.filter(|p| p.is_dir()) {
            out.push(Root { path: long_path(&path), depth, scripts, only_mods });
        }
    };
    let env = |n: &str| std::env::var_os(n).map(PathBuf::from);
    add(known_folder(&FOLDERID_Downloads), 4, true, false);
    add(known_folder(&FOLDERID_Desktop), 3, true, false);
    add(known_folder(&FOLDERID_Documents), 2, true, false);
    add(env("APPDATA").map(|p| p.join(r"Microsoft\Windows\Start Menu\Programs\Startup")), 2, true, false);
    add(env("TEMP"), 2, false, false);
    add(env("APPDATA"), 2, false, false);
    add(env("LOCALAPPDATA"), 2, false, false);
    for launcher in [
        ".minecraft",
        ".tlauncher",
        ".sklauncher",
        ".feather",
        "PrismLauncher",
        "MultiMC",
        "ModrinthApp",
        "com.modrinth.theseus",
        "ATLauncher",
        "gdlauncher_next",
    ] {
        add(env("APPDATA").map(|p| p.join(launcher)), 6, false, true);
    }
    for launcher in [".lunarclient", ".feather", "curseforge"] {
        add(env("USERPROFILE").map(|p| p.join(launcher)), 6, false, true);
    }
    // Başka yere kurulmuş oyunlar: çalışan Minecraft kendi klasörünü komut satırında söyler.
    for p in process::list().unwrap_or_default() {
        let args = p.cmdline.as_deref().map(tokens).unwrap_or_default();
        if let Some(w) = args.windows(2).find(|w| w[0] == "--gameDir") {
            add(Some(PathBuf::from(&w[1]).join("mods")), 3, false, true);
        }
    }
    out
}

fn wanted(path: &Path, r: &Root) -> bool {
    let s = path.to_string_lossy().to_lowercase();
    let ext = extension(&s);
    let ext = ext.as_str();
    if r.only_mods {
        return ARCHIVES.contains(&ext) && s.contains(r"\mods\");
    }
    ARCHIVES.contains(&ext) || ext == "exe" || ext == "scr" || r.scripts && SCRIPTS.contains(&ext)
}

fn walk(dir: &Path, depth: usize, wanted: &dyn Fn(&Path) -> bool, out: &mut HashSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        // Dizin girdisinden okunur; dosyayı açmaz, bağlantıları izlemez.
        let Ok(meta) = e.metadata() else { continue };
        let path = e.path();
        if meta.is_dir() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            if depth > 1 && meta.file_attributes() & REPARSE_POINT == 0 && !SKIP_FOLDERS.contains(&name.as_str()) {
                walk(&path, depth - 1, wanted, out);
            }
        } else if meta.is_file() && wanted(&path) {
            out.insert(path);
        }
    }
}

fn discord_cores() -> Vec<PathBuf> {
    let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) else { return vec![] };
    let children = |p: &Path, prefix: &str| -> Vec<PathBuf> {
        let list = fs::read_dir(p).into_iter().flatten().flatten().map(|e| e.path());
        list.filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with(prefix))).collect()
    };
    ["Discord", "DiscordCanary", "DiscordPTB", "DiscordDevelopment"]
        .iter()
        .flat_map(|d| children(&local.join(d), "app-"))
        .flat_map(|app| children(&app.join("modules"), "discord_desktop_core"))
        .map(|m| m.join(r"discord_desktop_core\index.js"))
        .filter(|p| p.is_file())
        .collect()
}

fn discord_reasons(data: &[u8]) -> Vec<Reason> {
    let text = String::from_utf8_lossy(data);
    let text = text.trim();
    let normal = |c: &str| c.trim().trim_end_matches(';').replace('"', "'") == DISCORD_CORE.trim_end_matches(';');
    // BetterDiscord kullanıcının bilerek kurduğu bir eklentidir ve tek satırla buradan yüklenir.
    let better = text.len() < 600 && text.to_lowercase().contains("betterdiscord.asar");
    let mut out = analyse("index.js", data);
    if !(normal(text) || better) {
        out.insert(0, Reason::DiscordInjected);
    }
    out
}

impl Scanner {
    pub fn new(shared: Shared) -> Scanner {
        Scanner { shared, seen: HashMap::new() }
    }

    /// Sürekli çalışan, en düşük öncelikli iş parçacığı.
    pub fn spawn(shared: Shared) {
        std::thread::spawn(move || {
            unsafe {
                let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST);
            }
            let mut s = Scanner::new(shared);
            loop {
                let start = Instant::now();
                s.pass();
                let walking = (start.elapsed() * 50).min(Duration::from_secs(300));
                // Klasörler çok kalabalıksa daha seyrek dolaş.
                std::thread::sleep(walking.max(Duration::from_secs(60)));
            }
        });
    }

    /// Bütün klasörleri dolaşır; yalnızca yeni ya da değişmiş dosyaları okur.
    pub fn pass(&mut self) {
        let mut files = HashSet::new();
        for r in roots() {
            walk(&r.path, r.depth, &|p| wanted(p, &r), &mut files);
        }
        files.extend(discord_cores());
        // Yeni indirilen bir dosya, sıradaki binlerce eski dosyayı beklemesin.
        let mut order: Vec<&PathBuf> = files.iter().collect();
        order.sort_by_cached_key(|p| std::cmp::Reverse(fs::metadata(p).map(|m| m.creation_time()).unwrap_or(0)));
        for f in order {
            self.file(f);
        }
        self.seen.retain(|p, _| files.contains(p));
        lock(&self.shared).checked = Some(self.seen.len());
    }

    /// Kullanıcının seçtiği dosya ya da klasör.
    pub fn check(&mut self, path: &Path) -> Checked {
        let path = &long_path(path);
        let mut files = HashSet::new();
        if path.is_dir() {
            let any = |p: &Path| {
                let ext = extension(&p.to_string_lossy());
                [ARCHIVES, PROGRAMS, SCRIPTS].iter().any(|l| l.contains(&ext.as_str()))
            };
            walk(path, 8, &any, &mut files);
        } else {
            files.insert(path.to_path_buf());
        }
        let mut out = Checked::default();
        self.seen.clear();
        for f in &files {
            match self.file(f) {
                Some(found) => {
                    out.files += 1;
                    out.found += found as usize;
                }
                None => out.skipped += 1,
            }
        }
        out
    }

    /// Dosyada iz var mı? Okunamadıysa veya çok büyükse `None`.
    fn file(&mut self, path: &Path) -> Option<bool> {
        let key = path.to_string_lossy().into_owned();
        let meta = fs::metadata(path).ok()?;
        let stamp = (meta.last_write_time(), meta.file_size());
        if self.seen.get(path) == Some(&stamp) {
            return Some(lock(&self.shared).found.contains_key(&key));
        }
        if meta.file_size() > MAX_FILE {
            return None;
        }
        let ext = extension(&key);
        let program = PROGRAMS.contains(&ext.as_str());
        // İmzası geçerli programların (tarayıcılar, parola yöneticileri) bu verileri okuması olağandır.
        let reasons = if program && matches!(sign::check(&key), Signature::Trusted { .. }) {
            vec![]
        } else {
            let data = fs::read(path).ok()?;
            if is_discord_core(path) { discord_reasons(&data) } else { analyse(&key, &data) }
        };
        self.seen.insert(path.to_path_buf(), stamp);
        let found = !reasons.is_empty();
        let mut shared = lock(&self.shared);
        if found {
            shared.found.insert(key, reasons);
        } else {
            shared.found.remove(&key);
        }
        Some(found)
    }
}

/// Dosyayı açık tutan süreçler (Windows Yeniden Başlatma Yöneticisi'ne sorulur).
pub fn holders(path: &str) -> Vec<u32> {
    let mut session = 0u32;
    let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    unsafe {
        if RmStartSession(&mut session, None, PWSTR(key.as_mut_ptr())) != ERROR_SUCCESS {
            return vec![];
        }
        let wpath = wide(path);
        let mut out = Vec::new();
        if RmRegisterResources(session, Some(&[PCWSTR(wpath.as_ptr())]), None, None) == ERROR_SUCCESS {
            let mut list = vec![RM_PROCESS_INFO::default(); 16];
            for _ in 0..3 {
                let (mut need, mut have, mut why) = (0u32, list.len() as u32, 0u32);
                let e = RmGetList(session, &mut need, &mut have, Some(list.as_mut_ptr()), &mut why);
                if e == ERROR_SUCCESS {
                    out = list[..have as usize].iter().map(|p| p.Process.dwProcessId).collect();
                } else if e == ERROR_MORE_DATA {
                    list.resize(need as usize + 4, RM_PROCESS_INFO::default());
                    continue;
                }
                break;
            }
        }
        let _ = RmEndSession(session);
        out
    }
}

/// Öndeki pencere bizimse tutamacı. Dosya seçme penceresine sahip olarak verilir; böylece
/// o açıkken ana pencere tıklanamaz ve ikinci bir seçme penceresi açılamaz.
pub fn own_foreground_window() -> Option<isize> {
    use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
    unsafe {
        let h = GetForegroundWindow();
        let mut pid = 0;
        GetWindowThreadProcessId(h, Some(&mut pid));
        (pid == std::process::id()).then_some(h.0 as isize)
    }
}

/// Windows'un dosya seçme penceresi. Kullanıcı vazgeçerse `None`.
pub fn pick_file(owner: Option<isize>) -> Option<PathBuf> {
    use windows::Win32::System::Com::*;
    unsafe {
        let com = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let pick = || -> windows::core::Result<PathBuf> {
            let d: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
            d.Show(owner.map(|h| windows::Win32::Foundation::HWND(h as _)))?;
            let name = d.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
            let path = from_wide(name.as_wide());
            CoTaskMemFree(Some(name.0 as _));
            Ok(PathBuf::from(path))
        };
        let r = pick().ok();
        if com.is_ok() {
            CoUninitialize();
        }
        r
    }
}

/// Java, mod dosyalarını oyun boyunca açık tutar.
pub fn is_java(process: &str) -> bool {
    matches!(base_name(process).to_lowercase().as_str(), "java.exe" | "javaw.exe")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discord_core_file() {
        assert!(discord_reasons(DISCORD_CORE.as_bytes()).is_empty());
        assert!(discord_reasons(b"module.exports = require(\"./core.asar\")\r\n").is_empty());
        assert!(discord_reasons(br#"require("C:\\Users\\a\\AppData\\Roaming\\BetterDiscord\\data\\betterdiscord.asar"); module.exports = require("./core.asar");"#).is_empty());
        let r = discord_reasons(format!("{DISCORD_CORE} eval(atob('x'))").as_bytes());
        assert_eq!(r, vec![Reason::DiscordInjected]);
    }
}
