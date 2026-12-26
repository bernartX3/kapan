//! Tuzak dosyalar: hesap çalanların baktığı, ama artık kullanılmayan programlara ait
//! klasörlere sahte dosyalar koyar ve bunları kimin açtığını bulur.
//!
//! Aynı yöntemle Discord'un ve tarayıcıların gerçek anahtar dosyalarında da nöbet tutar.
//!
//! Her dosyada bir "oplock" tutulur: Windows, dosyayı açmak isteyen programı biz bırakana
//! kadar bekletir. O anda dosya açma çağrısında takılı duran ve tam bu dosyayı isteyen iş
//! parçacığı aranır. Yönetici
//! izni gerekmez. Erişemediğimiz (yönetici olarak çalışan) programlar tanınamaz.

use super::store::{Store, sha256_file};
use super::{Handle, long_path, process, sign, wide};
use crate::cmdline::base_name;
use crate::content::{mask, unmask};
use crate::model::{BaitKind, Proc, Signature, Touch};
use crate::rules::runs_others_code;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Write};
use std::os::windows::fs::FileTimesExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};
use windows::Win32::Foundation::{ERROR_IO_PENDING, HANDLE, UNICODE_STRING, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Diagnostics::Debug::*;
use windows::Win32::System::IO::{CancelIoEx, DeviceIoControl, OVERLAPPED};
use windows::Win32::System::Threading::*;
use windows::core::{PCWSTR, PWSTR};

windows::core::link!("ntdll.dll" "system" fn NtQuerySystemInformation(class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32);
windows::core::link!("ntdll.dll" "system" fn NtQueryInformationThread(thread: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32);
windows::core::link!("ntdll.dll" "system" fn NtOpenFile(file: *mut HANDLE, access: u32, attributes: *const ObjectAttributes, status: *mut [usize; 2], share: u32, options: u32) -> i32);

pub type Touches = Arc<Mutex<Vec<Touch>>>;

pub fn lock(t: &Touches) -> MutexGuard<'_, Vec<Touch>> {
    t.lock().unwrap_or_else(|e| e.into_inner())
}

/// Diske konmuş bir tuzak. Yalnızca içeriği hâlâ bizim yazdığımızsa silinir.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Placed {
    pub kind: BaitKind,
    /// Bizim oluşturduğumuz en üst klasör; aynı klasördeki tuzaklar tek yer sayılır.
    pub top: String,
    pub path: String,
    pub sha256: String,
}

macro_rules! masked {
    ($($text:literal),* $(,)?) => { &[$({ const M: &[u8] = &mask($text); M }),*] };
}

// Hepsi terk edilmiş programlar: kullanıcı sonradan kurup sahte veriyle karşılaşmasın.
// Yaygın çalıcıların listelerinde ise hâlâ duruyorlar.
const BROWSERS: &[&[u8]] = masked![
    b"Amigo/User Data",
    b"Torch/User Data",
    b"Kometa/User Data",
    b"Orbitum/User Data",
    b"7Star/7Star/User Data",
    b"Sputnik/Sputnik/User Data",
    b"uCozMedia/Uran/User Data",
];
const BROWSER_FILES: &[&[u8]] = masked![b"Local State", b"Default/Login Data", b"Local Storage/leveldb/000003.log"];
const CHAT: &[u8] = &mask(b"Lightcord");
const CHAT_FILES: &[&[u8]] = masked![b"Local State", b"Local Storage/leveldb/000005.log"];
const WALLETS: &[&[u8]] = masked![
    b"bytecoin/wallet.dat",
    b"Armory/wallet.dat",
    b"com.liberty.jaxx/IndexedDB/file__0.indexeddb.leveldb/000003.log",
];

fn random() -> u64 {
    RandomState::new().hash_one(0u8)
}

/// Rastgele `n` tanesi: hangi tuzakların kurulduğu her bilgisayarda ve açılışta değişir.
fn some<'a>(list: &[&'a [u8]], n: usize) -> Vec<&'a [u8]> {
    let mut left = list.to_vec();
    (0..n.min(left.len())).map(|_| left.swap_remove(random() as usize % left.len())).collect()
}

fn content(path: &str) -> Vec<u8> {
    let mut noise = Vec::new();
    while noise.len() < 6000 + (random() % 9000) as usize {
        noise.extend(random().to_le_bytes());
    }
    let mut out = if path.ends_with("Data") { b"SQLite format 3\0".to_vec() } else { vec![] };
    out.extend(noise);
    out
}

/// Kurulacak dosyaları seçer. Üst klasörü zaten var olan programlara dokunmaz.
fn choose(local: &Path, roaming: &Path) -> Vec<(BaitKind, PathBuf, PathBuf)> {
    let mut out = Vec::new();
    let mut add = |kind, base: &Path, folder: &[u8], files: &[&[u8]]| {
        let folder = unmask(folder).replace('/', r"\");
        let top = base.join(folder.split('\\').next().unwrap_or_default());
        if fs::symlink_metadata(&top).is_ok() {
            return;
        }
        if files.is_empty() {
            out.push((kind, top, base.join(folder)));
        } else {
            for f in files {
                out.push((kind, top.clone(), base.join(&folder).join(unmask(f).replace('/', r"\"))));
            }
        }
    };
    for b in some(BROWSERS, 3) {
        add(BaitKind::Browser, local, b, BROWSER_FILES);
    }
    add(BaitKind::Discord, roaming, CHAT, CHAT_FILES);
    for w in some(WALLETS, 2) {
        add(BaitKind::Wallet, roaming, w, &[]);
    }
    out
}

fn write_old(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut f = fs::File::options().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?;
    // Hepsi aynı anda oluşturulmuş görünmesin.
    let day = 86400;
    let changed = SystemTime::now() - Duration::from_secs((3 + random() % 60) * day + random() % day);
    let created = changed - Duration::from_secs((30 + random() % 400) * day);
    f.set_times(fs::FileTimes::new().set_modified(changed).set_accessed(changed).set_created(created))
}

fn place(store: &Store, local: &Path, roaming: &Path) -> io::Result<Vec<Placed>> {
    // Önceki açılış düzgün kapanmadıysa kalanları temizle.
    clear(store)?;
    let (mut list, mut bytes) = (Vec::new(), Vec::new());
    for (kind, top, path) in choose(&long_path(local), &long_path(roaming)) {
        let path = path.to_string_lossy().into_owned();
        let data = content(&path);
        let sha256 = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
        list.push(Placed { kind, top: top.to_string_lossy().into(), path, sha256 });
        bytes.push(data);
    }
    // Yarıda kesilirse bile neyi sileceğimizi bilelim: önce liste, sonra dosyalar.
    store.save_baits(&list)?;
    for (p, data) in list.iter().zip(&bytes) {
        write_old(Path::new(&p.path), data)?;
    }
    Ok(list)
}

/// Tuzakları siler. İçeriği değişmiş dosyalara ve içinde başka şey olan klasörlere dokunmaz.
pub fn clear(store: &Store) -> io::Result<()> {
    let list = store.baits();
    if list.is_empty() {
        return Ok(());
    }
    for p in &list {
        let path = Path::new(&p.path);
        if sha256_file(path).is_ok_and(|h| h == p.sha256) {
            fs::remove_file(path)?;
        }
        for dir in path.ancestors().skip(1).take_while(|d| d.starts_with(&p.top)) {
            // Boş olmayan klasörü Windows silmez.
            if fs::remove_dir(dir).is_err() {
                break;
            }
        }
    }
    store.save_baits(&[])
}

struct Event(Handle);
// Olay tutamaçları iş parçacıkları arasında kullanılabilir.
unsafe impl Send for Event {}
unsafe impl Sync for Event {}

impl Event {
    fn new() -> io::Result<Event> {
        Ok(Event(Handle(unsafe { CreateEventW(None, true, false, PCWSTR::null()) }?)))
    }
    fn set(&self) {
        unsafe {
            let _ = SetEvent(self.0.0);
        }
    }
    fn wait(&self, ms: u32) -> bool {
        unsafe { WaitForSingleObject(self.0.0, ms) == WAIT_OBJECT_0 }
    }
}

/// Çekirdeğin, istek bitene kadar yazabileceği bellek.
#[derive(Default)]
struct Request {
    overlapped: OVERLAPPED,
    input: [u32; 3],
    output: [u32; 6],
}

/// Bir dosya üzerindeki oplock.
struct Trap {
    path: Vec<u16>,
    event: Event,
    request: Box<Request>,
    file: Option<Handle>,
}

impl Trap {
    fn new(path: &str) -> io::Result<Trap> {
        Ok(Trap { path: wide(path), event: Event::new()?, request: Box::default(), file: None })
    }

    /// Dosya şu anda başkasında açıksa başarısız olur; sonra yeniden denenir.
    fn arm(&mut self) -> bool {
        const FSCTL_REQUEST_OPLOCK: u32 = 0x90240;
        const READ_WRITE_HANDLE: u32 = 7;
        self.disarm();
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        // İçeriği okuyamayan bir tutamaç: gerçek hesap dosyalarında da nöbet tutuyoruz.
        let access = FILE_READ_ATTRIBUTES.0;
        let name = PCWSTR(self.path.as_ptr());
        let Ok(h) = (unsafe { CreateFileW(name, access, share, None, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, None) })
        else {
            return false;
        };
        let file = Handle(h);
        // Sürüm 1, uzunluk 12; düzey; "istek" bayrağı.
        self.request.input = [1 | 12 << 16, READ_WRITE_HANDLE, 1];
        self.request.overlapped = OVERLAPPED { hEvent: self.event.0.0, ..Default::default() };
        let r = &mut *self.request;
        let result = unsafe {
            DeviceIoControl(
                file.0,
                FSCTL_REQUEST_OPLOCK,
                Some(r.input.as_ptr().cast()),
                12,
                Some(r.output.as_mut_ptr().cast()),
                24,
                None,
                Some(&mut r.overlapped),
            )
        };
        let pending = result.is_err_and(|e| e.code() == ERROR_IO_PENDING.to_hresult());
        if pending {
            self.file = Some(file);
        }
        pending
    }

    /// Bekleyen isteği bitirir ve dosyayı kapatır; dosyayı açmak isteyen program devam eder.
    fn disarm(&mut self) {
        let Some(file) = self.file.take() else { return };
        unsafe {
            let _ = CancelIoEx(file.0, Some(&self.request.overlapped));
        }
        if !self.event.wait(5000) {
            // Çekirdek hâlâ yazabilir: belleği geri verme.
            std::mem::forget(std::mem::take(&mut self.request));
        }
    }
}

impl Drop for Trap {
    fn drop(&mut self) {
        self.disarm();
    }
}

/// Bir çekirdek çağrısının içinde bekleyen bütün iş parçacıkları: (süreç, iş parçacığı).
fn waiting() -> Vec<(u32, u32)> {
    const PROCESSES: u32 = 5;
    const TOO_SMALL: i32 = 0xC0000004u32 as i32;
    const WAITING: u32 = 5;
    let mut buf = vec![0u64; 1 << 18];
    let len = loop {
        let (size, mut used) = ((buf.len() * 8) as u32, 0);
        match unsafe { NtQuerySystemInformation(PROCESSES, buf.as_mut_ptr().cast(), size, &mut used) } {
            0 => break used as usize,
            TOO_SMALL if buf.len() < 1 << 23 => buf.resize(buf.len() * 2, 0),
            _ => return vec![],
        }
    };
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len.min(buf.len() * 8)) };
    let int = |at: usize| bytes.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    // SYSTEM_PROCESS_INFORMATION (64 bit): 256 bayt başlık, ardından 80 baytlık iş parçacıkları.
    let (mut out, mut at) = (Vec::new(), 0);
    loop {
        for i in 0..int(at + 4) as usize {
            let t = at + 256 + i * 80;
            let (pid, tid, state, reason) = (int(t + 40), int(t + 48), int(t + 68), int(t + 72));
            if state == WAITING && reason == 0 && pid > 4 {
                out.push((pid, tid));
            }
        }
        match int(at) {
            0 => return out,
            next => at += next as usize,
        }
    }
}

/// Bekleyen iş parçacığının içinde olduğu sistem çağrısının numarası.
fn last_call(tid: u32) -> Option<u16> {
    const LAST_SYSTEM_CALL: u32 = 21;
    let h = Handle(unsafe { OpenThread(THREAD_GET_CONTEXT, false, tid) }.ok()?);
    let mut info = [0u64; 3];
    [24, 16]
        .into_iter()
        .any(|len| unsafe {
            NtQueryInformationThread(h.0, LAST_SYSTEM_CALL, info.as_mut_ptr().cast(), len, std::ptr::null_mut()) == 0
        })
        .then_some(info[1] as u16)
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root: HANDLE,
    name: *const UNICODE_STRING,
    attributes: u32,
    descriptor: *const c_void,
    quality: *const c_void,
}

fn nt_open(path: &str) {
    const READ_ATTRIBUTES_AND_DATA: u32 = 0x0012_0089;
    const CASE_INSENSITIVE: u32 = 0x40;
    const SYNCHRONOUS: u32 = 0x20;
    let mut name = wide(&format!(r"\??\{path}"));
    let bytes = ((name.len() - 1) * 2) as u16;
    let text = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: PWSTR(name.as_mut_ptr()) };
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root: HANDLE::default(),
        name: &text,
        attributes: CASE_INSENSITIVE,
        descriptor: std::ptr::null(),
        quality: std::ptr::null(),
    };
    let (mut h, mut status) = (HANDLE::default(), [0usize; 2]);
    if unsafe { NtOpenFile(&mut h, READ_ATTRIBUTES_AND_DATA, &attributes, &mut status, 7, SYNCHRONOUS) } == 0 {
        drop(Handle(h));
    }
}

/// "Dosya aç" çağrılarının bu Windows sürümündeki numaraları. Tablo tutmak yerine kendi
/// dosyamızı kendimize açtırıp bakarız; bu, yöntemin bu bilgisayarda çalıştığını da gösterir.
fn open_calls(store: &Store) -> Vec<u16> {
    let path = store.scratch("deneme.tmp");
    let _ = fs::write(&path, "kapan");
    let name = long_path(&path).to_string_lossy().into_owned();
    let mut out = Vec::new();
    for open in [|p: &str| drop(fs::File::open(p)), nt_open] {
        let Ok(mut trap) = Trap::new(&name) else { continue };
        if !trap.arm() {
            continue;
        }
        let (send, receive) = mpsc::channel();
        let target = name.clone();
        let opener = std::thread::spawn(move || {
            let _ = send.send(unsafe { GetCurrentThreadId() });
            open(&target);
        });
        if let Ok(tid) = receive.recv()
            && trap.event.wait(2000)
        {
            let call = (0..50).find_map(|_| {
                std::thread::sleep(Duration::from_millis(1));
                waiting().iter().any(|w| w.1 == tid).then(|| last_call(tid)).flatten()
            });
            // Numarayı bilmek yetmez; istenen dosyanın adını da okuyabiliyor olmalıyız.
            out.extend(call.filter(|_| wants(std::process::id(), tid, &name)));
        }
        trap.disarm();
        let _ = opener.join();
    }
    let _ = fs::remove_file(&path);
    out
}

/// 16 bayta hizalı olmak zorunda.
#[repr(align(16))]
struct Aligned(CONTEXT);

/// Dosya açma çağrısında bekleyen bu iş parçacığı `path` dosyasını mı istiyor? Çağrıya verilen
/// `OBJECT_ATTRIBUTES`, çağıranın yığınında durur; yalnızca o ve gösterdiği ad okunur.
fn wants(pid: u32, tid: u32, path: &str) -> bool {
    const NAME_AT: usize = 16;
    let Ok(thread) = (unsafe { OpenThread(THREAD_GET_CONTEXT, false, tid) }).map(Handle) else { return false };
    // Kendi sürecimizi dışarıdan açmaya kapattık (bkz. `protect_self`); kendimiz için özel tutamaç gerekir.
    let process = if pid == std::process::id() {
        Ok(unsafe { GetCurrentProcess() })
    } else {
        unsafe { OpenProcess(PROCESS_VM_READ, false, pid) }
    };
    let Ok(process) = process.map(Handle) else { return false };
    let mut context = Aligned(CONTEXT { ContextFlags: CONTEXT_CONTROL_AMD64, ..Default::default() });
    if unsafe { GetThreadContext(thread.0, &mut context.0) }.is_err() {
        return false;
    }
    let read = |at: u64, len: usize| -> Option<Vec<u8>> {
        let mut buf = vec![0u8; len];
        unsafe { ReadProcessMemory(process.0, at as *const c_void, buf.as_mut_ptr().cast(), len, None) }.ok()?;
        Some(buf)
    };
    let long =
        |b: &[u8], at: usize| b.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])));
    // Yığının sonuna gelinebilir; sayfa sayfa oku.
    let (start, mut stack) = (context.0.Rsp & !7, Vec::new());
    while stack.len() < 12 << 10 {
        let at = start + stack.len() as u64;
        match read(at, (0x1000 - (at & 0xfff)) as usize) {
            Some(page) => stack.extend(page),
            None => break,
        }
    }
    let size = size_of::<ObjectAttributes>();
    (0..stack.len().saturating_sub(size)).step_by(8).any(|i| {
        if long(&stack, i) as u32 != size as u32 {
            return false;
        }
        let (root, name) = (long(&stack, i + 8), long(&stack, i + NAME_AT));
        let Some(text) = read(name, 16) else { return false };
        let len = u16::from_le_bytes([text[0], text[1]]) as usize;
        if len == 0 || !len.is_multiple_of(2) {
            return false;
        }
        let Some(bytes) = read(long(&text, 8), len) else { return false };
        let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
        same_file(&String::from_utf16_lossy(&units), root != 0, path)
    })
}

/// `asked`: programın çekirdeğe verdiği ad. Açık bir klasöre göreliyse yalnızca dosya adı bilinir.
fn same_file(asked: &str, relative: bool, path: &str) -> bool {
    let same = |a: &str, b: &str| a.to_lowercase() == b.to_lowercase();
    if relative {
        return same(base_name(asked), base_name(path));
    }
    let plain = [r"\??\", r"\\?\", r"\DosDevices\"].iter().find_map(|p| asked.strip_prefix(p)).unwrap_or(asked);
    // `C:\Users\UZUNAD~1` ya da bağlantı üzerinden de istenmiş olabilir.
    // Yalnızca benziyorsa çöz: ilgisiz bir ağ yolunu beklemeyelim.
    let maybe = plain.contains('~') || same(base_name(plain), base_name(path));
    same(plain, path)
        || maybe && !plain.starts_with("UNC") && same(&long_path(Path::new(plain)).to_string_lossy(), path)
}

/// Kırılan nöbeti bekleyen programları bulur, sonra onları serbest bırakır. Erişemediğimiz
/// programlar (Defender gibi) ve dosyayı yenileyen uygulamanın kendisi burada görünmez.
fn who(trap: &mut Trap, path: &str, calls: &[u16]) -> Vec<Proc> {
    let own = std::process::id();
    let mut pids = BTreeSet::new();
    for turn in 0..4 {
        if turn > 0 {
            std::thread::sleep(Duration::from_millis(2));
        }
        pids = waiting()
            .into_iter()
            .filter(|(pid, tid)| last_call(*tid).is_some_and(|c| calls.contains(&c)) && wants(*pid, *tid, path))
            .map(|(pid, _)| pid)
            .collect();
        if !pids.is_empty() {
            break;
        }
    }
    // Çok kısa yaşayan bir programın bilgisi ancak şimdi, beklerken okunabilir.
    let procs = pids.into_iter().filter(|p| *p != own).filter_map(process::one).collect();
    trap.disarm();
    procs
}

/// Bu uygulamaların şifre çözme anahtarını ya da kayıtlı girişlerini tutan dosyalar. Diskten
/// token veya şifre çalan biri bunları açmak zorundadır. İçlerini okuma iznini bile istemeyiz.
struct Secret {
    app: &'static str,
    roaming: bool,
    path: &'static [u8],
}
const fn secret(app: &'static str, roaming: bool, path: &'static [u8]) -> Secret {
    Secret { app, roaming, path }
}
const SECRETS: &[Secret] = &[
    secret("Discord", true, &mask(b"discord/Local State")),
    secret("Discord PTB", true, &mask(b"discordptb/Local State")),
    secret("Discord Canary", true, &mask(b"discordcanary/Local State")),
    secret("Chrome", false, &mask(b"Google/Chrome/User Data/Local State")),
    secret("Edge", false, &mask(b"Microsoft/Edge/User Data/Local State")),
    secret("Brave", false, &mask(b"BraveSoftware/Brave-Browser/User Data/Local State")),
    secret("Vivaldi", false, &mask(b"Vivaldi/User Data/Local State")),
    secret("Yandex", false, &mask(b"Yandex/YandexBrowser/User Data/Local State")),
    secret("Opera", true, &mask(b"Opera Software/Opera Stable/Local State")),
    secret("Opera GX", true, &mask(b"Opera Software/Opera GX Stable/Local State")),
];
const FIREFOX: (&[u8], &[u8]) = (&mask(b"Mozilla/Firefox/Profiles"), &mask(b"logins.json"));

fn secrets(local: &Path, roaming: &Path) -> Vec<(String, Mark)> {
    let file = |s: &Secret| {
        let base = if s.roaming { roaming } else { local };
        (s.app, base.join(unmask(s.path).replace('/', r"\")))
    };
    let mut out: Vec<(&str, PathBuf)> = SECRETS.iter().map(file).collect();
    let profiles = fs::read_dir(roaming.join(unmask(FIREFOX.0).replace('/', r"\")));
    let logins = profiles.into_iter().flatten().flatten().map(|e| e.path().join(unmask(FIREFOX.1)));
    out.extend(logins.filter(|p| p.is_file()).take(8).map(|p| ("Firefox", p)));
    out.into_iter().map(|(app, p)| (p.to_string_lossy().into(), Mark::Secret(app))).collect()
}

#[derive(Clone)]
enum Mark {
    Bait(String, BaitKind),
    Secret(&'static str),
}

/// Nöbet tutulan bir dosya.
struct Post {
    path: String,
    mark: Mark,
    trap: Option<Trap>,
    /// Dosya yokken ya da açıkken ne zaman yeniden deneneceği.
    next: Instant,
    misses: u32,
    /// Son penceredeki açılma sayısı.
    window: (Instant, u32),
}

impl Post {
    fn new(path: &str, mark: Mark) -> Post {
        let now = Instant::now();
        Post { path: path.into(), trap: Trap::new(path).ok(), mark, next: now, misses: 0, window: (now, 0) }
    }

    fn armed(&self) -> bool {
        self.trap.as_ref().is_some_and(|t| t.file.is_some())
    }

    fn arm(&mut self, now: Instant) {
        let Some(trap) = &mut self.trap else { return };
        if trap.arm() {
            self.misses = 0;
            return;
        }
        // Önce sık (uygulama dosyasını yeniliyor olabilir), sonra seyrek (hiç yok ya da kaldırılmış).
        self.misses += 1;
        self.next = now + Duration::from_millis(if self.misses < 25 { 20 } else { 5000 });
    }

    /// Gerçek bir dosya olağan dışı sık açılıyorsa uygulamayı yavaşlatmamak için ara verir.
    /// İlk açanlar o ana kadar çoktan kaydedilmiştir.
    fn rest_if_busy(&mut self, now: Instant) {
        const WINDOW: Duration = Duration::from_secs(10);
        const MANY: u32 = 100;
        if now - self.window.0 > WINDOW {
            self.window = (now, 0);
        }
        self.window.1 += 1;
        if matches!(self.mark, Mark::Secret(_)) && self.window.1 > MANY {
            self.window = (now, 0);
            self.next = now + Duration::from_secs(30);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub baits: bool,
    pub guard: bool,
}

pub struct Baits {
    stop: Arc<Event>,
    thread: Option<JoinHandle<()>>,
    store: Store,
    /// Kurulan tuzak sayısı.
    pub count: usize,
    /// Gerçek hesap dosyası korunan uygulamalar.
    pub guarded: Vec<&'static str>,
}

impl Baits {
    /// `touched`, bir program ilk kez ya da yeni bir yerdeki dosyayı açınca çağrılır.
    pub fn start(
        store: &Store,
        local: &Path,
        roaming: &Path,
        options: Options,
        touches: Touches,
        touched: impl Fn() + Send + 'static,
    ) -> io::Result<Baits> {
        let calls = open_calls(store);
        if calls.is_empty() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let (mut posts, mut count) = (Vec::new(), 0);
        if options.baits {
            let list = match place(store, local, roaming) {
                Ok(l) => l,
                Err(e) => {
                    let _ = clear(store);
                    return Err(e);
                }
            };
            count = list.len();
            posts.extend(list.into_iter().map(|p| (p.path, Mark::Bait(p.top, p.kind))));
            // Tuzaklardan kaçınmak için listeyi okuyan da kendini ele verir.
            let own = long_path(&store.bait_list()).to_string_lossy().into_owned();
            posts.push((own.clone(), Mark::Bait(own, BaitKind::List)));
        }
        let mut guarded = Vec::new();
        if options.guard {
            let real = secrets(&long_path(local), &long_path(roaming));
            for (path, mark) in &real {
                if let Mark::Secret(app) = mark
                    && Path::new(path).is_file()
                    && !guarded.contains(app)
                {
                    guarded.push(*app);
                }
            }
            posts.extend(real);
        }
        let stop = Arc::new(Event::new()?);
        let signal = stop.clone();
        let (ready, armed) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let (send, receive) = mpsc::channel();
            // İmza doğrulamak uzun sürebilir; o sırada kimse dosyasını beklemesin.
            std::thread::scope(|s| {
                s.spawn(move || {
                    let mut signatures = sign::Cache::default();
                    for (proc, mark) in receive {
                        if record(&touches, proc, mark, &mut signatures) {
                            touched();
                        }
                    }
                });
                let posts = posts.into_iter().map(|(path, mark)| Post::new(&path, mark)).collect();
                watch(posts, &calls, &signal, send, &ready);
            });
        });
        let _ = armed.recv_timeout(Duration::from_secs(5));
        Ok(Baits { stop, thread: Some(thread), store: store.clone(), count, guarded })
    }

    /// Nöbeti bitirir ve tuzakları siler.
    pub fn remove(self) -> io::Result<()> {
        let store = self.store.clone();
        drop(self);
        clear(&store)
    }
}

impl Drop for Baits {
    fn drop(&mut self) {
        self.stop.set();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn watch(
    mut posts: Vec<Post>,
    calls: &[u16],
    stop: &Event,
    found: mpsc::Sender<(Proc, Mark)>,
    ready: &mpsc::Sender<()>,
) {
    // Biz gecikirsek dosyayı açan program da bekler.
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    }
    loop {
        let now = Instant::now();
        for p in posts.iter_mut().filter(|p| !p.armed() && p.next <= now) {
            p.arm(now);
        }
        let _ = ready.send(());
        let armed: Vec<usize> = (0..posts.len()).filter(|i| posts[*i].armed()).take(MAX_WAIT - 1).collect();
        let event = |i: &usize| posts[*i].trap.as_ref().map(|t| t.event.0.0);
        let events: Vec<HANDLE> = [stop.0.0].into_iter().chain(armed.iter().filter_map(event)).collect();
        let next = posts.iter().filter(|p| !p.armed()).map(|p| p.next.saturating_duration_since(now)).min();
        let timeout = next.map_or(INFINITE, |d| d.as_millis() as u32 + 1);
        let n = unsafe { WaitForMultipleObjects(&events, false, timeout) }.0.wrapping_sub(WAIT_OBJECT_0.0) as usize;
        if n == 0 {
            return;
        }
        let Some(&i) = armed.get(n - 1) else { continue };
        let post = &mut posts[i];
        let procs = post.trap.as_mut().map(|t| who(t, &post.path, calls)).unwrap_or_default();
        for proc in procs {
            let _ = found.send((proc, post.mark.clone()));
        }
        post.rest_if_busy(Instant::now());
    }
}

/// WaitForMultipleObjects en fazla bu kadar olay bekler.
const MAX_WAIT: usize = 64;

fn record(touches: &Touches, proc: Proc, mark: Mark, signatures: &mut sign::Cache) -> bool {
    const MAX: usize = 200;
    // Discord ve tarayıcılar kendi dosyalarını sürekli açar; imzalı programlar kurallarda da
    // elenir, listeyi doldurmasınlar.
    let path = proc.path.clone().unwrap_or_default();
    let signed = matches!(signatures.check(&path), Some(Signature::Trusted { .. }));
    if signed && !runs_others_code(&path) {
        return false;
    }
    let mut all = lock(touches);
    let i = match all.iter().position(|t| (t.proc.pid, t.proc.started) == (proc.pid, proc.started)) {
        Some(i) => i,
        None => {
            if all.len() >= MAX {
                all.remove(0);
            }
            all.push(Touch { proc, ..Default::default() });
            all.len() - 1
        }
    };
    match mark {
        Mark::Bait(place, kind) => all[i].baits.insert(place, kind).is_none(),
        Mark::Secret(app) => all[i].secrets.insert(app.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::same_file;

    #[test]
    fn asked_names_are_compared_with_the_watched_file() {
        let path = r"C:\Users\a\AppData\Roaming\discord\Local State";
        assert!(same_file(r"\??\c:\users\A\AppData\Roaming\discord\Local State", false, path));
        assert!(same_file(r"discord\Local State", true, path));
        assert!(!same_file(r"\??\C:\Users\a\AppData\Roaming\baska\Local State", false, path));
        assert!(!same_file(r"\??\C:\Windows\System32\kernel32.dll", false, path));
    }
}
