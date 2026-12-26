//! Tuzak dosyalar: hesap çalanların baktığı, ama artık kullanılmayan programlara ait
//! klasörlere sahte dosyalar koyar ve bunları kimin açtığını bulur.
//!
//! Her tuzakta bir "oplock" tutulur: Windows, dosyayı açmak isteyen programı biz bırakana
//! kadar bekletir. O anda dosya açma çağrısında takılı duran iş parçacığı aranır. Yönetici
//! izni gerekmez. Erişemediğimiz (yönetici olarak çalışan) programlar tanınamaz.

use super::store::{Store, sha256_file};
use super::{Handle, long_path, process, wide};
use crate::content::{mask, unmask};
use crate::model::{BaitKind, Proc, Touch};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Write};
use std::os::windows::fs::FileTimesExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};
use windows::Win32::Foundation::{ERROR_IO_PENDING, HANDLE, UNICODE_STRING, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::*;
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
        let access = FILE_WRITE_ATTRIBUTES.0;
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

#[derive(Debug, Clone, Copy)]
struct Waiting {
    pid: u32,
    tid: u32,
    /// İş parçacığının kaç kez işlemciye çıktığı; artıyorsa beklemesi bitmiştir.
    switches: u32,
}

/// Bir çekirdek çağrısının içinde bekleyen bütün iş parçacıkları.
fn waiting() -> Vec<Waiting> {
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
            let (pid, tid, switches, state, reason) = (int(t + 40), int(t + 48), int(t + 64), int(t + 68), int(t + 72));
            if state == WAITING && reason == 0 && pid > 4 {
                out.push(Waiting { pid, tid, switches });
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
                waiting().iter().any(|w| w.tid == tid).then(|| last_call(tid)).flatten()
            });
            out.extend(call);
        }
        trap.disarm();
        let _ = opener.join();
    }
    let _ = fs::remove_file(&path);
    out
}

/// Kırılan tuzağı bekleyen programı bulur, sonra onu serbest bırakır.
fn who(trap: &mut Trap, calls: &[u16]) -> Option<Proc> {
    let own = std::process::id();
    let opening = |w: &Waiting| last_call(w.tid).is_some_and(|c| calls.contains(&c));
    let pids = |list: &[Waiting]| list.iter().map(|w| w.pid).collect::<BTreeSet<u32>>().len();
    // Sıradan bir dosya açma çok kısa sürer; bizi bekleyen ise hiç kıpırdamaz. Disk yoğunken
    // aynı anda dosya açan başka programlar bu ikinci bakışta elenir.
    let mut stuck: Vec<Waiting> = Vec::new();
    for _ in 0..10 {
        let now = waiting();
        let before = stuck.len();
        stuck.retain(|w| now.iter().any(|n| n.tid == w.tid && n.switches == w.switches));
        if before > 0 && pids(&stuck) == 1 {
            break;
        }
        if stuck.is_empty() {
            stuck = now.into_iter().filter(opening).collect();
        }
        std::thread::sleep(Duration::from_millis(4));
    }
    // Çok kısa yaşayan bir programın bilgisi ancak şimdi, beklerken okunabilir.
    let mut procs: BTreeMap<u32, Proc> =
        stuck.iter().filter(|w| w.pid != own).filter_map(|w| Some((w.pid, process::one(w.pid)?))).collect();
    trap.disarm();
    if procs.is_empty() {
        return None;
    }
    // Başka bir dosyayı bekleyenler, biz bırakınca da beklemeye devam eder.
    for _ in 0..25 {
        std::thread::sleep(Duration::from_millis(2));
        let now = waiting();
        let moved = |w: &&Waiting| !now.iter().any(|n| n.tid == w.tid && n.switches == w.switches);
        let mut pids: Vec<u32> = stuck.iter().filter(moved).map(|w| w.pid).collect();
        pids.dedup();
        match pids[..] {
            [] => {}
            [pid] => return procs.remove(&pid),
            // Hangisi olduğundan emin değilsek kimseyi suçlama.
            _ => return None,
        }
    }
    None
}

pub struct Baits {
    stop: Arc<Event>,
    thread: Option<JoinHandle<()>>,
    store: Store,
    pub count: usize,
}

impl Baits {
    /// `touched`, bir program ilk kez ya da yeni bir yerdeki tuzağı açınca çağrılır.
    pub fn start(
        store: &Store,
        local: &Path,
        roaming: &Path,
        touches: Touches,
        touched: impl Fn() + Send + 'static,
    ) -> io::Result<Baits> {
        let calls = open_calls(store);
        if calls.is_empty() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let list = match place(store, local, roaming) {
            Ok(l) => l,
            Err(e) => {
                let _ = clear(store);
                return Err(e);
            }
        };
        let stop = Arc::new(Event::new()?);
        let (signal, count) = (stop.clone(), list.len());
        let (ready, armed) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            watch(&list, &calls, &signal, &touches, &touched, &ready);
        });
        let _ = armed.recv_timeout(Duration::from_secs(5));
        Ok(Baits { stop, thread: Some(thread), store: store.clone(), count })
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
    list: &[Placed],
    calls: &[u16],
    stop: &Event,
    touches: &Touches,
    touched: &dyn Fn(),
    ready: &mpsc::Sender<()>,
) {
    const RETRY_MS: u32 = 200;
    let mut traps: Vec<(&Placed, Trap)> = list.iter().filter_map(|p| Some((p, Trap::new(&p.path).ok()?))).collect();
    loop {
        for (_, t) in traps.iter_mut().filter(|(_, t)| t.file.is_none()) {
            t.arm();
        }
        let _ = ready.send(());
        let armed: Vec<usize> = (0..traps.len()).filter(|i| traps[*i].1.file.is_some()).collect();
        let events: Vec<HANDLE> = [stop.0.0].into_iter().chain(armed.iter().map(|i| traps[*i].1.event.0.0)).collect();
        let timeout = if armed.len() < traps.len() { RETRY_MS } else { INFINITE };
        let n = unsafe { WaitForMultipleObjects(&events, false, timeout) }.0.wrapping_sub(WAIT_OBJECT_0.0) as usize;
        if n == 0 {
            return;
        }
        let Some(&i) = armed.get(n - 1) else { continue };
        let (placed, trap) = &mut traps[i];
        if let Some(proc) = who(trap, calls)
            && record(touches, proc, placed)
        {
            touched();
        }
    }
}

fn record(touches: &Touches, proc: Proc, placed: &Placed) -> bool {
    const MAX: usize = 200;
    let mut all = lock(touches);
    let i = match all.iter().position(|t| (t.proc.pid, t.proc.started) == (proc.pid, proc.started)) {
        Some(i) => i,
        None if all.len() >= MAX => return false,
        None => {
            all.push(Touch { proc, baits: BTreeMap::new() });
            all.len() - 1
        }
    };
    all[i].baits.insert(placed.top.clone(), placed.kind).is_none()
}
