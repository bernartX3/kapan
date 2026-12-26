//! Gerçek süreç, dosya ve kayıt defteriyle uçtan uca testler. "Zararlı" rolünü bu test
//! programının kendi kopyası oynar: yalnızca bekler. Her test kendi geçici klasöründe çalışır.
#![cfg(windows)]

use kapan::model::*;
use kapan::win::bait::{self, Baits, Options, Touches};
use kapan::win::collect::Collector;
use kapan::win::files::{DISCORD_CORE, Scanner, holders};
use kapan::win::reg::{Key, Raw};
use kapan::win::remedy::{neutralise, restore};
use kapan::win::store::{Config, Store, Trusted, sha256_file, trust_id};
use kapan::win::{autoruns, long_path, process, sign};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// Kendini temizleyen geçici klasör.
struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("kapan-test-{}-{name}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Dir(long_path(&p))
    }
    fn store(&self) -> Store {
        Store::open(self.0.join("kasa")).unwrap()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Test bitince (başarısız olsa bile) kapanan süreç.
struct Dummy(Child);
impl Drop for Dummy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "yalnızca diğer testlerin başlattığı zararsız kopyada çalışır"]
fn dummy_sleep() {
    std::thread::sleep(std::time::Duration::from_secs(60));
}

#[test]
#[ignore = "yalnızca diğer testlerin başlattığı zararsız kopyada çalışır"]
fn dummy_protected() {
    kapan::win::protect_self().unwrap();
    std::thread::sleep(std::time::Duration::from_secs(60));
}

/// Kapan'ın gerçek hali: önce kendini korur, sonra nöbet kurar ve bir okuyanı yakalar.
#[test]
#[ignore = "yalnızca diğer testlerin başlattığı kopyada çalışır; süreci kalıcı olarak kilitler"]
fn dummy_protected_watcher() {
    let dir = PathBuf::from(std::env::var("KAPAN_TEST_OKU").unwrap());
    kapan::win::protect_self().unwrap();
    let store = Store::open(dir.join("kasa")).unwrap();
    let (local, roaming, touches) = (dir.join("yerel"), dir.join("gezici"), Touches::default());
    let baits = Baits::start(&store, &local, &roaming, BAITS, touches.clone(), || {}).expect("nöbet kurulabilmeli");
    read_all(&dir.join("okuyan.exe"), &local, false);
    let seen = wait_for(&touches, |t| !t.is_empty());
    baits.remove().unwrap();
    assert_eq!(seen.len(), 1);
}

#[test]
fn watching_works_while_protected() {
    let _one = one_watcher();
    let dir = Dir::new("birlikte");
    let exe = plant(&dir, "okuyan.exe");
    let mut c = Command::new(&exe);
    c.args(["--ignored", "--exact", "dummy_protected_watcher"]).env("KAPAN_TEST_OKU", &dir.0);
    let out = c.output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
}

/// Hırsız rolü: `KAPAN_TEST_OKU` klasöründeki her dosyayı okur, hiçbir yere göndermez.
/// `KAPAN_TEST_LISTELE` verilirse yalnızca adlarına ve boyutlarına bakar.
#[test]
#[ignore = "yalnızca diğer testlerin başlattığı zararsız kopyada çalışır"]
fn dummy_reader() {
    fn walk(dir: &Path, read: bool) {
        for e in fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if fs::metadata(&p).unwrap().is_dir() {
                walk(&p, read);
            } else if read {
                fs::read(&p).unwrap();
            }
        }
    }
    walk(Path::new(&std::env::var("KAPAN_TEST_OKU").unwrap()), std::env::var("KAPAN_TEST_LISTELE").is_err());
}

fn plant(dir: &Dir, name: &str) -> PathBuf {
    let p = dir.0.join(name);
    fs::copy(std::env::current_exe().unwrap(), &p).unwrap();
    p
}

fn launch(p: &Path) -> Dummy {
    let c = Command::new(p).args(["--ignored", "--exact", "dummy_sleep"]).stdout(Stdio::null()).spawn();
    Dummy(c.unwrap())
}

fn find(p: &Path) -> Option<Finding> {
    let path = p.to_string_lossy().to_lowercase();
    Collector::default().scan(&Config::default()).unwrap().into_iter().find(|f| f.key == path)
}

fn finding(file: Option<&Path>, autoruns: Vec<Autorun>) -> Finding {
    Finding {
        key: "test".into(),
        name: "test".into(),
        file: file.map(|p| p.to_string_lossy().into()),
        publisher: None,
        procs: vec![],
        autoruns,
        reasons: vec![],
        score: 100,
        level: Level::Danger,
    }
}

#[test]
fn detects_stops_quarantines_and_restores() {
    let dir = Dir::new("tam");
    let exe = plant(&dir, "fatura.pdf.exe");
    let hash = sha256_file(&exe).unwrap();
    let (mut a, mut b) = (launch(&exe), launch(&exe));

    let mut f = find(&exe).expect("sahte fatura bulunmalı");
    assert_eq!(f.level, Level::Danger);
    assert_eq!(f.procs.len(), 2);

    let subkey = format!(r"Software\KapanTest{}", std::process::id());
    let raw = Raw::from_text(&format!("\"{}\"", exe.display()));
    Key::create(Hive::CurrentUser, &subkey).unwrap().set("fatura", &raw).unwrap();
    f.autoruns = autoruns::run_key(Hive::CurrentUser, &subkey, false);
    assert_eq!(f.autoruns.len(), 1);

    let store = dir.store();
    let report = neutralise(&f, &store);
    assert!(report.ok(), "{report:?}");
    assert!(a.0.try_wait().unwrap().is_some() && b.0.try_wait().unwrap().is_some(), "ikisi de durmalı");
    assert!(!exe.exists());
    assert!(autoruns::run_key(Hive::CurrentUser, &subkey, false).is_empty());

    let records = store.records();
    assert_eq!(records.len(), 1);
    let blob = fs::read(dir.0.join("kasa/karantina").join(&records[0].file.as_ref().unwrap().blob)).unwrap();
    assert_ne!(&blob[..2], b"MZ", "kasadaki kopya çalıştırılabilir olmamalı");

    let report = restore(&records[0], &store);
    let value = Key::open(Hive::CurrentUser, &subkey, false).unwrap().get("fatura");
    Command::new("reg").args(["delete", &format!(r"HKCU\{subkey}"), "/f"]).output().unwrap();
    assert!(report.ok(), "{report:?}");
    assert_eq!(sha256_file(&exe).unwrap(), hash);
    assert_eq!(value.unwrap(), raw);
    assert!(store.records().is_empty());
    assert_eq!(fs::read_dir(dir.0.join("kasa/karantina")).unwrap().count(), 0, "kasada artık kalmamalı");
}

#[test]
fn trusting_a_file_silences_it_until_it_changes() {
    let dir = Dir::new("guven");
    let exe = plant(&dir, "svchost.exe");
    let p = launch(&exe);
    let f = find(&exe).expect("sahte svchost bulunmalı");
    let config = Config { trusted: vec![Trusted { id: trust_id(&f), name: f.name.clone() }], ..Default::default() };
    assert!(!Collector::default().scan(&config).unwrap().iter().any(|x| x.key == f.key));
    drop(p);
    let mut bytes = fs::read(&exe).unwrap();
    bytes.push(0);
    fs::write(&exe, bytes).unwrap();
    assert_ne!(trust_id(&f), config.trusted[0].id);
}

#[test]
fn never_touches_windows_files() {
    let dir = Dir::new("korunan");
    let windows = std::env::var("SystemRoot").unwrap();
    let direct = PathBuf::from(&windows).join(r"System32\notepad.exe");
    let sneaky = PathBuf::from(&windows).join(r"..\Windows\System32\notepad.exe");
    for p in [direct, sneaky, std::env::current_exe().unwrap()] {
        let r = neutralise(&finding(Some(&p), vec![]), &dir.store());
        assert!(!r.ok(), "{}", p.display());
        assert!(p.exists());
    }
    assert!(dir.store().records().is_empty());
}

#[test]
fn reused_pid_is_not_killed() {
    let dir = Dir::new("pid");
    let mut p = launch(&plant(&dir, "masum.exe"));
    let wrong = ProcRef { pid: p.0.id(), started: 1, name: "masum.exe".into() };
    process::terminate(&wrong).unwrap();
    assert!(p.0.try_wait().unwrap().is_none(), "başka sürece ait PID sonlandırılmamalı");
}

#[test]
fn restore_never_overwrites() {
    let dir = Dir::new("uzerine");
    let file = dir.0.join("a.vbs");
    fs::write(&file, "ilk").unwrap();
    let store = dir.store();
    assert!(neutralise(&finding(Some(&file), vec![]), &store).ok());
    fs::write(&file, "yeni").unwrap();
    assert!(!restore(&store.records()[0], &store).ok());
    assert_eq!(fs::read_to_string(&file).unwrap(), "yeni");
    fs::remove_file(&file).unwrap();
    assert!(restore(&store.records()[0], &store).ok(), "engel kalkınca yeniden denenebilmeli");
    assert_eq!(fs::read_to_string(&file).unwrap(), "ilk");
}

#[test]
fn startup_shortcut_round_trip() {
    let dir = Dir::new("kisayol");
    let link = dir.0.join("x.lnk");
    fs::write(&link, "kısayol").unwrap();
    let a = Autorun {
        kind: AutorunKind::StartupFile { path: link.to_string_lossy().into() },
        label: "x".into(),
        command: String::new(),
    };
    let store = dir.store();
    assert!(neutralise(&finding(None, vec![a]), &store).ok());
    assert!(!link.exists());
    assert!(restore(&store.records()[0], &store).ok());
    assert_eq!(fs::read_to_string(&link).unwrap(), "kısayol");
}

#[test]
fn damaged_quarantine_copy_is_not_restored() {
    let dir = Dir::new("bozuk");
    let file = dir.0.join("a.js");
    fs::write(&file, "icerik").unwrap();
    let store = dir.store();
    assert!(neutralise(&finding(Some(&file), vec![]), &store).ok());
    let r = store.records().remove(0);
    fs::write(dir.0.join("kasa/karantina").join(&r.file.as_ref().unwrap().blob), "bozuk").unwrap();
    assert!(!restore(&r, &store).ok());
    assert!(!file.exists());
}

#[test]
fn signatures() {
    let dir = Dir::new("imza");
    let windows = PathBuf::from(std::env::var("SystemRoot").unwrap());
    let check = |p: &Path| sign::check(&p.to_string_lossy());
    let microsoft = |s: Signature| matches!(s, Signature::Trusted { publisher } if publisher.starts_with("Microsoft"));
    assert!(microsoft(check(&windows.join("explorer.exe"))), "dosya içi imza");
    assert!(microsoft(check(&windows.join(r"System32\ping.exe"))), "katalog imzası");
    assert_eq!(check(&std::env::current_exe().unwrap()), Signature::Unsigned);
    assert_eq!(check(&dir.0.join("yok.exe")), Signature::Unknown);

    let mut bytes = fs::read(windows.join("explorer.exe")).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    let fake = dir.0.join("degistirilmis.exe");
    fs::write(&fake, bytes).unwrap();
    assert_eq!(check(&fake), Signature::Tampered);
}

#[test]
fn sees_own_process_and_connection() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let _client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let me = std::process::id();
    assert!(process::connections().iter().any(|c| c.pid == me && c.port == port && c.established));
    let p = process::list().unwrap().into_iter().find(|p| p.pid == me).unwrap();
    assert!(p.started > 0 && p.cmdline.is_some());
    assert_eq!(p.path.unwrap().to_lowercase(), std::env::current_exe().unwrap().to_string_lossy().to_lowercase());
}

/// Hesap çalan bir betiğin izlerini taşıyan, hiçbir şey yapmayan metin.
const STEALER_TEXT: &str = r"# discord\Local Storage\leveldb https://discord.com/api/webhooks/1/x";

/// Yalnızca `dir` içine bakar; bilgisayarın geri kalanındaki dosyaları okumaz.
fn check(dir: &Path) -> Vec<Finding> {
    let mut c = Collector::default();
    Scanner::new(c.contents.clone()).check(dir);
    let dir = dir.to_string_lossy().to_lowercase();
    c.scan(&Config::default()).unwrap().into_iter().filter(|f| f.key.starts_with(&dir)).collect()
}

#[test]
fn stealer_file_is_found_quarantined_and_restored() {
    let dir = Dir::new("calan");
    let sub = dir.0.join("mods");
    fs::create_dir(&sub).unwrap();
    let (bad, good) = (sub.join("hile.py"), sub.join("temiz.py"));
    fs::write(&bad, STEALER_TEXT).unwrap();
    fs::write(&good, "print('merhaba')").unwrap();

    let found = check(&sub);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].level, Level::Danger);
    let store = dir.store();
    assert!(neutralise(&found[0], &store).ok());
    assert!(!bad.exists() && good.exists());
    assert!(check(&sub).is_empty());
    assert!(restore(&store.records()[0], &store).ok());
    assert_eq!(fs::read_to_string(&bad).unwrap(), STEALER_TEXT);
}

#[test]
fn injected_discord_file_is_repaired() {
    let dir = Dir::new("discord");
    let core = dir.0.join("discord_desktop_core");
    fs::create_dir(&core).unwrap();
    let index = core.join("index.js");
    let injected = format!("{DISCORD_CORE}\nrequire('https').get('https://ornek.test')");
    fs::write(&index, &injected).unwrap();

    let found = check(&core);
    assert_eq!(found[0].reasons, vec![Reason::DiscordInjected]);
    let store = dir.store();
    assert!(neutralise(&found[0], &store).ok());
    assert_eq!(fs::read_to_string(&index).unwrap(), DISCORD_CORE, "Discord açılabilir kalmalı");
    assert!(check(&core).is_empty());
    assert!(restore(&store.records()[0], &store).ok());
    assert_eq!(fs::read_to_string(&index).unwrap(), injected);
}

#[test]
fn finds_who_holds_a_file() {
    let dir = Dir::new("tutan");
    let p = dir.0.join("mod.jar");
    fs::write(&p, "x").unwrap();
    let path = p.to_string_lossy();
    assert!(!holders(&path).contains(&std::process::id()));
    let _open = fs::File::open(&p).unwrap();
    assert!(holders(&path).contains(&std::process::id()));
}

#[test]
fn shortened_paths_are_expanded() {
    let long = PathBuf::from(std::env::var("ProgramFiles").unwrap());
    let short = PathBuf::from(r"C:\PROGRA~1");
    // 8.3 adlar bazı disklerde kapalıdır.
    if short.exists() && long.starts_with("C:") {
        assert_eq!(long_path(&short), long);
    }
    assert_eq!(long_path(Path::new(r"C:\yok\boyle")), PathBuf::from(r"C:\yok\boyle"));
}

const BAITS: Options = Options { baits: true, guard: false };
const GUARD: Options = Options { baits: false, guard: true };

/// Gerçekte tek bir Kapan çalışır; nöbetçi testleri de birbirinin programlarını bekletmesin.
fn one_watcher() -> std::sync::MutexGuard<'static, ()> {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Nöbetçi sonucu ayrı bir iş parçacığında yazar; gelmesini bekler.
fn wait_for(touches: &Touches, done: impl Fn(&[Touch]) -> bool) -> Vec<Touch> {
    for _ in 0..100 {
        if done(&bait::lock(touches)) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
    bait::lock(touches).clone()
}

fn read_all(exe: &Path, dir: &Path, only_list: bool) -> u32 {
    let mut c = Command::new(exe);
    c.args(["--ignored", "--exact", "dummy_reader"]).env("KAPAN_TEST_OKU", dir).stdout(Stdio::null());
    if only_list {
        c.env("KAPAN_TEST_LISTELE", "1");
    }
    let mut child = c.spawn().unwrap();
    let pid = child.id();
    assert!(child.wait().unwrap().success(), "okuyan program engellenmemeli");
    pid
}

#[test]
fn bait_names_the_program_that_opened_it() {
    let _one = one_watcher();
    let dir = Dir::new("tuzak");
    let (local, roaming) = (dir.0.join("yerel"), dir.0.join("gezici"));
    fs::create_dir_all(&local).unwrap();
    // Kullanıcının zaten kullandığı bir programa benzeyen klasöre dokunulmamalı.
    let mine = roaming.join("Armory").join("wallet.dat");
    fs::create_dir_all(mine.parent().unwrap()).unwrap();
    fs::write(&mine, "gerçek").unwrap();
    let (store, touches) = (dir.store(), Touches::default());
    let baits = Baits::start(&store, &local, &roaming, BAITS, touches.clone(), || {}).unwrap();
    let placed = store.baits();
    assert!(baits.count >= 12 && placed.iter().all(|p| Path::new(&p.path).exists()), "{placed:?}");
    assert!(!placed.iter().any(|p| p.top.ends_with("Armory")));

    let exe = plant(&dir, "okuyan.exe");
    read_all(&exe, &local, true);
    fs::read(&placed[0].path).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(400));
    assert!(bait::lock(&touches).is_empty(), "listelemek ya da Kapan'ın kendisi alarm vermemeli");

    let pid = read_all(&exe, &local, false);
    let seen = wait_for(&touches, |t| t.iter().any(|t| t.baits.len() == 3));
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].proc.pid, pid);
    assert_eq!(seen[0].baits.len(), 3, "üç tarayıcı klasörünün üçü de görülmeli");

    // Program çoktan kapandı; bulgu yine de dosyasını göstermeli ve karantinaya alınabilmeli.
    let mut c = Collector::watching(touches);
    let path = exe.to_string_lossy().to_lowercase();
    let f = c.scan(&Config::default()).unwrap().into_iter().find(|f| f.key == path).expect("bulgu olmalı");
    assert_eq!(f.level, Level::Danger);
    assert!(neutralise(&f, &store).ok());
    assert!(!exe.exists());

    baits.remove().unwrap();
    assert!(store.baits().is_empty());
    assert_eq!(fs::read_dir(&local).unwrap().count(), 0, "geride boş klasör bile kalmamalı");
    assert_eq!(fs::read_to_string(&mine).unwrap(), "gerçek");
}

#[test]
fn changed_bait_is_left_alone() {
    let _one = one_watcher();
    let dir = Dir::new("tuzak2");
    let (local, roaming) = (dir.0.join("yerel"), dir.0.join("gezici"));
    let store = dir.store();
    fs::create_dir_all(&local).unwrap();
    fs::create_dir_all(&roaming).unwrap();
    let baits = Baits::start(&store, &local, &roaming, BAITS, Touches::default(), || {}).unwrap();
    let placed = store.baits();
    let changed = PathBuf::from(&placed[0].path);
    fs::write(&changed, "başkasının verisi").unwrap();
    // Kapan çökmüş gibi: nöbet biter ama dosyalar kalır; temizlik listeden yapılır.
    drop(baits);
    assert!(Path::new(&placed[1].path).exists());
    bait::clear(&store).unwrap();
    assert_eq!(fs::read_to_string(&changed).unwrap(), "başkasının verisi");
    assert!(placed[1..].iter().all(|p| !Path::new(&p.path).exists()));
}

#[test]
fn real_account_files_are_guarded_without_breaking_them() {
    let _one = one_watcher();
    let dir = Dir::new("gercek");
    let (local, roaming, store) = (dir.0.join("yerel"), dir.0.join("gezici"), dir.store());
    let discord = roaming.join("discord").join("Local State");
    let chrome = local.join(r"Google\Chrome\User Data").join("Local State");
    for f in [&discord, &chrome] {
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, "{}").unwrap();
    }
    let touches = Touches::default();
    let guard = Baits::start(&store, &local, &roaming, GUARD, touches.clone(), || {}).unwrap();
    assert_eq!((guard.count, &guard.guarded[..]), (0, &["Discord", "Chrome"][..]));

    // Uygulamalar bu dosyayı, yenisini yanına yazıp üstüne taşıyarak günceller.
    let new = discord.with_extension("tmp");
    for i in 0..60 {
        fs::write(&new, format!("{i}")).unwrap();
        fs::rename(&new, &discord).expect("nöbet varken yenilenebilmeli");
    }
    assert_eq!(fs::read_to_string(&discord).unwrap(), "59");
    std::thread::sleep(std::time::Duration::from_millis(300));

    // Yenilenen dosyada da nöbet sürmeli.
    let exe = plant(&dir, "hirsiz.exe");
    let pid = read_all(&exe, &dir.0.join("gezici"), false);
    read_all(&exe, &dir.0.join("yerel"), false);
    let seen = wait_for(&touches, |t| t.len() == 2);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[0].proc.pid, pid);
    assert!(seen[0].secrets.contains("Discord") && seen[1].secrets.contains("Chrome"));

    guard.remove().unwrap();
    assert!(discord.exists() && chrome.exists(), "gerçek dosyalar silinmemeli");
}

#[test]
fn reading_the_bait_list_is_itself_a_trap() {
    let _one = one_watcher();
    let dir = Dir::new("liste");
    let (local, roaming, store) = (dir.0.join("yerel"), dir.0.join("gezici"), dir.store());
    let touches = Touches::default();
    let baits = Baits::start(&store, &local, &roaming, BAITS, touches.clone(), || {}).unwrap();
    read_all(&plant(&dir, "kurnaz.exe"), store.bait_list().parent().unwrap(), false);
    let seen = wait_for(&touches, |t| !t.is_empty());
    assert!(seen[0].baits.values().any(|k| *k == BaitKind::List));
    baits.remove().unwrap();
}

#[test]
fn ordinary_programs_cannot_kill_kapan() {
    let dir = Dir::new("korumali");
    let exe = plant(&dir, "korumali.exe");
    let child = Command::new(&exe).args(["--ignored", "--exact", "dummy_protected"]).stdout(Stdio::null()).spawn();
    let mut p = Dummy(child.unwrap());
    std::thread::sleep(std::time::Duration::from_millis(700));
    let me = process::one(p.0.id()).expect("temel bilgisi okunabilmeli");
    let killed = process::terminate(&ProcRef { pid: me.pid, started: me.started, name: me.name }).is_ok();
    // Testler yönetici olarak çalışıyorsa (GitHub gibi) sonlandırabilmek doğrudur.
    assert_eq!(killed, kapan::win::is_admin());
    assert_eq!(p.0.try_wait().unwrap().is_some(), killed);
}

/// Uygulama kendi dosyasını yenilerken, o anda bambaşka bir dosyayı bekleyen program suçlanmamalı.
#[test]
fn a_bystander_waiting_for_another_file_is_not_blamed() {
    let _one = one_watcher();
    let (a, b) = (Dir::new("seyirci1"), Dir::new("seyirci2"));
    let discord = b.0.join("gezici").join("discord").join("Local State");
    fs::create_dir_all(discord.parent().unwrap()).unwrap();
    fs::write(&discord, "{}").unwrap();
    let blamed = Touches::default();
    // İlk nöbetçi seyirciyi bekletir; ikincisi bizim yenilediğimiz dosyayı tutar.
    let slow =
        Baits::start(&a.store(), &a.0.join("yerel"), &a.0.join("gezici"), BAITS, Touches::default(), || {}).unwrap();
    let guard =
        Baits::start(&b.store(), &b.0.join("yerel"), &b.0.join("gezici"), GUARD, blamed.clone(), || {}).unwrap();
    let exe = plant(&a, "seyirci.exe");
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..6 {
                read_all(&exe, &a.0.join("yerel"), false);
            }
            done.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        let new = discord.with_extension("tmp");
        while !done.load(std::sync::atomic::Ordering::SeqCst) {
            fs::write(&new, "x").unwrap();
            fs::rename(&new, &discord).unwrap();
        }
    });
    drop(guard);
    slow.remove().unwrap();
    let blamed = bait::lock(&blamed).clone();
    assert!(blamed.is_empty(), "{blamed:?}");
}
