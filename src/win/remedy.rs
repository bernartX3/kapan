//! Müdahale. Yalnızca kullanıcı onayladıktan sonra çağrılır ve kalıcı silme yapmaz:
//! her değişikliğin geri alma bilgisi, değişiklikten ÖNCE diske yazılır.

use super::autoruns::{SERVICES, WINLOGON, task_service};
use super::collect::exists;
use super::files::{DISCORD_CORE, is_discord_core};
use super::reg::{Key, Raw};
use super::store::{Record, Store, Trusted, Undo, trust_id};
use super::{process, windows_dir};
use crate::model::{Autorun, AutorunKind, Finding, Hive, Level, ProcRef};
use crate::rules::target_of;
use std::fs;
use std::io;
use std::path::Path;
use windows::Win32::Foundation::VARIANT_BOOL;
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
use windows::core::BSTR;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    StopProcess,
    DisableAutorun,
    Quarantine,
    Restore,
}

#[derive(Debug, Default)]
pub struct Report {
    pub failures: Vec<(Step, String)>,
    pub needs_admin: bool,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.failures.is_empty()
    }
    fn note(&mut self, step: Step, r: io::Result<()>) -> bool {
        const ACCESS_DENIED: i32 = 0x80070005u32 as i32;
        match r {
            Ok(()) => true,
            Err(e) => {
                self.needs_admin |=
                    e.kind() == io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(ACCESS_DENIED);
                self.failures.push((step, e.to_string()));
                false
            }
        }
    }
}

/// Windows'un ve Kapan'ın kendi dosyaları hiçbir koşulda taşınamaz.
fn may_touch(path: &str) -> io::Result<()> {
    let refuse = || Err(io::Error::other("korunan dosya"));
    if !fs::symlink_metadata(path)?.is_file() {
        return refuse();
    }
    // `C:\Users\..\Windows` gibi yolları gerçek haline çevir.
    let real = fs::canonicalize(path)?;
    let lower = real.to_string_lossy().to_lowercase();
    let lower = lower.trim_start_matches(r"\\?\");
    let windows = windows_dir();
    let inside = lower.starts_with(&format!(r"{windows}\")) && !lower.starts_with(&format!(r"{windows}\temp\"));
    let own = std::env::current_exe().and_then(fs::canonicalize).is_ok_and(|p| p == real);
    if inside || own { refuse() } else { Ok(()) }
}

pub fn neutralise(f: &Finding, store: &Store) -> Report {
    let mut report = Report::default();
    let com = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let mut record = store.new_record(&f.name, Trusted { id: trust_id(f), name: f.name.clone() });

    // Yasal uzaktan erişim programı yalnızca durdurulur; dosyası yerinde kalır.
    let file = f.file.as_deref().filter(|p| f.level != Level::Notice && exists(p));
    if let Some(file) = file
        && !report.note(Step::Quarantine, may_touch(file))
    {
        return report;
    }

    // Önce başlangıç kayıtları: yarıda kalırsak bile bilgisayar yeniden açılınca dönmesin.
    for a in &f.autoruns {
        let r = disable(a, file, &mut record, store);
        report.note(Step::DisableAutorun, r);
    }
    stop(f, &mut report);
    if let Some(file) = file {
        let r = quarantine(file, &mut record, store);
        if report.note(Step::Quarantine, r) && is_discord_core(Path::new(file)) {
            // Bu dosya olmadan Discord açılmaz; yerine Discord'un kendi satırını koy.
            report.note(Step::Quarantine, fs::write(file, DISCORD_CORE));
        }
    }
    if com.is_ok() {
        unsafe { CoUninitialize() };
    }
    report
}

/// Birbirini yeniden başlatan süreçler için birkaç tur dener.
fn stop(f: &Finding, report: &mut Report) {
    let mut targets = f.procs.clone();
    for _ in 0..4 {
        let mut failed = Vec::new();
        for p in &targets {
            if let Err(e) = process::terminate(p) {
                failed.push(e);
            }
        }
        if !failed.is_empty() {
            for e in failed {
                report.note(Step::StopProcess, Err(e));
            }
            return;
        }
        let Some(file) = &f.file else { return };
        targets = process::list()
            .unwrap_or_default()
            .into_iter()
            .filter(|p| target_of(p, &exists).is_some_and(|t| t.eq_ignore_ascii_case(file)))
            .map(|p| ProcRef { pid: p.pid, started: p.started, name: p.name })
            .collect();
        if targets.is_empty() {
            return;
        }
    }
    report.note(Step::StopProcess, Err(io::Error::other("program kendini yeniden başlatıyor")));
}

fn quarantine(file: &str, record: &mut Record, store: &Store) -> io::Result<()> {
    let path = Path::new(file);
    record.file = Some(store.put(path, &record.id, 0)?);
    store.save_record(record)?;
    if let Err(e) = remove(path) {
        // Asıl dosya yerinde duruyor; karantinada gibi göstermeyelim.
        let stored = record.file.take();
        if record.undo.is_empty() {
            let _ = store.forget(&Record { file: stored, ..record.clone() });
        } else {
            let _ = store.save_record(record);
        }
        return Err(e);
    }
    Ok(())
}

fn remove(path: &Path) -> io::Result<()> {
    let mut perm = fs::metadata(path)?.permissions();
    if perm.readonly() {
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(false);
        fs::set_permissions(path, perm)?;
    }
    fs::remove_file(path)
}

/// Geri alma bilgisini kaydeder, sonra `act`i çalıştırır; başarısızsa kaydı geri çeker.
fn guarded(record: &mut Record, store: &Store, undo: Undo, act: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    record.undo.push(undo);
    store.save_record(record)?;
    act().inspect_err(|_| {
        record.undo.pop();
        let _ = if record.undo.is_empty() { store.forget(record) } else { store.save_record(record) };
    })
}

fn registry_undo(key: &Key, hive: Hive, subkey: &str, wow64: bool, value: &str) -> io::Result<Undo> {
    Ok(Undo::Registry { hive, subkey: subkey.into(), wow64, value: value.into(), raw: key.get(value)? })
}

fn disable(a: &Autorun, file: Option<&str>, record: &mut Record, store: &Store) -> io::Result<()> {
    let gone = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    match &a.kind {
        AutorunKind::RunKey { hive, subkey, value, wow64 } => {
            // Okuma yetkisi yetiyorsa ama yazma yetmiyorsa burada anlaşılır.
            let key = Key::open_write(*hive, subkey, *wow64)?;
            let undo = match registry_undo(&key, *hive, subkey, *wow64, value) {
                Err(e) if gone(&e) => return Ok(()),
                r => r?,
            };
            guarded(record, store, undo, || key.delete(value))
        }
        AutorunKind::Winlogon { hive, value } => {
            let key = Key::open_write(*hive, WINLOGON, false)?;
            let undo = registry_undo(&key, *hive, WINLOGON, false, value)?;
            guarded(record, store, undo, || match (hive, value.as_str()) {
                (Hive::CurrentUser, _) => key.delete(value),
                (Hive::LocalMachine, "Shell") => key.set(value, &Raw::from_text("explorer.exe")),
                (Hive::LocalMachine, _) => {
                    key.set(value, &Raw::from_text(&format!(r"{}\system32\userinit.exe,", windows_dir())))
                }
            })
        }
        AutorunKind::Service { name } => {
            const DISABLED: u32 = 4;
            let sub = format!(r"{SERVICES}\{name}");
            let key = Key::open_write(Hive::LocalMachine, &sub, false)?;
            let undo = registry_undo(&key, Hive::LocalMachine, &sub, false, "Start")?;
            guarded(record, store, undo, || key.set("Start", &Raw::from_u32(DISABLED)))
        }
        AutorunKind::Task { path } => {
            guarded(record, store, Undo::Task { path: path.clone() }, || set_task(path, false))
        }
        // Dosyanın kendisi başlangıç klasöründeyse zaten karantinaya alınacak.
        AutorunKind::StartupFile { path } if file.is_some_and(|f| f.eq_ignore_ascii_case(path)) => Ok(()),
        AutorunKind::StartupFile { path } => {
            if !exists(path) {
                return Ok(());
            }
            let stored = store.put(Path::new(path), &record.id, record.undo.len() + 1)?;
            guarded(record, store, Undo::File(stored), || remove(Path::new(path)))
        }
    }
}

fn set_task(path: &str, on: bool) -> io::Result<()> {
    unsafe {
        let folder = task_service()?.GetFolder(&BSTR::from("\\"))?;
        folder.GetTask(&BSTR::from(path))?.SetEnabled(VARIANT_BOOL::from(on))?;
    }
    Ok(())
}

/// Karantinadan çıkarır ve başlangıç kayıtlarını eski haline getirir.
pub fn restore(r: &Record, store: &Store) -> Report {
    let mut report = Report::default();
    let com = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let mut left = r.clone();
    if let Some(f) = &r.file {
        let path = Path::new(&f.original);
        // Karantinaya alırken bizim koyduğumuz dosya; kullanıcının değil.
        if is_discord_core(path) && fs::read(path).is_ok_and(|b| b == DISCORD_CORE.as_bytes()) {
            let _ = fs::remove_file(path);
        }
    }
    if let Some(f) = &r.file
        && report.note(Step::Restore, store.take_out(f))
    {
        left.file = None;
    }
    if report.ok() {
        // Sondan başa: aynı değer iki kez değiştirildiyse ilk hali geri gelsin.
        left.undo.clear();
        for u in r.undo.iter().rev() {
            let done = match u {
                Undo::Registry { hive, subkey, wow64, value, raw } => {
                    Key::open_write(*hive, subkey, *wow64).and_then(|k| k.set(value, raw))
                }
                Undo::Task { path } => set_task(path, true),
                Undo::File(f) => store.take_out(f),
            };
            if !report.note(Step::Restore, done) {
                left.undo.insert(0, u.clone());
            }
        }
    }
    // Kısmen başarılıysa kalanlar kayıtta dursun ki yeniden denenebilsin.
    let saved = if report.ok() { store.forget(r) } else { store.shrink_record(r, &left) };
    report.note(Step::Restore, saved);
    if com.is_ok() {
        unsafe { CoUninitialize() };
    }
    report
}
