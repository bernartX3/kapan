//! Windows ile birlikte başlayan her şeyi listeler.

use super::reg::Key;
use super::{expand_env, from_wide, wide, windows_dir};
use crate::model::{Autorun, AutorunKind, CaptureUse, Device, Hive};
use std::collections::HashSet;
use windows::Win32::System::Com::*;
use windows::Win32::System::TaskScheduler::*;
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::core::{BSTR, Interface, PCWSTR};

pub const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const POLICY_RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run";
const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
pub const WINLOGON: &str = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
pub const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

/// Görev Yöneticisi'nden kapatılmış başlangıç öğeleri (ilk bayt tek sayıysa kapalı).
fn disabled_in_task_manager(hive: Hive, list: &str) -> HashSet<String> {
    let Ok(key) = Key::open(hive, &format!(r"{APPROVED}\{list}"), false) else { return HashSet::new() };
    let off = |n: &String| key.get(n).is_ok_and(|r| r.data.first().is_some_and(|b| b & 1 == 1));
    key.value_names().into_iter().filter(off).map(|n| n.to_lowercase()).collect()
}

pub fn run_key(hive: Hive, subkey: &str, wow64: bool) -> Vec<Autorun> {
    let Ok(key) = Key::open(hive, subkey, wow64) else { return vec![] };
    let disabled = disabled_in_task_manager(hive, if wow64 { "Run32" } else { "Run" });
    key.value_names()
        .into_iter()
        .filter(|n| !disabled.contains(&n.to_lowercase()))
        .filter_map(|value| {
            Some(Autorun {
                command: expand_env(&key.text(&value)?),
                label: value.clone(),
                kind: AutorunKind::RunKey { hive, subkey: subkey.into(), value, wow64 },
            })
        })
        .collect()
}

/// Winlogon yalnızca beklenen değerden farklıysa bildirilir.
fn winlogon() -> Vec<Autorun> {
    let mut out = Vec::new();
    let userinit = format!(r"{}\system32\userinit.exe", windows_dir());
    for hive in [Hive::CurrentUser, Hive::LocalMachine] {
        let Ok(key) = Key::open(hive, WINLOGON, false) else { continue };
        for (value, normal) in [("Shell", "explorer.exe"), ("Userinit", userinit.as_str())] {
            let text = expand_env(&key.text(value).unwrap_or_default());
            let normal_path = format!(r"{}\{normal}", windows_dir());
            for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                let l = part.to_lowercase();
                if l != normal && l != normal_path && l != "userinit.exe" {
                    out.push(Autorun {
                        kind: AutorunKind::Winlogon { hive, value: value.into() },
                        label: format!("Winlogon {value}"),
                        command: part.into(),
                    });
                }
            }
        }
    }
    out
}

/// Kayıt defterindeki hızlı okunan yerler; her taramada bakılır.
pub fn quick() -> Vec<Autorun> {
    let mut out = Vec::new();
    for sub in [RUN, RUN_ONCE, POLICY_RUN] {
        out.extend(run_key(Hive::CurrentUser, sub, false));
        out.extend(run_key(Hive::LocalMachine, sub, false));
        out.extend(run_key(Hive::LocalMachine, sub, true));
    }
    out.extend(winlogon());
    out
}

/// Görevler, hizmetler ve başlangıç klasörleri; daha seyrek bakılır.
pub fn slow() -> Vec<Autorun> {
    let com = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let mut out = startup_folders();
    if let Ok(t) = tasks() {
        out.extend(t);
    }
    out.extend(services());
    if com.is_ok() {
        unsafe { CoUninitialize() };
    }
    out
}

fn startup_folders() -> Vec<Autorun> {
    let mut out = Vec::new();
    for (hive, var) in [(Hive::CurrentUser, "APPDATA"), (Hive::LocalMachine, "ProgramData")] {
        let Ok(root) = std::env::var(var) else { continue };
        let disabled = disabled_in_task_manager(hive, "StartupFolder");
        let Ok(dir) = std::fs::read_dir(format!(r"{root}\Microsoft\Windows\Start Menu\Programs\Startup")) else {
            continue;
        };
        for e in dir.flatten().filter(|e| e.path().is_file()) {
            let label = e.file_name().to_string_lossy().into_owned();
            if label.eq_ignore_ascii_case("desktop.ini") || disabled.contains(&label.to_lowercase()) {
                continue;
            }
            let path = e.path().to_string_lossy().into_owned();
            let command = if label.to_lowercase().ends_with(".lnk") {
                resolve_link(&path).unwrap_or_default()
            } else {
                format!("\"{path}\"")
            };
            out.push(Autorun { kind: AutorunKind::StartupFile { path }, label, command });
        }
    }
    out
}

fn resolve_link(path: &str) -> windows::core::Result<String> {
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        let wpath = wide(path);
        link.cast::<IPersistFile>()?.Load(PCWSTR(wpath.as_ptr()), STGM_READ)?;
        let (mut target, mut args) = ([0u16; 1024], [0u16; 1024]);
        link.GetPath(&mut target, std::ptr::null_mut(), 0)?;
        link.GetArguments(&mut args)?;
        Ok(format!("\"{}\" {}", expand_env(&from_wide(&target)), from_wide(&args)))
    }
}

pub fn task_service() -> windows::core::Result<ITaskService> {
    unsafe {
        let s: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let v = VARIANT::default();
        s.Connect(&v, &v, &v, &v)?;
        Ok(s)
    }
}

fn tasks() -> windows::core::Result<Vec<Autorun>> {
    const INCLUDE_HIDDEN: i32 = 1;
    let mut out = Vec::new();
    unsafe {
        let mut folders = vec![task_service()?.GetFolder(&BSTR::from("\\"))?];
        while let Some(f) = folders.pop() {
            if let Ok(sub) = f.GetFolders(0) {
                folders.extend((1..=sub.Count().unwrap_or(0)).filter_map(|i| sub.get_Item(&VARIANT::from(i)).ok()));
            }
            let Ok(list) = f.GetTasks(INCLUDE_HIDDEN) else { continue };
            for i in 1..=list.Count().unwrap_or(0) {
                let Ok(task) = list.get_Item(&VARIANT::from(i)) else { continue };
                if !task.Enabled().is_ok_and(|e| e.as_bool()) {
                    continue;
                }
                let _ = read_task(&task, &mut out);
            }
        }
    }
    Ok(out)
}

unsafe fn read_task(task: &IRegisteredTask, out: &mut Vec<Autorun>) -> windows::core::Result<()> {
    unsafe {
        let path = from_wide(&task.Path()?);
        let actions = task.Definition()?.Actions()?;
        let mut n = 0;
        actions.Count(&mut n)?;
        for i in 1..=n {
            let Ok(exec) = actions.get_Item(i)?.cast::<IExecAction>() else { continue };
            let (mut program, mut args) = (BSTR::new(), BSTR::new());
            exec.Path(&mut program)?;
            let _ = exec.Arguments(&mut args);
            let program = expand_env(from_wide(&program).trim_matches('"'));
            out.push(Autorun {
                kind: AutorunKind::Task { path: path.clone() },
                label: path.rsplit('\\').next().unwrap_or(&path).into(),
                command: format!("\"{program}\" {}", expand_env(&from_wide(&args))).trim_end().into(),
            });
        }
    }
    Ok(())
}

fn services() -> Vec<Autorun> {
    const AUTO_START: u64 = 2;
    const WIN32_SERVICE: u64 = 0x30;
    let Ok(root) = Key::open(Hive::LocalMachine, SERVICES, false) else { return vec![] };
    let windows = windows_dir();
    let number = |k: &Key, n: &str| k.get(n).ok().and_then(|r| r.number());
    let mut out = Vec::new();
    for name in root.subkeys() {
        let Ok(k) = Key::open(Hive::LocalMachine, &format!(r"{SERVICES}\{name}"), false) else { continue };
        if number(&k, "Start") != Some(AUTO_START) || number(&k, "Type").unwrap_or(0) & WIN32_SERVICE == 0 {
            continue;
        }
        // svchost altında çalışan hizmetlerde asıl kod ServiceDll'dedir.
        let dll = Key::open(Hive::LocalMachine, &format!(r"{SERVICES}\{name}\Parameters"), false)
            .ok()
            .and_then(|p| p.text("ServiceDll"))
            .map(|d| format!("\"{}\"", expand_env(&d)));
        let Some(command) = dll.or_else(|| k.text("ImagePath").map(|i| expand_env(&i))) else { continue };
        let command = command.replace(r"\SystemRoot", &windows).replace(r"\??\", "");
        out.push(Autorun { kind: AutorunKind::Service { name: name.clone() }, label: name, command });
    }
    out
}

/// Windows'un gizlilik kayıtlarına göre şu anda kamerayı/mikrofonu kullananlar.
pub fn captures() -> Vec<CaptureUse> {
    let mut out = Vec::new();
    for (name, device) in [("webcam", Device::Camera), ("microphone", Device::Microphone)] {
        let base = format!(
            r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{name}\NonPackaged"
        );
        let Ok(root) = Key::open(Hive::CurrentUser, &base, false) else { continue };
        for app in root.subkeys() {
            let Ok(k) = Key::open(Hive::CurrentUser, &format!(r"{base}\{app}"), false) else { continue };
            let time = |n: &str| k.get(n).ok().and_then(|r| r.number());
            if time("LastUsedTimeStart").is_some_and(|t| t != 0) && time("LastUsedTimeStop") == Some(0) {
                out.push(CaptureUse { path: app.replace('#', r"\"), device });
            }
        }
    }
    out
}
