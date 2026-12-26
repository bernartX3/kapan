//! Pencere. Karar vermez; motorun durumunu gösterir ve düğmeleri komuta çevirir.

mod demo;
mod engine;
mod theme;
mod tray;

use eframe::egui::{self, Align, Layout, RichText, Stroke};
use engine::{Command, Engine, Outcome, State, lang_of, options_of};
use kapan::model::{Finding, Hive, Level};
use kapan::text::{self, Lang};
use kapan::win::autoruns::RUN;
use kapan::win::files::{Checked, own_foreground_window, pick_file};
use kapan::win::reg::{Key, Raw};
use kapan::win::store::{Record, Store, now};
use kapan::win::{is_admin, wide};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;
use theme::{card, palette, primary, strong};
use tray::{Event, Tray, wake_other};
use windows::Win32::Foundation::{HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0};
use windows::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
use windows::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, w};

const BACKGROUND: &str = "--arka-planda";
/// Yönetici olarak yeniden açılırken eski kopyanın kapanmasını bekler.
const TAKE_OVER: &str = "--devral";
const DEMO: &str = "--demo";
const AUTOSTART_VALUE: &str = "Kapan";

fn only_instance(wait_ms: u32) -> Option<HANDLE> {
    unsafe {
        let m = CreateMutexW(None, false, w!(r"Local\KapanTekKopya")).ok()?;
        let r = WaitForSingleObject(m, wait_ms);
        (r == WAIT_OBJECT_0 || r == WAIT_ABANDONED).then_some(m)
    }
}

pub fn run() {
    // Klasörüne bırakılmış sahte bir DLL'i yüklemesin.
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    let has = |flag: &str| std::env::args().any(|a| a == flag);
    let demo = has(DEMO);
    if !demo && only_instance(if has(TAKE_OVER) { 10_000 } else { 0 }).is_none() {
        wake_other();
        return;
    }
    if !demo {
        // Başarısız olursa koruma yine çalışır, yalnızca kapatılması kolaylaşır.
        let _ = kapan::win::protect_self();
    }
    let hidden = has(BACKGROUND);
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../../assets/kapan.png")).unwrap_or_default();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Kapan")
            .with_inner_size([720.0, 680.0])
            .with_min_inner_size([520.0, 420.0])
            .with_active(!hidden)
            .with_icon(icon),
        centered: true,
        ..Default::default()
    };
    let result = eframe::run_native(
        "Kapan",
        options,
        Box::new(move |cc| {
            theme::install(&cc.egui_ctx);
            Ok(Box::new(App::new(&cc.egui_ctx, demo, hidden)?))
        }),
    );
    if let Err(e) = result {
        let text = wide(&format!("Kapan açılamadı / could not start:\n{e}"));
        unsafe {
            use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MessageBoxW};
            MessageBoxW(None, PCWSTR(text.as_ptr()), w!("Kapan"), MB_ICONERROR);
        }
    }
}

#[derive(Default)]
struct Signals {
    open: AtomicBool,
    scan: AtomicBool,
    quit: AtomicBool,
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Status,
    Quarantine,
    Settings,
}

struct App {
    engine: Engine,
    tray: Option<Tray>,
    signals: Arc<Signals>,
    tab: Tab,
    /// Kalıcı silme onayı bekleyen kayıt.
    deleting: Option<Record>,
    told_background: bool,
    /// Dosya seçme penceresi açık mı?
    picking: Arc<AtomicBool>,
    /// eframe ilk kareden sonra pencereyi her koşulda gösterir; aynı karede geri gizleriz.
    start_hidden: bool,
    admin: bool,
    autostart: bool,
    demo: bool,
}

fn autostart_command() -> std::io::Result<String> {
    Ok(format!("\"{}\" {BACKGROUND}", std::env::current_exe()?.display()))
}

fn autostart_on() -> bool {
    Key::open(Hive::CurrentUser, RUN, false).ok().and_then(|k| k.text(AUTOSTART_VALUE)) == autostart_command().ok()
}

fn set_autostart(on: bool) -> std::io::Result<()> {
    let key = Key::open_write(Hive::CurrentUser, RUN, false)?;
    if on { key.set(AUTOSTART_VALUE, &Raw::from_text(&autostart_command()?)) } else { key.delete(AUTOSTART_VALUE) }
}

fn relaunch_as_admin() -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    let (exe, args) = (wide(&exe.to_string_lossy()), wide(TAKE_OVER));
    let r = unsafe {
        ShellExecuteW(None, w!("runas"), PCWSTR(exe.as_ptr()), PCWSTR(args.as_ptr()), PCWSTR::null(), SW_SHOWNORMAL)
    };
    r.0 as usize > 32
}

fn show_in_folder(path: &str) {
    use std::os::windows::process::CommandExt;
    // Dosya adında tırnak olamaz; explorer bu biçimi ham olarak bekler.
    let _ = std::process::Command::new("explorer.exe").raw_arg(format!("/select,\"{path}\"")).spawn();
}

impl App {
    fn new(ctx: &egui::Context, demo: bool, start_hidden: bool) -> std::io::Result<App> {
        let signals = Arc::new(Signals::default());
        let (engine, tray) = if demo {
            (Engine::fixed(demo::state()), None)
        } else {
            let store = Store::default_location()?;
            let (seen, wake) = (signals.clone(), ctx.clone());
            let tray = Tray::start(lang_of(&store.config()), move |e| {
                seen.open.store(e != Event::Quit, SeqCst);
                match e {
                    Event::Open => {}
                    Event::Scan => seen.scan.store(true, SeqCst),
                    Event::Quit => seen.quit.store(true, SeqCst),
                }
                wake.request_repaint();
            });
            let repaint = ctx.clone();
            let engine = Engine::start(
                store,
                move |f, lang| {
                    if let Some(t) = tray {
                        announce(&t, f, lang);
                    }
                },
                move || repaint.request_repaint(),
            );
            (engine, tray)
        };
        Ok(App {
            engine,
            tray,
            signals,
            tab: Tab::Status,
            deleting: None,
            told_background: false,
            picking: Arc::default(),
            start_hidden,
            admin: is_admin(),
            autostart: autostart_on(),
            demo,
        })
    }
}

fn announce(tray: &Tray, f: &Finding, lang: Lang) {
    let reason = f.reasons.first().map(|r| text::reason(r, lang)).unwrap_or_default();
    let title = match f.level {
        Level::Danger => lang.pick("Tehlikeli program bulundu", "Dangerous program found"),
        Level::Suspicious => lang.pick("Şüpheli program bulundu", "Suspicious program found"),
        Level::Notice => lang.pick("Uzaktan erişim programı açık", "Remote access program running"),
    };
    let hint = lang.pick("Ne yapacağını seçmek için tıkla.", "Click to choose what to do.");
    tray.notify(title, &format!("{}: {reason}. {hint}", f.name), f.level == Level::Danger);
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if self.signals.open.swap(false, SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            ctx.request_repaint();
        }
        if self.signals.scan.swap(false, SeqCst) {
            self.engine.send(Command::Scan);
        }
        let quitting = self.signals.quit.load(SeqCst);
        if quitting {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        // Pencereyi kapatmak korumayı kapatmaz; simge yoksa geri açılamayacağı için gerçekten kapanır.
        if let Some(t) = self.tray.filter(|_| !quitting && ctx.input(|i| i.viewport().close_requested())) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            if !std::mem::replace(&mut self.told_background, true) {
                let lang = lang_of(&self.engine.state().config);
                t.notify(
                    lang.pick("Kapan çalışmaya devam ediyor", "Kapan is still running"),
                    lang.pick(
                        "Tamamen kapatmak için saatin yanındaki simgeye sağ tıkla.",
                        "To turn it off, right-click the icon next to the clock.",
                    ),
                    false,
                );
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        if std::mem::take(&mut self.start_hidden) && self.tray.is_some() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        // "12 saniye önce" yazısı güncel kalsın.
        ui.ctx().request_repaint_after(Duration::from_secs(1));
        let engine = self.engine.clone();
        // Kilit yalnızca bu kare boyunca tutulur; komutlar kare bitince gönderilir.
        let state = engine.state();
        let lang = lang_of(&state.config);
        let mut todo = Vec::new();
        let page = palette(ui).page;
        egui::CentralPanel::default().frame(egui::Frame::new().fill(page).inner_margin(24)).show(ui, |ui| {
            self.tabs(ui, lang);
            ui.add_space(14.0);
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                // Kaydırma çubuğu kartların üstüne binmesin.
                ui.set_width(ui.available_width() - 10.0);
                self.outcome(ui, &state, lang, &mut todo);
                match self.tab {
                    Tab::Status => status(ui, &state, lang, &mut todo),
                    Tab::Quarantine => self.quarantine(ui, &state, lang, &mut todo),
                    Tab::Settings => self.settings(ui, &state, lang, &mut todo),
                }
            });
        });
        let (dropped, hovering) = ui.input(|i| {
            let paths: Vec<std::path::PathBuf> = i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect();
            (paths, !i.raw.hovered_files.is_empty())
        });
        if !dropped.is_empty() {
            self.tab = Tab::Status;
            todo.push(Todo::Send(Command::Check(dropped)));
        }
        if hovering {
            drop_target(ui, lang);
        }
        if let Some(r) = self.deleting.clone() {
            self.confirm_delete(ui, r, lang, &mut todo);
        }
        drop(state);
        for t in todo {
            match t {
                Todo::Send(c) => {
                    if let (Command::SetLang(l), Some(t)) = (&c, self.tray) {
                        t.set_lang(*l);
                    }
                    self.engine.send(c);
                }
                Todo::Pick if self.picking.swap(true, SeqCst) => {}
                Todo::Pick => {
                    // Seçme penceresi açıkken çizim durmasın diye ayrı iş parçacığında.
                    let (engine, picking, owner) = (self.engine.clone(), self.picking.clone(), own_foreground_window());
                    std::thread::spawn(move || {
                        if let Some(p) = pick_file(owner) {
                            engine.send(Command::Check(vec![p]));
                        }
                        picking.store(false, SeqCst);
                    });
                }
                Todo::Dismiss => self.engine.state().outcome = None,
                Todo::Elevate => {
                    if relaunch_as_admin() {
                        self.signals.quit.store(true, SeqCst);
                    }
                }
            }
        }
    }

    fn on_exit(&mut self, _: Option<&eframe::glow::Context>) {
        self.engine.close();
        if let Some(t) = self.tray {
            t.remove();
        }
    }
}

// Karede en fazla bir iki tane oluşur; kutulamaya değmez.
#[allow(clippy::large_enum_variant)]
enum Todo {
    Send(Command),
    Dismiss,
    Elevate,
    Pick,
}

fn checked_message(name: &str, c: &Checked, lang: Lang) -> String {
    let (files, found) = (c.files, c.found);
    match lang {
        Lang::Tr if files == 0 => format!("{name} okunamadı veya kontrol için çok büyük."),
        Lang::En if files == 0 => format!("{name} could not be read or is too large to check."),
        Lang::Tr if found == 0 => format!("{name}: {files} dosyaya bakıldı, bilinen bir çalma izi bulunamadı."),
        Lang::En if found == 0 => format!("{name}: checked {files} file(s), no known signs of theft."),
        Lang::Tr => format!("{name}: {files} dosyanın {found} tanesinde veri çalma izi var. Aşağıda görebilirsin."),
        Lang::En => format!("{name}: {found} of {files} file(s) show signs of data theft. See below."),
    }
}

fn drop_target(ui: &egui::Ui, lang: Lang) {
    let p = palette(ui);
    let area = ui.ctx().content_rect();
    let layer = egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("birak"));
    let painter = ui.ctx().layer_painter(layer);
    painter.rect_filled(area, 0.0, p.page.gamma_multiply(0.92));
    let text = lang.pick("Kontrol etmek için bırak", "Drop to check");
    painter.text(area.center(), egui::Align2::CENTER_CENTER, text, theme::strong_font(25.0), p.text);
}

fn ago(secs: u64, lang: Lang) -> String {
    let (n, tr, en) = match secs {
        0..=9 => return lang.pick("az önce", "just now").into(),
        10..=59 => (secs, "saniye", "second"),
        60..=3599 => (secs / 60, "dakika", "minute"),
        3600..=86399 => (secs / 3600, "saat", "hour"),
        _ => (secs / 86400, "gün", "day"),
    };
    match lang {
        Lang::Tr => format!("{n} {tr} önce"),
        Lang::En => format!("{n} {en}{} ago", if n == 1 { "" } else { "s" }),
    }
}

fn status(ui: &mut egui::Ui, s: &State, lang: Lang, todo: &mut Vec<Todo>) {
    let p = palette(ui);
    let threats = s.findings.iter().filter(|f| f.level > Level::Notice).count();
    let danger = s.findings.iter().any(|f| f.level == Level::Danger);
    let (color, title) = if s.scan_error.is_some() {
        (p.danger, lang.pick("Tarama yapılamadı", "The scan failed").to_string())
    } else if s.last_scan.is_none() {
        (p.muted, lang.pick("İlk tarama yapılıyor…", "Running the first scan…").to_string())
    } else if threats > 0 {
        let c = if danger { p.danger } else { p.warn };
        let t = match lang {
            Lang::Tr => format!("{threats} program için kararın gerekiyor"),
            Lang::En if threats == 1 => "1 program needs your decision".into(),
            Lang::En => format!("{threats} programs need your decision"),
        };
        (c, t)
    } else {
        (p.good, lang.pick("Şüpheli bir şey görünmüyor", "Nothing suspicious in sight").to_string())
    };
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(strong(title, 25.0).color(color));
            let sub = match (&s.scan_error, s.last_scan) {
                (Some(e), _) => e.clone(),
                (None, Some(t)) => format!(
                    "{} {}",
                    lang.pick("Koruma açık. Son tarama:", "Protection is on. Last scan:"),
                    ago(t.elapsed().as_secs(), lang)
                ),
                _ => lang.pick("Birkaç saniye sürer.", "This takes a few seconds.").into(),
            };
            ui.label(RichText::new(sub).color(p.muted));
            let files = match (s.files, lang) {
                (Some(n), Lang::Tr) => format!("{n} dosyanın içine bakıldı."),
                (Some(n), Lang::En) => format!("Looked inside {n} files."),
                (None, _) => lang
                    .pick("Jar, mod ve programların içine bakılıyor…", "Looking inside jars, mods and programs…")
                    .into(),
            };
            ui.label(RichText::new(files).color(p.muted));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.add_enabled(!s.busy, egui::Button::new(lang.pick("Şimdi tara", "Scan now"))).clicked() {
                todo.push(Todo::Send(Command::Scan));
            }
            let check = egui::Button::new(lang.pick("Dosya kontrol et…", "Check a file…"));
            let hint = lang.pick(
                "Dosya veya klasörü bu pencereye de sürükleyebilirsin.",
                "You can also drop a file or folder on this window.",
            );
            if ui.add_enabled(!s.busy, check).on_hover_text(hint).clicked() {
                todo.push(Todo::Pick);
            }
        });
    });
    ui.add_space(14.0);
    for f in &s.findings {
        finding(ui, f, s.busy, lang, todo);
        ui.add_space(8.0);
    }
    if s.findings.is_empty() && s.last_scan.is_some() {
        card(ui, |ui| {
            ui.label(strong(lang.pick("Kapan neye bakıyor?", "What does Kapan watch?"), 16.0));
            for line in [
                lang.pick(
                    "Windows dosyası veya belge gibi görünen programlar",
                    "Programs disguised as Windows files or documents",
                ),
                lang.pick(
                    "Bilgisayar açılınca gizlice başlayan programlar",
                    "Programs that quietly start with your computer",
                ),
                lang.pick(
                    "Bilinmeyen bir programın internete sürekli bağlı kalması",
                    "Unknown programs that stay connected to the internet",
                ),
                lang.pick(
                    "Kameranı veya mikrofonunu kullanan bilinmeyen programlar",
                    "Unknown programs using your camera or microphone",
                ),
                lang.pick(
                    "Discord, tarayıcı veya Minecraft hesabını çalan jar, mod ve programlar",
                    "Jars, mods and programs that steal Discord, browser or Minecraft accounts",
                ),
                lang.pick("AnyDesk gibi uzaktan erişim programları", "Remote access programs such as AnyDesk"),
            ] {
                ui.label(RichText::new(format!("•  {line}")).color(p.muted));
            }
        });
    }
}

fn finding(ui: &mut egui::Ui, f: &Finding, busy: bool, lang: Lang, todo: &mut Vec<Todo>) {
    card(ui, |ui| {
        let p = palette(ui);
        let color = match f.level {
            Level::Danger => p.danger,
            Level::Suspicious => p.warn,
            Level::Notice => p.accent,
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(strong(&f.name, 18.0));
            ui.label(strong(text::level(f.level, lang), 14.0).color(color));
        });
        ui.label(text::advice(f.level, lang));
        ui.add_space(4.0);
        for r in &f.reasons {
            ui.label(RichText::new(format!("•  {}", text::reason(r, lang))).color(p.muted));
        }
        if f.reasons.iter().any(|r| r.is_theft()) {
            ui.add_space(4.0);
            ui.label(text::theft_advice(lang));
        }
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            let stop = match (f.level, &f.file) {
                (Level::Notice, _) | (_, None) => lang.pick("Durdur", "Stop it"),
                _ => lang.pick("Durdur ve karantinaya al", "Stop and quarantine"),
            };
            if primary(ui, !busy, stop) {
                todo.push(Todo::Send(Command::Stop(f.clone())));
            }
            if ui.add_enabled(!busy, egui::Button::new(lang.pick("Güveniyorum", "I trust it"))).clicked() {
                todo.push(Todo::Send(Command::Trust(f.clone())));
            }
        });
        let title = RichText::new(lang.pick("Ayrıntılar", "Details")).color(p.muted);
        egui::CollapsingHeader::new(title).id_salt(&f.key).show(ui, |ui| {
            if let Some(file) = &f.file {
                ui.add(egui::Label::new(RichText::new(file).small()).wrap().selectable(true));
                if ui.button(lang.pick("Klasörde göster", "Show in folder")).clicked() {
                    show_in_folder(file);
                }
            }
            for q in &f.procs {
                let process = lang.pick("Çalışan süreç", "Running process");
                ui.label(RichText::new(format!("{process}: {} ({})", q.name, q.pid)).small());
            }
            for a in &f.autoruns {
                ui.label(RichText::new(text::autorun(&a.kind, lang)).small());
                ui.add(egui::Label::new(RichText::new(&a.command).small().color(p.muted)).wrap().selectable(true));
            }
        });
    });
}

impl App {
    fn tabs(&mut self, ui: &mut egui::Ui, lang: Lang) {
        let p = palette(ui);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 22.0;
            for (tab, name) in [
                (Tab::Status, lang.pick("Durum", "Status")),
                (Tab::Quarantine, lang.pick("Karantina", "Quarantine")),
                (Tab::Settings, lang.pick("Ayarlar", "Settings")),
            ] {
                let on = self.tab == tab;
                let text = if on { strong(name, 15.0) } else { RichText::new(name).color(p.muted) };
                let r = ui.add(egui::Button::new(text).frame(false));
                if on || r.has_focus() {
                    let y = r.rect.bottom() + 1.0;
                    ui.painter().hline(r.rect.x_range(), y, Stroke::new(2.0, if on { p.accent } else { p.muted }));
                }
                if r.clicked() {
                    self.tab = tab;
                }
            }
            if self.demo {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(lang.pick("Örnek veriler", "Sample data")).color(p.warn));
                });
            }
        });
    }

    fn outcome(&self, ui: &mut egui::Ui, s: &State, lang: Lang, todo: &mut Vec<Todo>) {
        let Some(o) = &s.outcome else { return };
        let p = palette(ui);
        let (message, report) = match o {
            Outcome::Checked(n, c) => (checked_message(n, c, lang), None),
            Outcome::Error(e) => (format!("{}: {e}", lang.pick("İşlem yapılamadı", "That did not work")), None),
            Outcome::Stopped(n, r) if r.ok() => (
                match lang {
                    Lang::Tr => format!("{n} durduruldu. Yanlışlık olduysa Karantina sekmesinden geri alabilirsin."),
                    Lang::En => format!("{n} was stopped. If this was a mistake, undo it on the Quarantine tab."),
                },
                Some(r),
            ),
            Outcome::Stopped(n, r) => (
                match lang {
                    Lang::Tr => format!("{n} tam olarak durdurulamadı."),
                    Lang::En => format!("{n} could not be stopped completely."),
                },
                Some(r),
            ),
            Outcome::Restored(n, r) if r.ok() => (
                match lang {
                    Lang::Tr => format!("{n} geri yüklendi ve güvenilenlere eklendi."),
                    Lang::En => format!("{n} was restored and added to your trusted programs."),
                },
                Some(r),
            ),
            Outcome::Restored(n, r) => (
                match lang {
                    Lang::Tr => format!("{n} tam olarak geri yüklenemedi."),
                    Lang::En => format!("{n} could not be restored completely."),
                },
                Some(r),
            ),
        };
        card(ui, |ui| {
            let color = match o {
                Outcome::Checked(_, c) if c.found == 0 => p.text,
                _ if report.is_some_and(|r| r.ok()) => p.good,
                _ => p.danger,
            };
            ui.label(strong(message, 15.0).color(color));
            if matches!(o, Outcome::Checked(_, c) if c.found == 0 && c.files > 0) {
                ui.label(
                    RichText::new(lang.pick(
                        "Bu, dosyanın güvenli olduğunu kanıtlamaz. Kaynağına güvenmiyorsan açma.",
                        "This does not prove the file is safe. If you do not trust where it came from, do not open it.",
                    ))
                    .color(p.muted),
                );
            }
            for (step, e) in report.iter().flat_map(|r| &r.failures) {
                use kapan::win::remedy::Step::*;
                let what = match step {
                    StopProcess => lang.pick("Program kapatılamadı", "Could not close the program"),
                    DisableAutorun => {
                        lang.pick("Açılışta başlaması engellenemedi", "Could not stop it starting with Windows")
                    }
                    Quarantine => lang.pick("Dosya karantinaya alınamadı", "Could not quarantine the file"),
                    Restore => lang.pick("Geri yüklenemedi", "Could not restore"),
                };
                ui.label(RichText::new(format!("•  {what}: {e}")).color(p.muted));
            }
            ui.horizontal(|ui| {
                if report.is_some_and(|r| r.needs_admin) && !self.admin {
                    let t = lang.pick("Yönetici olarak yeniden aç", "Reopen as administrator");
                    if primary(ui, true, t) {
                        todo.push(Todo::Elevate);
                    }
                }
                if ui.button(lang.pick("Tamam", "OK")).clicked() {
                    todo.push(Todo::Dismiss);
                }
            });
        });
        ui.add_space(14.0);
    }

    fn quarantine(&mut self, ui: &mut egui::Ui, s: &State, lang: Lang, todo: &mut Vec<Todo>) {
        let p = palette(ui);
        ui.label(strong(lang.pick("Karantina", "Quarantine"), 25.0));
        let about = if s.records.is_empty() {
            lang.pick("Durdurduğun programlar burada durur.", "Programs you stop are kept here.")
        } else {
            lang.pick("Buradaki programlar çalışamaz.", "Programs here cannot run.")
        };
        ui.label(RichText::new(about).color(p.muted));
        ui.add_space(14.0);
        for r in &s.records {
            card(ui, |ui| {
                ui.label(strong(&r.name, 16.0));
                let when = ago(now().saturating_sub(r.when), lang);
                ui.label(RichText::new(format!("{} {when}", lang.pick("Durduruldu:", "Stopped:"))).color(p.muted));
                if let Some(f) = &r.file {
                    ui.add(egui::Label::new(RichText::new(&f.original).small().color(p.muted)).wrap());
                }
                ui.horizontal(|ui| {
                    if ui.add_enabled(!s.busy, egui::Button::new(lang.pick("Geri yükle", "Restore"))).clicked() {
                        todo.push(Todo::Send(Command::Restore(r.clone())));
                    }
                    let delete = lang.pick("Kalıcı olarak sil", "Delete permanently");
                    if ui.add_enabled(!s.busy, egui::Button::new(RichText::new(delete).color(p.danger))).clicked() {
                        self.deleting = Some(r.clone());
                    }
                });
            });
            ui.add_space(8.0);
        }
    }

    fn confirm_delete(&mut self, ui: &mut egui::Ui, r: Record, lang: Lang, todo: &mut Vec<Todo>) {
        let modal = egui::Modal::new(egui::Id::unique("sil")).show(ui.ctx(), |ui| {
            ui.set_width(360.0);
            let title = match lang {
                Lang::Tr => format!("{} kalıcı olarak silinsin mi?", r.name),
                Lang::En => format!("Delete {} permanently?", r.name),
            };
            ui.label(strong(title, 17.0));
            ui.label(lang.pick("Bu işlem geri alınamaz.", "This cannot be undone."));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let p = palette(ui);
                let delete = egui::Button::new(
                    strong(lang.pick("Kalıcı olarak sil", "Delete permanently"), 15.0).color(p.danger),
                );
                if ui.add(delete).clicked() {
                    todo.push(Todo::Send(Command::Delete(r.clone())));
                    self.deleting = None;
                }
                if ui.button(lang.pick("Vazgeç", "Cancel")).clicked() {
                    self.deleting = None;
                }
            });
        });
        if modal.should_close() {
            self.deleting = None;
        }
    }

    fn settings(&mut self, ui: &mut egui::Ui, s: &State, lang: Lang, todo: &mut Vec<Todo>) {
        let p = palette(ui);
        ui.label(strong(lang.pick("Ayarlar", "Settings"), 25.0));
        ui.add_space(8.0);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(lang.pick("Dil", "Language"));
                for (l, name) in [(Lang::Tr, "Türkçe"), (Lang::En, "English")] {
                    if ui.radio(lang == l, name).clicked() && lang != l {
                        todo.push(Todo::Send(Command::SetLang(l)));
                    }
                }
            });
            ui.add_space(4.0);
            let mut on = self.autostart;
            let label = lang.pick("Bilgisayar açılınca korumayı başlat", "Start protection with Windows");
            if ui.add_enabled(!self.demo, egui::Checkbox::new(&mut on, label)).changed() {
                let _ = set_autostart(on);
                self.autostart = autostart_on();
            }
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            let mut o = options_of(&s.config);
            let before = o;
            let free = !self.demo && !s.busy;
            let label = lang.pick("Tuzak dosyalar kullan", "Use bait files");
            ui.add_enabled(free, egui::Checkbox::new(&mut o.baits, label));
            ui.label(
                RichText::new(lang.pick(
                    "Kapan, AppData klasörüne sahte tarayıcı, Discord ve cüzdan dosyaları koyar. Bunları açan programı sana bildirir. Kapan'dan çıkınca silinirler.",
                    "Kapan places fake browser, Discord and wallet files in your AppData folder and tells you which program opens them. They are removed when you quit Kapan.",
                ))
                .color(p.muted),
            );
            if let Some((n, _)) = s.watching.as_ref().filter(|w| w.0 > 0) {
                ui.label(format!("{n} {}", lang.pick("tuzak dosya kurulu.", "bait files in place.")));
            }
            ui.add_space(6.0);
            let label =
                lang.pick("Discord ve tarayıcı hesap dosyalarını izle", "Watch Discord and browser account files");
            ui.add_enabled(free, egui::Checkbox::new(&mut o.guard, label));
            ui.label(
                RichText::new(lang.pick(
                    "Bu dosyaları başka bir program açarsa haber verir. Kapan içlerini okumaz.",
                    "Tells you when another program opens these files. Kapan does not read them.",
                ))
                .color(p.muted),
            );
            if let Some((_, apps)) = s.watching.as_ref().filter(|w| !w.1.is_empty()) {
                ui.label(format!("{}: {}", lang.pick("İzleniyor", "Watching"), apps.join(", ")));
            }
            if s.watching.is_none() && !s.busy && (o.baits || o.guard) {
                ui.label(lang.pick("Bu bilgisayarda kurulamadı.", "Could not be set up on this computer."));
            }
            if o != before {
                todo.push(Todo::Send(Command::Watch(o)));
            }
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            ui.label(strong(lang.pick("Yönetici izni", "Administrator access"), 16.0));
            if self.admin {
                ui.label(lang.pick("Kapan yönetici olarak çalışıyor.", "Kapan is running as administrator."));
            } else {
                ui.label(lang.pick(
                    "Kapan izinsiz de çalışır. Bazı programları durdurmak için yönetici izni gerekebilir.",
                    "Kapan works without it. Stopping some programs may need administrator access.",
                ));
                let t = lang.pick("Yönetici olarak yeniden aç", "Reopen as administrator");
                if ui.add_enabled(!self.demo, egui::Button::new(t)).clicked() {
                    todo.push(Todo::Elevate);
                }
            }
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            ui.label(strong(lang.pick("Güvendiğin programlar", "Programs you trust"), 16.0));
            if s.config.trusted.is_empty() {
                ui.label(RichText::new(lang.pick("Henüz yok.", "None yet.")).color(p.muted));
            }
            for t in &s.config.trusted {
                ui.horizontal(|ui| {
                    ui.label(&t.name);
                    let remove = egui::Button::new(lang.pick("Güvenme", "Stop trusting"));
                    if ui.push_id(&t.id, |ui| ui.add_enabled(!s.busy, remove)).inner.clicked() {
                        todo.push(Todo::Send(Command::Untrust(t.id.clone())));
                    }
                });
            }
        });
        ui.add_space(8.0);
        ui.label(
            RichText::new(format!(
                "Kapan {} · {}",
                env!("CARGO_PKG_VERSION"),
                lang.pick(
                    "Antivirüsün yerini tutmaz, onunla birlikte çalışır. Hiçbir veriyi internete göndermez.",
                    "Works alongside your antivirus, not instead of it. Sends nothing to the internet."
                )
            ))
            .small()
            .color(p.muted),
        );
    }
}
