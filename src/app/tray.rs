//! Saat yanındaki simge, bildirimler ve tek kopya çalışma.

use kapan::text::Lang;
use kapan::win::wide;
use std::cell::RefCell;
use std::sync::mpsc::channel;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, w};

const CLASS: PCWSTR = w!("KapanTepsi");
const FROM_ICON: u32 = WM_APP + 1;
const SHOW_BALLOON: u32 = WM_APP + 2;
/// İkinci kez açılan kopya, çalışan kopyadan penceresini göstermesini ister.
const OPEN_WINDOW: u32 = WM_APP + 3;
const SET_LANG: u32 = WM_APP + 4;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Event {
    Open,
    Scan,
    Quit,
}

struct Shared {
    on_event: Box<dyn Fn(Event)>,
    lang: Lang,
    taskbar_created: u32,
}

thread_local! {
    static SHARED: RefCell<Option<Shared>> = const { RefCell::new(None) };
}

#[derive(Clone, Copy)]
pub struct Tray(isize);

struct Balloon {
    title: String,
    text: String,
    urgent: bool,
}

/// Çalışan başka bir Kapan varsa onu öne getirir.
pub fn wake_other() -> bool {
    unsafe {
        let Ok(h) = FindWindowW(CLASS, PCWSTR::null()) else { return false };
        // Öne gelme hakkını çalışan kopyaya devret.
        let mut pid = 0;
        GetWindowThreadProcessId(h, Some(&mut pid));
        let _ = AllowSetForegroundWindow(pid);
        PostMessageW(Some(h), OPEN_WINDOW, WPARAM(0), LPARAM(0)).is_ok()
    }
}

impl Tray {
    pub fn start(lang: Lang, on_event: impl Fn(Event) + Send + 'static) -> Option<Tray> {
        let (send, receive) = channel();
        std::thread::spawn(move || unsafe {
            let hwnd = create(lang, Box::new(on_event));
            let _ = send.send(hwnd.map(|h| h.0 as isize));
            if hwnd.is_none() {
                return;
            }
            let mut m = MSG::default();
            while GetMessageW(&mut m, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&m);
                DispatchMessageW(&m);
            }
        });
        receive.recv().ok().flatten().map(Tray)
    }

    fn post(&self, msg: u32, l: isize) -> bool {
        unsafe { PostMessageW(Some(HWND(self.0 as _)), msg, WPARAM(0), LPARAM(l)) }.is_ok()
    }

    pub fn notify(&self, title: &str, text: &str, urgent: bool) {
        let b = Box::into_raw(Box::new(Balloon { title: title.into(), text: text.into(), urgent }));
        if !self.post(SHOW_BALLOON, b as isize) {
            drop(unsafe { Box::from_raw(b) });
        }
    }

    pub fn set_lang(&self, lang: Lang) {
        self.post(SET_LANG, (lang == Lang::En) as isize);
    }

    pub fn remove(&self) {
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &base(HWND(self.0 as _)));
        }
    }
}

fn base(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW { cbSize: size_of::<NOTIFYICONDATAW>() as u32, hWnd: hwnd, uID: 1, ..Default::default() }
}

/// Sığmazsa keser; sondaki sıfırı korur.
fn copy<const N: usize>(s: &str) -> [u16; N] {
    let mut out = [0u16; N];
    for (o, u) in out[..N - 1].iter_mut().zip(s.encode_utf16()) {
        *o = u;
    }
    out
}

unsafe fn add_icon(hwnd: HWND) -> bool {
    unsafe {
        let mut n = base(hwnd);
        n.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        n.uCallbackMessage = FROM_ICON;
        let module = GetModuleHandleW(None).ok().map(Into::into);
        // winresource simgeyi 1 numarayla ekler.
        n.hIcon = LoadIconW(module, PCWSTR(1 as _)).or_else(|_| LoadIconW(None, IDI_APPLICATION)).unwrap_or_default();
        n.szTip = copy("Kapan");
        Shell_NotifyIconW(NIM_ADD, &n).as_bool()
    }
}

unsafe fn create(lang: Lang, on_event: Box<dyn Fn(Event)>) -> Option<HWND> {
    unsafe {
        let module = GetModuleHandleW(None).ok()?;
        let class = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: module.into(),
            lpszClassName: CLASS,
            ..Default::default()
        };
        RegisterClassW(&class);
        // Görünmez ama üst düzey: yalnızca-mesaj pencereleri TaskbarCreated yayınını almaz.
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            CLASS,
            CLASS,
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            None,
            None,
            Some(module.into()),
            None,
        )
        .ok()?;
        let taskbar_created = RegisterWindowMessageW(w!("TaskbarCreated"));
        // Kapan yönetici olarak çalışırken de Gezgin ve ikinci kopya mesaj gönderebilsin.
        for m in [taskbar_created, OPEN_WINDOW] {
            let _ = ChangeWindowMessageFilterEx(hwnd, m, MSGFLT_ALLOW, None);
        }
        SHARED.with(|s| *s.borrow_mut() = Some(Shared { on_event, lang, taskbar_created }));
        // Oturum açılırken görev çubuğu henüz hazır olmayabilir; TaskbarCreated gelince yeniden eklenir.
        add_icon(hwnd);
        Some(hwnd)
    }
}

fn emit(e: Event) {
    SHARED.with(|s| {
        if let Some(s) = s.borrow().as_ref() {
            (s.on_event)(e);
        }
    });
}

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            FROM_ICON => match l.0 as u32 {
                WM_LBUTTONUP | NIN_BALLOONUSERCLICK => emit(Event::Open),
                WM_RBUTTONUP => menu(hwnd),
                _ => {}
            },
            OPEN_WINDOW => emit(Event::Open),
            SET_LANG => SHARED.with(|s| {
                if let Some(s) = s.borrow_mut().as_mut() {
                    s.lang = if l.0 == 1 { Lang::En } else { Lang::Tr };
                }
            }),
            SHOW_BALLOON => {
                let b = Box::from_raw(l.0 as *mut Balloon);
                let mut n = base(hwnd);
                n.uFlags = NIF_INFO;
                n.szInfoTitle = copy(&b.title);
                n.szInfo = copy(&b.text);
                n.dwInfoFlags = if b.urgent { NIIF_WARNING } else { NIIF_INFO };
                let _ = Shell_NotifyIconW(NIM_MODIFY, &n);
            }
            m if SHARED.with(|s| s.borrow().as_ref().is_some_and(|s| s.taskbar_created == m)) => {
                add_icon(hwnd);
            }
            _ => return DefWindowProcW(hwnd, msg, w, l),
        }
        LRESULT(0)
    }
}

unsafe fn menu(hwnd: HWND) {
    unsafe {
        let lang = SHARED.with(|s| s.borrow().as_ref().map_or(Lang::Tr, |s| s.lang));
        let Ok(menu) = CreatePopupMenu() else { return };
        let items = [
            (Event::Open, lang.pick("Kapan'ı aç", "Open Kapan")),
            (Event::Scan, lang.pick("Şimdi tara", "Scan now")),
            (Event::Quit, lang.pick("Korumayı kapat ve çık", "Turn off protection and exit")),
        ];
        for (i, (_, label)) in items.iter().enumerate() {
            let text = wide(label);
            let _ = AppendMenuW(menu, MF_STRING, i + 1, PCWSTR(text.as_ptr()));
        }
        let mut at = POINT::default();
        let _ = GetCursorPos(&mut at);
        let _ = SetForegroundWindow(hwnd);
        let picked = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, at.x, at.y, None, hwnd, None);
        let _ = DestroyMenu(menu);
        if let Some((e, _)) = (picked.0 as usize).checked_sub(1).and_then(|i| items.get(i)) {
            emit(*e);
        }
    }
}
