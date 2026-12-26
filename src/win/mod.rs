//! Windows'a dokunan her şey burada. `collect` yalnızca okur. Başka programlara
//! dokunan tek modül `remedy`dir; `bait` ise yalnızca kendi koyduğu tuzak dosyaları yazar ve siler.

pub mod autoruns;
pub mod bait;
pub mod collect;
pub mod files;
pub mod process;
pub mod reg;
pub mod remedy;
pub mod sign;
pub mod store;

use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::core::PCWSTR;

/// Sıfırla biten UTF-16 dizisi.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub fn from_wide(s: &[u16]) -> String {
    let end = s.iter().position(|c| *c == 0).unwrap_or(s.len());
    String::from_utf16_lossy(&s[..end])
}

pub fn expand_env(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let src = wide(s);
    let mut buf = vec![0u16; 32768];
    let n = unsafe { ExpandEnvironmentStringsW(PCWSTR(src.as_ptr()), Some(&mut buf)) };
    if n == 0 { s.to_string() } else { from_wide(&buf) }
}

/// `C:\Users\UZUNAD~1` gibi kısaltılmış yolları tam haline çevirir. Süreç yolları hep uzun
/// geldiği için, çevrilmezse aynı dosya iki ayrı dosya sanılır.
pub fn long_path(p: &Path) -> PathBuf {
    let Ok(real) = std::fs::canonicalize(p) else { return p.to_path_buf() };
    match real.to_string_lossy().strip_prefix(r"\\?\") {
        Some(plain) if !plain.starts_with("UNC") => plain.into(),
        _ => p.to_path_buf(),
    }
}

pub fn windows_dir() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase()
}

/// Yönetici olmayan programlar Kapan'ı sonlandıramasın, belleğine yazamasın ve bu izni geri
/// alamasın. Tepsi menüsünden çıkmak ve yönetici olarak kapatmak çalışmaya devam eder.
pub fn protect_self() -> std::io::Result<()> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::*;
    use windows::Win32::Security::*;
    use windows::Win32::System::Threading::GetCurrentProcess;
    // SY, BA: sistem ve yöneticiler her şeyi; AU: yalnızca temel bilgi ve bitmesini bekleme;
    // OW: sürecin sahibi olmak ek hak vermesin.
    let text = wide("D:P(A;;0x1FFFFF;;;SY)(A;;0x1FFFFF;;;BA)(A;;0x101000;;;AU)(A;;0x20000;;;OW)");
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(text.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )?;
        let r = SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, descriptor);
        LocalFree(Some(HLOCAL(descriptor.0)));
        Ok(r?)
    }
}

pub fn is_admin() -> bool {
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
}

pub fn turkish_ui() -> bool {
    const LANG_TURKISH: u16 = 0x1f;
    unsafe { windows::Win32::Globalization::GetUserDefaultUILanguage() & 0x3ff == LANG_TURKISH }
}

pub struct Handle(pub HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}
