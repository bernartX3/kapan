//! Kayıt defteri için küçük, kendini kapatan bir sarmalayıcı.

use super::{from_wide, wide};
use crate::model::Hive;
use std::io;
use windows::Win32::Foundation::{ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::*;
use windows::core::{PCWSTR, PWSTR};

pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

/// Türüyle birlikte ham değer; geri yüklerken bire bir aynısı yazılabilsin diye.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Raw {
    pub kind: u32,
    pub data: Vec<u8>,
}

impl Raw {
    pub fn text(&self) -> Option<String> {
        if self.kind != REG_SZ.0 && self.kind != REG_EXPAND_SZ.0 {
            return None;
        }
        let units: Vec<u16> = self.data.as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
        Some(from_wide(&units))
    }
    pub fn number(&self) -> Option<u64> {
        match self.data.len() {
            4 => Some(u32::from_le_bytes(self.data[..].try_into().ok()?) as u64),
            8 => Some(u64::from_le_bytes(self.data[..].try_into().ok()?)),
            _ => None,
        }
    }
    pub fn from_text(s: &str) -> Raw {
        Raw { kind: REG_SZ.0, data: wide(s).iter().flat_map(|u| u.to_le_bytes()).collect() }
    }
    pub fn from_u32(n: u32) -> Raw {
        Raw { kind: REG_DWORD.0, data: n.to_le_bytes().to_vec() }
    }
}

fn check(e: WIN32_ERROR) -> io::Result<()> {
    if e == ERROR_SUCCESS { Ok(()) } else { Err(io::Error::from_raw_os_error(e.0 as i32)) }
}

impl Key {
    fn root(hive: Hive) -> HKEY {
        match hive {
            Hive::CurrentUser => HKEY_CURRENT_USER,
            Hive::LocalMachine => HKEY_LOCAL_MACHINE,
        }
    }

    fn open_with(hive: Hive, path: &str, wow64: bool, access: REG_SAM_FLAGS) -> io::Result<Key> {
        let view = if wow64 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
        let path = wide(path);
        let mut key = HKEY::default();
        check(unsafe { RegOpenKeyExW(Self::root(hive), PCWSTR(path.as_ptr()), None, access | view, &mut key) })?;
        Ok(Key(key))
    }

    pub fn open(hive: Hive, path: &str, wow64: bool) -> io::Result<Key> {
        Self::open_with(hive, path, wow64, KEY_READ)
    }

    pub fn open_write(hive: Hive, path: &str, wow64: bool) -> io::Result<Key> {
        Self::open_with(hive, path, wow64, KEY_READ | KEY_SET_VALUE)
    }

    pub fn create(hive: Hive, path: &str) -> io::Result<Key> {
        let path = wide(path);
        let mut key = HKEY::default();
        check(unsafe {
            RegCreateKeyExW(
                Self::root(hive),
                PCWSTR(path.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
                None,
                &mut key,
                None,
            )
        })?;
        Ok(Key(key))
    }

    pub fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut buf = [0u16; 256];
        for i in 0.. {
            let mut len = buf.len() as u32;
            let e =
                unsafe { RegEnumKeyExW(self.0, i, Some(PWSTR(buf.as_mut_ptr())), &mut len, None, None, None, None) };
            if e != ERROR_SUCCESS {
                break;
            }
            out.push(from_wide(&buf[..len as usize]));
        }
        out
    }

    pub fn value_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut buf = vec![0u16; 16384];
        for i in 0.. {
            let mut len = buf.len() as u32;
            let e =
                unsafe { RegEnumValueW(self.0, i, Some(PWSTR(buf.as_mut_ptr())), &mut len, None, None, None, None) };
            if e != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        out
    }

    pub fn get(&self, name: &str) -> io::Result<Raw> {
        let name = wide(name);
        let name = PCWSTR(name.as_ptr());
        let mut kind = REG_VALUE_TYPE::default();
        let mut len = 0u32;
        check(unsafe { RegQueryValueExW(self.0, name, None, Some(&mut kind), None, Some(&mut len)) })?;
        let mut data = vec![0u8; len as usize];
        check(unsafe {
            RegQueryValueExW(self.0, name, None, Some(&mut kind), Some(data.as_mut_ptr()), Some(&mut len))
        })?;
        data.truncate(len as usize);
        Ok(Raw { kind: kind.0, data })
    }

    pub fn text(&self, name: &str) -> Option<String> {
        self.get(name).ok()?.text()
    }

    pub fn set(&self, name: &str, raw: &Raw) -> io::Result<()> {
        let name = wide(name);
        check(unsafe { RegSetValueExW(self.0, PCWSTR(name.as_ptr()), None, REG_VALUE_TYPE(raw.kind), Some(&raw.data)) })
    }

    pub fn delete(&self, name: &str) -> io::Result<()> {
        let name = wide(name);
        check(unsafe { RegDeleteValueW(self.0, PCWSTR(name.as_ptr())) })
    }
}
