//! Dijital imza doğrulama: önce dosyanın içindeki imza, yoksa Windows katalogları.

use super::{Handle, from_wide, wide};
use crate::model::Signature;
use std::collections::HashMap;
use std::ffi::c_void;
use std::os::windows::fs::MetadataExt;
use windows::Win32::Foundation::{GENERIC_READ, HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::*;
use windows::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
use windows::Win32::Security::WinTrust::*;
use windows::Win32::Storage::FileSystem::*;
use windows::core::PCWSTR;

/// İmza doğrulamak pahalıdır; dosya değişmedikçe sonucu hatırlar.
#[derive(Default)]
pub struct Cache(HashMap<String, (u64, u64, Signature)>);

impl Cache {
    pub fn check(&mut self, path: &str) -> Option<Signature> {
        let meta = std::fs::metadata(path).ok()?;
        let (modified, size) = (meta.last_write_time(), meta.file_size());
        let lower = path.to_lowercase();
        if let Some((m, s, sig)) = self.0.get(&lower)
            && (*m, *s) == (modified, size)
        {
            return Some(sig.clone());
        }
        let sig = check(path);
        // Okunamadıysa sonraki seferde yeniden denensin.
        if sig != Signature::Unknown {
            self.0.insert(lower, (modified, size, sig.clone()));
        }
        Some(sig)
    }
}

const NO_SIGNATURE: u32 = 0x800B0100;
const PROVIDER_UNKNOWN: u32 = 0x800B0001;
const SUBJECT_FORM_UNKNOWN: u32 = 0x800B0003;
const BAD_DIGEST: u32 = 0x80096010;

fn verify(union: WINTRUST_DATA_0, choice: WINTRUST_DATA_UNION_CHOICE) -> (u32, Option<String>) {
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: union,
        dwStateAction: WTD_STATEACTION_VERIFY,
        // İnternete çıkma: tarama çevrimdışı da aynı sonucu vermeli.
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let none = HWND(-1isize as *mut c_void);
    let ptr = &mut data as *mut WINTRUST_DATA as *mut c_void;
    unsafe {
        let status = WinVerifyTrust(none, &mut action, ptr) as u32;
        let publisher = (status == 0).then(|| publisher(data.hWVTStateData)).flatten();
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(none, &mut action, &mut data as *mut WINTRUST_DATA as *mut c_void);
        (status, publisher)
    }
}

unsafe fn publisher(state: HANDLE) -> Option<String> {
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0).as_ref()?;
        let cert = signer.pasCertChain.as_ref()?.pCert;
        let mut buf = [0u16; 256];
        CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
        Some(from_wide(&buf))
    }
}

pub fn check(path: &str) -> Signature {
    let wpath = wide(path);
    let Ok(file) = (unsafe {
        CreateFileW(
            PCWSTR(wpath.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }) else {
        return Signature::Unknown;
    };
    let file = Handle(file);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wpath.as_ptr()),
        hFile: file.0,
        ..Default::default()
    };
    match verify(WINTRUST_DATA_0 { pFile: &mut info }, WTD_CHOICE_FILE) {
        (0, publisher) => Signature::Trusted { publisher: publisher.unwrap_or_default() },
        (NO_SIGNATURE | PROVIDER_UNKNOWN | SUBJECT_FORM_UNKNOWN, _) => {
            by_catalog(&file, &wpath).unwrap_or(Signature::Unsigned)
        }
        (BAD_DIGEST, _) => Signature::Tampered,
        _ => Signature::Untrusted,
    }
}

/// Windows dosyalarının çoğu kendi içinde değil, katalog dosyalarında imzalıdır.
fn by_catalog(file: &Handle, wpath: &[u16]) -> Option<Signature> {
    let algorithm = wide("SHA256");
    unsafe {
        let mut admin = 0isize;
        CryptCATAdminAcquireContext2(&mut admin, None, PCWSTR(algorithm.as_ptr()), None, None).ok()?;
        let mut hash = [0u8; 64];
        let mut len = hash.len() as u32;
        let mut result = None;
        if CryptCATAdminCalcHashFromFileHandle2(admin, file.0, &mut len, Some(hash.as_mut_ptr()), None).is_ok() {
            let hash = &mut hash[..len as usize];
            let catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, None, None);
            if catalog != 0 {
                let mut ci = CATALOG_INFO { cbStruct: size_of::<CATALOG_INFO>() as u32, ..Default::default() };
                if CryptCATCatalogInfoFromContext(catalog, &mut ci, 0).is_ok() {
                    let tag = wide(&hash.iter().map(|b| format!("{b:02X}")).collect::<String>());
                    let mut wci = WINTRUST_CATALOG_INFO {
                        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                        pcwszCatalogFilePath: PCWSTR(ci.wszCatalogFile.as_ptr()),
                        pcwszMemberTag: PCWSTR(tag.as_ptr()),
                        pcwszMemberFilePath: PCWSTR(wpath.as_ptr()),
                        hMemberFile: file.0,
                        pbCalculatedFileHash: hash.as_mut_ptr(),
                        cbCalculatedFileHash: len,
                        hCatAdmin: admin,
                        ..Default::default()
                    };
                    if let (0, p) = verify(WINTRUST_DATA_0 { pCatalog: &mut wci }, WTD_CHOICE_CATALOG) {
                        result = Some(Signature::Trusted { publisher: p.unwrap_or_default() });
                    }
                }
                let _ = CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
            }
        }
        let _ = CryptCATAdminReleaseContext(admin, 0);
        result
    }
}
