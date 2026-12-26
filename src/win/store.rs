//! Ayarlar ve karantina kasası (`%LOCALAPPDATA%\Kapan`).

use super::bait::Placed;
use super::reg::Raw;
use crate::model::{Finding, Hive};
use crate::text::Lang;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Trusted {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub lang: Option<Lang>,
    pub trusted: Vec<Trusted>,
    /// Kullanıcı tuzak dosyaları kapattı mı?
    pub no_baits: bool,
    /// Gerçek hesap dosyalarındaki nöbeti kapattı mı?
    pub no_guard: bool,
}

/// Bir başlangıç kaydını eski haline döndürmek için gereken her şey.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Undo {
    Registry { hive: Hive, subkey: String, wow64: bool, value: String, raw: Raw },
    Task { path: String },
    File(StoredFile),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredFile {
    pub blob: String,
    pub original: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub when: u64,
    pub name: String,
    pub trust: Trusted,
    pub file: Option<StoredFile>,
    pub undo: Vec<Undo>,
}

impl Record {
    fn files(&self) -> impl Iterator<Item = &StoredFile> {
        let undo = self.undo.iter().filter_map(|u| if let Undo::File(f) = u { Some(f) } else { None });
        self.file.iter().chain(undo)
    }
}

#[derive(Clone)]
pub struct Store {
    root: PathBuf,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match f.read(&mut buf)? {
            0 => return Ok(hex(&h.finalize())),
            n => h.update(&buf[..n]),
        }
    }
}

/// Kullanıcının "güveniyorum" kararının neye bağlandığı. İmzalı dosyalarda yol ve
/// yayıncı (güncellemeden sonra tekrar sormamak için), imzasızlarda içerik özeti:
/// dosyanın yerine başka bir şey konursa güven düşer.
pub fn trust_id(f: &Finding) -> String {
    trust_id_with(f, &mut |p| sha256_file(Path::new(p)).ok())
}

pub fn trust_id_with(f: &Finding, hash: &mut dyn FnMut(&str) -> Option<String>) -> String {
    if let Some(file) = &f.file {
        if let Some(p) = &f.publisher {
            return format!("signed|{p}|{}", file.to_lowercase());
        }
        if let Some(h) = hash(file) {
            return format!("sha256|{h}");
        }
    }
    let autoruns: Vec<String> = f.autoruns.iter().map(|a| format!("{:?}={}", a.kind, a.command)).collect();
    let started: Vec<u64> = f.procs.iter().map(|p| p.started).collect();
    format!("item|{}|{started:?}|{}", f.key, autoruns.join("|"))
}

impl Store {
    pub fn open(root: PathBuf) -> io::Result<Store> {
        fs::create_dir_all(root.join("karantina"))?;
        Ok(Store { root })
    }

    pub fn default_location() -> io::Result<Store> {
        let base = std::env::var_os("LOCALAPPDATA").ok_or(io::ErrorKind::NotFound)?;
        Store::open(PathBuf::from(base).join("Kapan"))
    }

    fn vault(&self) -> PathBuf {
        self.root.join("karantina")
    }

    /// Yarıda kesilirse eski dosya bozulmasın diye önce yanına yazar.
    fn write_json<T: Serialize>(&self, path: &Path, value: &T) -> io::Result<()> {
        let tmp = path.with_extension("tmp");
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(value)?)?;
        f.sync_all()?;
        drop(f);
        fs::rename(tmp, path)
    }

    pub fn config(&self) -> Config {
        fs::read(self.root.join("ayarlar.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save_config(&self, c: &Config) -> io::Result<()> {
        self.write_json(&self.root.join("ayarlar.json"), c)
    }

    /// Diske konmuş tuzakların listesi (bkz. `bait`).
    pub fn baits(&self) -> Vec<Placed> {
        fs::read(self.bait_list()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn bait_list(&self) -> PathBuf {
        self.root.join("tuzaklar.json")
    }

    pub fn save_baits(&self, list: &[Placed]) -> io::Result<()> {
        self.write_json(&self.bait_list(), &list)
    }

    pub fn scratch(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    pub fn new_record(&self, name: &str, trust: Trusted) -> Record {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        Record { id: format!("{nanos:x}"), when: now(), name: name.into(), trust, file: None, undo: vec![] }
    }

    pub fn save_record(&self, r: &Record) -> io::Result<()> {
        self.write_json(&self.vault().join(format!("{}.json", r.id)), r)
    }

    pub fn records(&self) -> Vec<Record> {
        let Ok(dir) = fs::read_dir(self.vault()) else { return vec![] };
        let mut out: Vec<Record> = dir
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| serde_json::from_slice(&fs::read(e.path()).ok()?).ok())
            .collect();
        out.sort_by_key(|r| std::cmp::Reverse(r.when));
        out
    }

    /// Dosyayı çalıştırılamaz biçimde kasaya kopyalar ve kopyayı doğrular. Asıl dosyaya dokunmaz.
    pub fn put(&self, original: &Path, record: &str, n: usize) -> io::Result<StoredFile> {
        let blob = format!("{record}-{n}.kapan");
        let target = self.vault().join(&blob);
        let result = (|| {
            let sha256 = transcode(original, &target)?;
            // Diskteki kopyayı geri okuyup aslıyla karşılaştır.
            let mut check = Sha256::new();
            stream(fs::File::open(&target)?, |b| {
                check.update(b);
                Ok(())
            })?;
            if hex(&check.finalize()) != sha256 {
                return Err(io::Error::other("karantina kopyası doğrulanamadı"));
            }
            Ok(StoredFile { blob: blob.clone(), original: original.to_string_lossy().into(), sha256 })
        })();
        if result.is_err() {
            let _ = fs::remove_file(&target);
        }
        result
    }

    /// Dosyayı eski yerine koyar. Orada başka bir dosya varsa üzerine yazmaz.
    pub fn take_out(&self, f: &StoredFile) -> io::Result<()> {
        let original = Path::new(&f.original);
        if let Some(dir) = original.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut out = fs::File::options().write(true).create_new(true).open(original)?;
        let mut hash = Sha256::new();
        let copied = stream(fs::File::open(self.blob(f)?)?, |b| {
            hash.update(b);
            out.write_all(b)
        })
        .and_then(|()| out.sync_all());
        drop(out);
        let damaged = hex(&hash.finalize()) != f.sha256;
        if copied.is_err() || damaged {
            let _ = fs::remove_file(original);
            copied?;
            return Err(io::Error::other("karantinadaki kopya bozulmuş"));
        }
        Ok(())
    }

    fn blob(&self, f: &StoredFile) -> io::Result<PathBuf> {
        // Kayıt dosyası elle değiştirilip kasanın dışını gösteremesin.
        if f.blob.contains(['\\', '/', ':']) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(self.vault().join(&f.blob))
    }

    /// Kaydı `left` ile değiştirir ve artık gerekmeyen kopyaları siler.
    pub fn shrink_record(&self, old: &Record, left: &Record) -> io::Result<()> {
        self.save_record(left)?;
        let keep: Vec<_> = left.files().collect();
        for f in old.files().filter(|f| !keep.contains(f)) {
            self.remove_blob(f)?;
        }
        Ok(())
    }

    fn remove_blob(&self, f: &StoredFile) -> io::Result<()> {
        match fs::remove_file(self.blob(f)?) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Kalıcı olarak siler; geri dönüşü yoktur.
    pub fn forget(&self, r: &Record) -> io::Result<()> {
        for f in r.files() {
            self.remove_blob(f)?;
        }
        fs::remove_file(self.vault().join(format!("{}.json", r.id)))
    }
}

const MASK: u8 = 0xA7;

/// Maskelenmiş dosyayı parça parça açar.
fn stream(mut f: fs::File, mut each: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        buf[..n].iter_mut().for_each(|b| *b ^= MASK);
        each(&buf[..n])?;
    }
}

/// Maskeleyerek kopyalar: kasadaki dosya yanlışlıkla çalıştırılamaz ve antivirüsü
/// tetiklemez. Güvenlik amaçlı şifreleme değildir. Aslının SHA-256 özetini döndürür.
fn transcode(from: &Path, to: &Path) -> io::Result<String> {
    let (mut src, mut dst) = (fs::File::open(from)?, fs::File::create(to)?);
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        buf[..n].iter_mut().for_each(|b| *b ^= MASK);
        dst.write_all(&buf[..n])?;
    }
    dst.sync_all()?;
    Ok(hex(&hash.finalize()))
}
