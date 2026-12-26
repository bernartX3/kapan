//! Sistemin salt okunur fotoğrafını çeker ve kuralları uygular.

use super::bait::{self, Touches};
use super::files::{self, Shared};
use super::store::{Config, sha256_file, trust_id_with};
use super::{autoruns, process, sign, windows_dir};
use crate::model::*;
use crate::rules;
use crate::tracker::Tracker;
use std::collections::HashMap;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

const SLOW_EVERY: Duration = Duration::from_secs(60);

pub struct Collector {
    /// Anahtar: yol; değer: (değişiklik zamanı, boyut, imza). İmza doğrulamak pahalıdır.
    signatures: HashMap<String, (u64, u64, Signature)>,
    /// Güvenilenleri tanımak için özetler; büyük dosyaları her taramada yeniden okumamak için.
    hashes: HashMap<String, (u64, u64, String)>,
    /// Dosya tarayıcısıyla paylaşılır.
    pub contents: Shared,
    /// Tuzak dosyaları açanlar; tuzak nöbetçisiyle paylaşılır.
    pub touches: Touches,
    slow: Option<(Instant, Vec<Autorun>)>,
    tracker: Tracker,
    started: Instant,
}

impl Default for Collector {
    fn default() -> Self {
        Self {
            signatures: HashMap::new(),
            hashes: HashMap::new(),
            contents: Shared::default(),
            touches: Touches::default(),
            slow: None,
            tracker: Tracker::default(),
            started: Instant::now(),
        }
    }
}

pub fn exists(p: &str) -> bool {
    Path::new(p).is_file()
}

impl Collector {
    pub fn watching(touches: Touches) -> Collector {
        Collector { touches, ..Default::default() }
    }

    /// Müdahaleden sonra başlangıç kayıtlarının yeniden okunmasını sağlar.
    pub fn invalidate(&mut self) {
        self.slow = None;
    }

    pub fn snapshot(&mut self) -> std::io::Result<Snapshot> {
        let mut snap = Snapshot {
            windows_dir: windows_dir(),
            procs: process::list()?,
            conns: process::connections(),
            autoruns: autoruns::quick(),
            captures: autoruns::captures(),
            touches: bait::lock(&self.touches).clone(),
            ..Default::default()
        };
        if self.slow.as_ref().is_none_or(|(at, _)| at.elapsed() >= SLOW_EVERY) {
            self.slow = Some((Instant::now(), autoruns::slow()));
        }
        if let Some((_, slow)) = &self.slow {
            snap.autoruns.extend(slow.iter().cloned());
        }
        let public: Vec<Conn> = snap.conns.iter().filter(|c| rules::is_public(&c.remote)).cloned().collect();
        snap.persistent_pids = self.tracker.update(&public, self.started.elapsed().as_secs());
        snap.contents = files::lock(&self.contents).found.clone();
        snap.contents.retain(|p, _| exists(p));
        let java: Vec<u32> = snap.procs.iter().filter(|p| files::is_java(&p.name)).map(|p| p.pid).collect();
        if !java.is_empty() {
            for path in snap.contents.keys() {
                let mut pids = files::holders(path);
                pids.retain(|p| java.contains(p));
                snap.holders.insert(path.clone(), pids);
            }
        }
        for (lower, path) in rules::files_to_inspect(&snap, &exists) {
            if let Some(facts) = self.inspect(&lower, &path) {
                snap.files.insert(lower, facts);
            }
        }
        Ok(snap)
    }

    fn inspect(&mut self, lower: &str, path: &str) -> Option<FileFacts> {
        const HIDDEN: u32 = 2;
        let meta = std::fs::metadata(path).ok()?;
        let (modified, size) = (meta.last_write_time(), meta.file_size());
        let signature = match self.signatures.get(lower) {
            Some((m, s, sig)) if (*m, *s) == (modified, size) => sig.clone(),
            _ => {
                let sig = sign::check(path);
                // Okunamadıysa sonraki taramada yeniden denensin.
                if sig != Signature::Unknown {
                    self.signatures.insert(lower.into(), (modified, size, sig.clone()));
                }
                sig
            }
        };
        let age = meta.created().ok().and_then(|c| c.elapsed().ok());
        Some(FileFacts {
            signature,
            hidden: meta.file_attributes() & HIDDEN != 0,
            age_days: age.map(|a| a.as_secs() / 86400),
        })
    }

    fn hash(&mut self, path: &str) -> Option<String> {
        let meta = std::fs::metadata(path).ok()?;
        let stamp = (meta.last_write_time(), meta.file_size());
        if let Some((m, s, h)) = self.hashes.get(path)
            && (*m, *s) == stamp
        {
            return Some(h.clone());
        }
        let h = sha256_file(Path::new(path)).ok()?;
        self.hashes.insert(path.into(), (stamp.0, stamp.1, h.clone()));
        Some(h)
    }

    pub fn scan(&mut self, config: &Config) -> std::io::Result<Vec<Finding>> {
        let snap = self.snapshot()?;
        let mut found = rules::evaluate(&snap, &exists);
        let own = std::env::current_exe().map(|p| p.to_string_lossy().to_lowercase()).unwrap_or_default();
        found.retain(|f| f.key != own);
        if !config.trusted.is_empty() {
            found.retain(|f| {
                let id = trust_id_with(f, &mut |p| self.hash(p));
                !config.trusted.iter().any(|t| t.id == id)
            });
        }
        Ok(found)
    }
}
