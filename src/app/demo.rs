//! `--demo`: arayüzü uydurma verilerle gösterir. Sistemi taramaz ve değiştirmez.

use super::engine::State;
use kapan::model::*;
use kapan::rules::weight;
use kapan::win::store::{Record, StoredFile, Trusted, now};
use std::time::Instant;

fn finding(name: &str, file: &str, level: Level, reasons: Vec<Reason>, autorun: bool) -> Finding {
    let kind = AutorunKind::RunKey {
        hive: Hive::CurrentUser,
        subkey: kapan::win::autoruns::RUN.into(),
        value: "Updater".into(),
        wow64: false,
    };
    Finding {
        key: file.to_lowercase(),
        name: name.into(),
        file: Some(file.into()),
        publisher: None,
        procs: vec![ProcRef { pid: 4242, started: 0, name: name.into() }],
        autoruns: autorun
            .then(|| Autorun { kind, label: "Updater".into(), command: format!("\"{file}\"") })
            .into_iter()
            .collect(),
        score: reasons.iter().map(weight).sum::<u32>().min(100),
        reasons,
        level,
    }
}

pub fn state() -> State {
    let danger = finding(
        "fatura.pdf.exe",
        r"C:\Users\ornek\Downloads\fatura.pdf.exe",
        Level::Danger,
        vec![
            Reason::DoubleExtension,
            Reason::StartsWithWindows,
            Reason::TalksToInternet { remote: "203.0.113.24:4782".into() },
            Reason::NewFile { days: 0 },
        ],
        true,
    );
    let stealer = finding(
        "BedavaHile-1.8.9.jar",
        r"C:\Users\ornek\AppData\Roaming\.minecraft\mods\BedavaHile-1.8.9.jar",
        Level::Danger,
        vec![
            Reason::StealsDiscordToken,
            Reason::SendsDataTo { service: "Discord webhook".into() },
            Reason::ReadsGameSession,
        ],
        false,
    );
    let suspicious = finding(
        "sesyardimcisi.exe",
        r"C:\Users\ornek\AppData\Roaming\ses\sesyardimcisi.exe",
        Level::Suspicious,
        vec![Reason::UsesDevice { device: Device::Microphone }, Reason::UnsignedInUserFolder],
        false,
    );
    let notice = finding(
        "AnyDesk.exe",
        r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe",
        Level::Notice,
        vec![Reason::RemoteTool { product: "AnyDesk".into(), connected: true }],
        false,
    );
    let record = Record {
        id: "ornek".into(),
        when: now() - 2 * 86400,
        name: "svchost.exe".into(),
        trust: Trusted { id: "ornek".into(), name: "svchost.exe".into() },
        file: Some(StoredFile {
            blob: String::new(),
            original: r"C:\Users\ornek\AppData\Roaming\svchost.exe".into(),
            sha256: String::new(),
        }),
        undo: vec![],
    };
    State {
        findings: vec![stealer, danger, suspicious, notice],
        records: vec![record],
        files: Some(1284),
        watching: Some((13, vec!["Discord", "Chrome"])),
        last_scan: Some(Instant::now()),
        ..Default::default()
    }
}
