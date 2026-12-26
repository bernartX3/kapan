//! Arka plan iş parçacığı: düzenli tarar, kullanıcının istediği işlemleri yapar.

use kapan::model::{Finding, Level};
use kapan::rules::touch_subject;
use kapan::text::Lang;
use kapan::win::bait::{self, Baits, Touches};
use kapan::win::collect::{Collector, exists};
use kapan::win::files::{self, Checked, Scanner};
use kapan::win::remedy::{self, Report};
use kapan::win::store::{Config, Record, Store, Trusted, trust_id};
use kapan::win::turkish_ui;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const SCAN_EVERY: Duration = Duration::from_secs(5);

pub enum Command {
    Scan,
    /// Kullanıcının seçtiği ya da pencereye bıraktığı dosya veya klasörler.
    Check(Vec<PathBuf>),
    Stop(Finding),
    Trust(Finding),
    Untrust(String),
    Restore(Record),
    Delete(Record),
    SetLang(Lang),
    SetBaits(bool),
}

pub enum Outcome {
    Stopped(String, Report),
    Restored(String, Report),
    Checked(String, Checked),
    Error(String),
}

#[derive(Default)]
pub struct State {
    pub findings: Vec<Finding>,
    pub records: Vec<Record>,
    pub config: Config,
    pub last_scan: Option<Instant>,
    /// İçine bakılmış dosya sayısı; ilk tur sürüyorsa `None`.
    pub files: Option<usize>,
    /// Nöbet tutulan tuzak dosya sayısı; kapalıysa ya da bu bilgisayarda çalışmıyorsa `None`.
    pub baits: Option<usize>,
    pub busy: bool,
    pub outcome: Option<Outcome>,
    pub scan_error: Option<String>,
}

#[derive(Clone)]
pub struct Engine {
    state: Arc<Mutex<State>>,
    send: Sender<Command>,
    baits: Arc<Mutex<Option<Baits>>>,
}

pub fn lang_of(c: &Config) -> Lang {
    c.lang.unwrap_or(if turkish_ui() { Lang::Tr } else { Lang::En })
}

fn lock(s: &Mutex<State>) -> MutexGuard<'_, State> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

impl Engine {
    /// `notify` ilk kez görülen ya da ağırlaşan her bulgu için, `repaint` her değişiklikte çağrılır.
    pub fn start(
        store: Store,
        notify: impl Fn(&Finding, Lang) + Send + 'static,
        repaint: impl Fn() + Send + 'static,
    ) -> Engine {
        let (send, receive) = channel();
        let state = State { config: store.config(), records: store.records(), busy: true, ..Default::default() };
        let state = Arc::new(Mutex::new(state));
        let shared = state.clone();
        let baits = Arc::default();
        let watch = Watch { baits: Arc::clone(&baits), touches: Touches::default(), wake: send.clone() };
        std::thread::spawn(move || run(&store, &shared, &receive, &watch, &notify, &repaint));
        Engine { state, send, baits }
    }

    /// Hiçbir şeyi taramayan, yalnızca verilen durumu gösteren sahte motor (`--demo`).
    pub fn fixed(state: State) -> Engine {
        Engine { state: Arc::new(Mutex::new(state)), send: channel().0, baits: Arc::default() }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// Program kapanırken tuzak dosyaları geride bırakma.
    pub fn close(&self) {
        let baits = self.baits.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(b) = baits {
            let _ = b.remove();
        }
    }

    pub fn send(&self, c: Command) {
        if self.send.send(c).is_ok() {
            self.state().busy = true;
        }
    }
}

struct Watch {
    baits: Arc<Mutex<Option<Baits>>>,
    touches: Touches,
    wake: Sender<Command>,
}

impl Watch {
    /// Tuzakları ayara göre kurar ya da kaldırır; kurulu tuzak sayısını döndürür.
    fn apply(&self, store: &Store, on: bool) -> Option<usize> {
        let mut baits = self.baits.lock().unwrap_or_else(|e| e.into_inner());
        if !on {
            if let Some(b) = baits.take() {
                let _ = b.remove();
            } else {
                let _ = bait::clear(store);
            }
            return None;
        }
        if baits.is_none() {
            let folder = |name| std::env::var_os(name).map(PathBuf::from);
            let (local, roaming) = (folder("LOCALAPPDATA")?, folder("APPDATA")?);
            let wake = self.wake.clone();
            let touched = move || drop(wake.send(Command::Scan));
            *baits = Baits::start(store, &local, &roaming, self.touches.clone(), touched).ok();
        }
        baits.as_ref().map(|b| b.count)
    }

    /// Kullanıcı kararını verdi; aynı olay yeniden gösterilmesin.
    fn forget(&self, key: &str) {
        bait::lock(&self.touches).retain(|t| touch_subject(&t.proc, &exists).is_none_or(|(k, ..)| k != key));
    }
}

fn run(
    store: &Store,
    state: &Mutex<State>,
    commands: &Receiver<Command>,
    watch: &Watch,
    notify: &dyn Fn(&Finding, Lang),
    repaint: &dyn Fn(),
) {
    let mut collector = Collector::watching(watch.touches.clone());
    let on = !lock(state).config.no_baits;
    let baits = watch.apply(store, on);
    lock(state).baits = baits;
    Scanner::spawn(collector.contents.clone());
    let mut scanner = Scanner::new(collector.contents.clone());
    let mut announced: HashMap<String, Level> = HashMap::new();
    let mut command = None;
    loop {
        if let Some(c) = command.take() {
            let mut config = lock(state).config.clone();
            let stopping = if let Command::Stop(f) = &c { Some(f.key.clone()) } else { None };
            let setting = if let Command::SetBaits(on) = &c { Some(*on) } else { None };
            let outcome = execute(c, store, &mut config, &mut scanner);
            if let (Some(key), Some(Outcome::Stopped(_, r))) = (stopping, &outcome)
                && r.ok()
            {
                watch.forget(&key);
            }
            if let Some(on) = setting {
                let baits = watch.apply(store, on);
                lock(state).baits = baits;
            }
            collector.invalidate();
            let mut s = lock(state);
            s.config = config;
            s.records = store.records();
            if outcome.is_some() {
                s.outcome = outcome;
            }
        }
        let config = lock(state).config.clone();
        let result = collector.scan(&config);
        {
            let mut s = lock(state);
            s.busy = false;
            s.files = files::lock(&collector.contents).checked;
            match result {
                Ok(found) => {
                    for f in &found {
                        if announced.get(&f.key).is_none_or(|l| *l < f.level) {
                            announced.insert(f.key.clone(), f.level);
                            notify(f, lang_of(&config));
                        }
                    }
                    s.findings = found;
                    s.last_scan = Some(Instant::now());
                    s.scan_error = None;
                }
                Err(e) => s.scan_error = Some(e.to_string()),
            }
        }
        repaint();
        match commands.recv_timeout(SCAN_EVERY) {
            Ok(c) => command = Some(c),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn execute(c: Command, store: &Store, config: &mut Config, scanner: &mut Scanner) -> Option<Outcome> {
    let trust = |config: &mut Config, t: Trusted| {
        if !config.trusted.contains(&t) {
            config.trusted.push(t);
        }
        store.save_config(config)
    };
    let saved = match c {
        Command::Scan => Ok(()),
        Command::Check(paths) => {
            let mut total = Checked::default();
            for p in &paths {
                let c = scanner.check(p);
                total.files += c.files;
                total.found += c.found;
                total.skipped += c.skipped;
            }
            let name = paths.first().and_then(|p| p.file_name()).unwrap_or_default().to_string_lossy().into_owned();
            return Some(Outcome::Checked(name, total));
        }
        Command::Stop(f) => return Some(Outcome::Stopped(f.name.clone(), remedy::neutralise(&f, store))),
        Command::Trust(f) => trust(config, Trusted { id: trust_id(&f), name: f.name }),
        Command::Untrust(id) => {
            config.trusted.retain(|t| t.id != id);
            store.save_config(config)
        }
        Command::Restore(r) => {
            // Geri yüklemek "buna güveniyorum" demektir; yoksa birkaç saniye sonra yeniden uyarırdık.
            let report = remedy::restore(&r, store);
            if report.ok()
                && let Err(e) = trust(config, r.trust.clone())
            {
                return Some(Outcome::Error(e.to_string()));
            }
            return Some(Outcome::Restored(r.name, report));
        }
        Command::Delete(r) => store.forget(&r),
        Command::SetLang(l) => {
            config.lang = Some(l);
            store.save_config(config)
        }
        Command::SetBaits(on) => {
            config.no_baits = !on;
            store.save_config(config)
        }
    };
    saved.err().map(|e| Outcome::Error(e.to_string()))
}
