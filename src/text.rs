//! Kullanıcıya görünen metinler. Teknik terim yerine sonucu anlatır.

use crate::model::{AutorunKind, BaitKind, Device, Level, Reason};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lang {
    Tr,
    En,
}

impl Lang {
    pub fn pick<'a>(self, tr: &'a str, en: &'a str) -> &'a str {
        match self {
            Lang::Tr => tr,
            Lang::En => en,
        }
    }
}

pub fn level(l: Level, lang: Lang) -> &'static str {
    match l {
        Level::Danger => lang.pick("Tehlikeli", "Dangerous"),
        Level::Suspicious => lang.pick("Şüpheli", "Suspicious"),
        Level::Notice => lang.pick("Uzaktan erişim programı", "Remote access program"),
    }
}

pub fn advice(l: Level, lang: Lang) -> &'static str {
    match l {
        Level::Danger => lang.pick(
            "Bu program büyük ihtimalle zararlı. Durdurmanı öneririz.",
            "This program is very likely harmful. We recommend stopping it.",
        ),
        Level::Suspicious => lang.pick(
            "Bu programı tanıyor musun? Tanımıyorsan durdur. Kendin kurduysan güvenebilirsin.",
            "Do you recognise this program? If not, stop it. If you installed it yourself, you can trust it.",
        ),
        Level::Notice => lang.pick(
            "Bu program başkasının bilgisayarını görmesini ve kullanmasını sağlar. Sen kurmadıysan veya telefonda biri kurdurduysa hemen durdur.",
            "This program lets someone else see and control your computer. If you did not install it, or someone on the phone told you to, stop it now.",
        ),
    }
}

/// Hesap çalan bir dosya bulunduğunda gösterilir.
pub fn theft_advice(lang: Lang) -> &'static str {
    lang.pick(
        "Bunu bir kez bile açtıysan bilgilerin gitmiş olabilir. Durdurduktan sonra Discord, Microsoft ve tarayıcıdaki şifrelerini başka bir cihazdan değiştir.",
        "If you opened this even once, your data may be gone. After stopping it, change your Discord, Microsoft and browser passwords from another device.",
    )
}

pub fn reason(r: &Reason, lang: Lang) -> String {
    let t = |tr: &str, en: &str| lang.pick(tr, en).to_string();
    match r {
        Reason::Masquerade { name } => match lang {
            Lang::Tr => format!("Windows'un {name} dosyası gibi görünüyor ama sahte"),
            Lang::En => format!("Pretends to be the Windows file {name}, but it is fake"),
        },
        Reason::Lookalike { imitates } => match lang {
            Lang::Tr => format!("Adı, Windows'un {imitates} dosyasına benzetilmiş"),
            Lang::En => format!("Its name imitates the Windows file {imitates}"),
        },
        Reason::DoubleExtension => {
            t("Belge veya resim gibi görünen bir program", "A program disguised as a document or picture")
        }
        Reason::ReversedName => t(
            "Gerçek türünü gizlemek için adındaki harfler ters çevrilmiş",
            "Letters in its name are reversed to hide what it really is",
        ),
        Reason::TamperedSignature => {
            t("Dosya, yayıncısı imzaladıktan sonra değiştirilmiş", "The file was changed after its publisher signed it")
        }
        Reason::UnsignedInUserFolder => t(
            "Yayıncısı belli değil ve program klasörünün dışında duruyor",
            "Its publisher is unknown and it sits outside the programs folder",
        ),
        Reason::RunsFromTemp => t("Geçici dosyalar klasöründen çalışıyor", "Runs from the temporary files folder"),
        Reason::HiddenFile => t("Dosyası gizlenmiş", "Its file is hidden"),
        Reason::NewFile { days: 0 } => t("Bugün oluşturulmuş", "Created today"),
        Reason::NewFile { days } => match lang {
            Lang::Tr => format!("{days} gün önce oluşturulmuş"),
            Lang::En => format!("Created {days} day(s) ago"),
        },
        Reason::StartsWithWindows => t("Bilgisayar açılınca kendiliğinden başlıyor", "Starts by itself with Windows"),
        Reason::HiddenScriptAutorun => {
            t("Bilgisayar açılınca gizlenmiş bir komut çalıştırıyor", "Runs a concealed command when Windows starts")
        }
        Reason::RemoteScriptAutorun => {
            t("Bilgisayar açılınca internetten kod çalıştırıyor", "Runs code from the internet when Windows starts")
        }
        Reason::ScriptAutorun => t("Program değil, betik dosyası", "It is a script file, not a program"),
        Reason::WinlogonHijack => {
            t("Windows oturum açma ayarına eklenmiş", "Added itself to the Windows sign-in setting")
        }
        Reason::DownloadAndRun => {
            t("Gizli pencerede internetten kod indirip çalıştırıyor", "Downloads and runs code in a hidden window")
        }
        Reason::OfficeSpawnedShell { parent } => match lang {
            Lang::Tr => format!("Bir Office belgesi ({parent}) tarafından başlatılmış"),
            Lang::En => format!("Was started by an Office document ({parent})"),
        },
        Reason::HollowedTool => t(
            "Normalde internete çıkmayan bir Windows aracı internete bağlı; içine başka bir program yerleşmiş olabilir",
            "A Windows tool that normally stays offline is online; another program may be hiding inside it",
        ),
        Reason::ScriptHostOnline => t("Bir betik internete bağlı", "A script is connected to the internet"),
        Reason::TalksToInternet { remote } => match lang {
            Lang::Tr => format!("İnternette bir adrese bağlı ({remote})"),
            Lang::En => format!("Connected to an internet address ({remote})"),
        },
        Reason::PersistentConnection => t(
            "Aynı adrese sürekli bağlı kalıyor veya tekrar tekrar bağlanıyor",
            "Stays connected to, or keeps retrying, the same address",
        ),
        Reason::KnownRatPort { port } => match lang {
            Lang::Tr => format!("Bilinen RAT'ların kullandığı bağlantı noktasında ({port})"),
            Lang::En => format!("Uses a port common among known RATs ({port})"),
        },
        Reason::UsesDevice { device: Device::Camera } => {
            t("Şu anda kameranı kullanıyor", "Is using your camera right now")
        }
        Reason::UsesDevice { device: Device::Microphone } => {
            t("Şu anda mikrofonunu kullanıyor", "Is using your microphone right now")
        }
        Reason::NetSupportOutsideProgramFiles => t(
            "Dolandırıcıların sık kullandığı NetSupport, olağan dışı bir klasöre kopyalanmış",
            "NetSupport, often abused by scammers, was copied to an unusual folder",
        ),
        Reason::StealsDiscordToken => {
            t("İçinde Discord hesabını (token) çalan kod var", "Contains code that steals your Discord account (token)")
        }
        Reason::StealsBrowserPasswords => t(
            "İçinde tarayıcıda kayıtlı şifreleri okuyan kod var",
            "Contains code that reads passwords saved in your browser",
        ),
        Reason::StealsGameAccount => t(
            "İçinde kayıtlı Minecraft hesaplarını okuyan kod var",
            "Contains code that reads saved Minecraft accounts",
        ),
        Reason::ReadsGameSession => {
            t("Açık Minecraft oturumunun anahtarını okuyor", "Reads the key of your current Minecraft session")
        }
        Reason::StealsWallets => {
            t("İçinde kripto cüzdanlarını arayan kod var", "Contains code that looks for crypto wallets")
        }
        Reason::StealsChatApps => t(
            "İçinde Telegram veya Steam oturumunu arayan kod var",
            "Contains code that looks for your Telegram or Steam session",
        ),
        Reason::SendsDataTo { service } => match lang {
            Lang::Tr => format!("Verileri {service} üzerinden dışarı gönderebiliyor"),
            Lang::En => format!("Can send data out through {service}"),
        },
        Reason::HidesItsText => {
            t("Ne yaptığını gizlemek için içindeki yazıları şifrelemiş", "Its text is encoded to hide what it does")
        }
        Reason::TakesScreenshots => t("Ekran görüntüsü alabiliyor", "Can take screenshots"),
        Reason::KnownStealer { name } => match lang {
            Lang::Tr => format!("Bilinen zararlı {name} ile aynı izleri taşıyor"),
            Lang::En => format!("Carries the marks of the known malware {name}"),
        },
        Reason::DiscordInjected => {
            t("Discord'un kendi dosyasına yabancı kod eklenmiş", "Foreign code was added to Discord's own file")
        }
        Reason::InUseBy { process } => match lang {
            Lang::Tr => format!("Şu anda {process} kullanıyor; durdurursan o da kapanır"),
            Lang::En => format!("In use by {process}, which will close too if you stop this"),
        },
        Reason::TookBait { kinds, .. } => {
            let names: Vec<&str> = kinds
                .iter()
                .map(|k| match k {
                    BaitKind::Browser => lang.pick("tarayıcı", "browser"),
                    BaitKind::Discord => "Discord",
                    BaitKind::List => lang.pick("Kapan'ın tuzak listesi", "Kapan's bait list"),
                    BaitKind::Wallet => lang.pick("kripto cüzdanı", "crypto wallet"),
                })
                .collect();
            let names = names.join(", ");
            match lang {
                Lang::Tr => {
                    format!("Kapan'ın tuzak olarak koyduğu sahte dosyaları açtı ({names}). Hesap çalanlar böyle yapar")
                }
                Lang::En => format!("Opened fake files Kapan placed as bait ({names}). Account stealers do this"),
            }
        }
        Reason::OpenedSecrets { apps } => {
            let names = apps.join(", ");
            match lang {
                Lang::Tr => format!(
                    "Hesap anahtarlarının durduğu dosyayı açtı: {names}. Bu dosyaya başka programların bakması olağan değildir"
                ),
                Lang::En => format!(
                    "Opened the file that holds account keys: {names}. Other programs do not normally look there"
                ),
            }
        }
        Reason::MaybeAMod => t(
            "Suçlu, Java'nın çalıştırdığı bir mod olabilir. Durdurduktan sonra en son eklediğin modu sil",
            "A mod run by Java may be to blame. After stopping it, delete the mod you added last",
        ),
        Reason::RemoteTool { product, connected } => match (lang, connected) {
            (Lang::Tr, true) => format!("{product} çalışıyor ve internete bağlı"),
            (Lang::Tr, false) => format!("{product} çalışıyor"),
            (Lang::En, true) => format!("{product} is running and online"),
            (Lang::En, false) => format!("{product} is running"),
        },
    }
}

pub fn autorun(k: &AutorunKind, lang: Lang) -> String {
    match k {
        AutorunKind::RunKey { value, .. } => format!("{}: {value}", lang.pick("Başlangıç kaydı", "Startup entry")),
        AutorunKind::StartupFile { path } => format!("{}: {path}", lang.pick("Başlangıç klasörü", "Startup folder")),
        AutorunKind::Task { path } => format!("{}: {path}", lang.pick("Zamanlanmış görev", "Scheduled task")),
        AutorunKind::Service { name } => format!("{}: {name}", lang.pick("Hizmet", "Service")),
        AutorunKind::Winlogon { value, .. } => {
            format!("{}: {value}", lang.pick("Oturum açma ayarı", "Sign-in setting"))
        }
    }
}
