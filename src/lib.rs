//! Kapan: RAT (uzaktan erişim zararlısı) davranışlarını tespit eder ve durdurur.
//!
//! Akış: `collect` sistemin salt okunur fotoğrafını çeker, `rules` onu puanlar,
//! `remedy` ise yalnızca kullanıcı onayladığında müdahale eder.

pub mod cmdline;
pub mod content;
pub mod model;
pub mod rules;
pub mod text;
pub mod tracker;
#[cfg(windows)]
pub mod win;
