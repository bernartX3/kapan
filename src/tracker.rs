//! Taramalar arasında bağlantıları izler. RAT'lar tek bir adrese ya sürekli bağlı
//! kalır ya da sunucu kapalıyken durmadan yeniden dener; ikisi de tek karede görünmez.

use crate::model::Conn;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

const LONG_LIVED_SECS: u64 = 5 * 60;
const RETRIES: u32 = 4;
const FORGET_SECS: u64 = 30 * 60;

struct Seen {
    since: u64,
    last: u64,
    episodes: u32,
}

#[derive(Default)]
pub struct Tracker {
    seen: HashMap<(u32, IpAddr, u16), Seen>,
    last_tick: u64,
}

impl Tracker {
    /// `now` saniye cinsinden, geriye gitmeyen bir saat olmalı.
    pub fn update(&mut self, conns: &[Conn], now: u64) -> HashSet<u32> {
        let previous = self.last_tick;
        let mut fresh = HashSet::new();
        for c in conns {
            let key = (c.pid, c.remote, c.port);
            if !fresh.insert(key) {
                continue;
            }
            let s = self.seen.entry(key).or_insert(Seen { since: now, last: now, episodes: 1 });
            if s.last < previous {
                s.episodes += 1;
                s.since = now;
            }
            s.last = now;
        }
        self.last_tick = now;
        self.seen.retain(|_, s| now - s.last <= FORGET_SECS);
        self.seen
            .iter()
            .filter(|(_, s)| s.last - s.since >= LONG_LIVED_SECS || s.episodes >= RETRIES)
            .map(|((pid, ..), _)| *pid)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Conn {
        Conn { pid: 7, remote: "8.8.8.8".parse().unwrap(), port: 443, established: true }
    }

    #[test]
    fn long_lived_connection() {
        let mut t = Tracker::default();
        assert!(t.update(&[conn()], 0).is_empty());
        assert!(t.update(&[conn()], 120).is_empty());
        assert!(t.update(&[conn()], 300).contains(&7));
    }

    #[test]
    fn repeated_reconnects() {
        let mut t = Tracker::default();
        let mut hit = HashSet::new();
        for i in 0..7 {
            let c = if i % 2 == 0 { vec![conn()] } else { vec![] };
            hit = t.update(&c, i * 10);
        }
        assert!(hit.contains(&7));
    }

    #[test]
    fn short_connection_is_forgotten() {
        let mut t = Tracker::default();
        t.update(&[conn()], 0);
        assert!(t.update(&[], 10).is_empty());
        t.update(&[], 4000);
        assert!(t.seen.is_empty());
    }
}
