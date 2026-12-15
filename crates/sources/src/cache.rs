//! TTL-bounded metadata cache & per-source rate-limit cooldown tracking (`04_ROM_SOURCES.md`).

use crate::contract::RomSourceBuild;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default metadata cache time-to-live (15 minutes) respecting upstream project rate limits.
pub const DEFAULT_CACHE_TTL_SECS: u64 = 900;

#[derive(Debug, Clone)]
struct CacheEntry {
    cached_at_secs: u64,
    builds: Vec<RomSourceBuild>,
}

/// Tracks cached per-(source, codename) builds and active rate-limit backoff windows.
#[derive(Debug, Clone)]
pub struct MetadataCache {
    ttl_secs: u64,
    entries: BTreeMap<(String, String), CacheEntry>,
    cooldowns_until_secs: BTreeMap<String, u64>,
}

impl Default for MetadataCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_TTL_SECS)
    }
}

impl MetadataCache {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            ttl_secs,
            entries: BTreeMap::new(),
            cooldowns_until_secs: BTreeMap::new(),
        }
    }

    /// Returns cached builds if still fresh within `ttl_secs`.
    pub fn get_fresh(
        &self,
        source_id: &str,
        codename: &str,
        now_secs: u64,
    ) -> Option<Vec<RomSourceBuild>> {
        let key = (source_id.to_string(), codename.trim().to_ascii_lowercase());
        let entry = self.entries.get(&key)?;
        if now_secs.saturating_sub(entry.cached_at_secs) < self.ttl_secs {
            Some(entry.builds.clone())
        } else {
            None
        }
    }

    pub fn insert(
        &mut self,
        source_id: &str,
        codename: &str,
        now_secs: u64,
        builds: Vec<RomSourceBuild>,
    ) {
        let key = (source_id.to_string(), codename.trim().to_ascii_lowercase());
        self.entries.insert(
            key,
            CacheEntry {
                cached_at_secs: now_secs,
                builds,
            },
        );
    }

    /// Returns remaining cooldown seconds if this upstream source asked us to back off (`Retry-After`).
    pub fn rate_limited_remaining_secs(&self, source_id: &str, now_secs: u64) -> Option<u64> {
        let until = *self.cooldowns_until_secs.get(source_id)?;
        (until > now_secs).then_some(until - now_secs)
    }

    pub fn record_rate_limit(&mut self, source_id: &str, now_secs: u64, retry_after_secs: u64) {
        let bounded = retry_after_secs.clamp(1, 3600);
        self.cooldowns_until_secs
            .insert(source_id.to_string(), now_secs.saturating_add(bounded));
    }
}

pub fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Converts UNIX epoch seconds into an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) without extra dependencies.
pub fn epoch_secs_to_iso_utc(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = (epoch_secs % 86_400) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days integer conversion (proleptic Gregorian).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}
