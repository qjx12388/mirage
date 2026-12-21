use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_REPLAY_MAX_ENTRIES: usize = 200_000;
const WINDOW_WORDS: usize = 32;
pub const SLIDING_WINDOW_BITS: u64 = (WINDOW_WORDS as u64) * 64; // 2048

struct ReplayState {
    current: HashSet<[u8; 24]>,
    previous: HashSet<[u8; 24]>,
    last_rotate: Instant,
}

/// Two-generation rotating replay cache. Fails closed when current generation
/// hits `max_entries` so attackers cannot evict valid entries via flooding.
pub struct ReplayCache {
    state: Mutex<ReplayState>,
    window: Duration,
    max_entries: usize,
}

impl ReplayCache {
    pub fn new(window: Duration, max_entries: usize) -> Self {
        Self {
            state: Mutex::new(ReplayState {
                current: HashSet::new(),
                previous: HashSet::new(),
                last_rotate: Instant::now(),
            }),
            window,
            max_entries,
        }
    }

    pub fn with_window_secs(secs: u64) -> Self {
        Self::new(Duration::from_secs(secs.max(1)), DEFAULT_REPLAY_MAX_ENTRIES)
    }

    pub fn check_and_insert(&self, token: [u8; 24]) -> bool {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        if now.duration_since(guard.last_rotate) >= self.window {
            let old_current = std::mem::take(&mut guard.current);
            guard.previous = old_current;
            guard.last_rotate = now;
        }
        if guard.current.contains(&token) || guard.previous.contains(&token) {
            return false;
        }
        if guard.current.len() >= self.max_entries {
            return false;
        }
        guard.current.insert(token);
        true
    }
}

pub fn salt16_to_token(salt: &[u8; 16]) -> [u8; 24] {
    let mut token = [0u8; 24];
    token[..16].copy_from_slice(salt);
    token
}

/// Per-UDP-session 2048-bit sliding replay window.
#[derive(Debug, Clone)]
pub struct SlidingWindow {
    highest: u64,
    initialized: bool,
    bitmap: [u64; WINDOW_WORDS],
}

impl Default for SlidingWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl SlidingWindow {
    pub fn new() -> Self {
        Self {
            highest: 0,
            initialized: false,
            bitmap: [0u64; WINDOW_WORDS],
        }
    }

    pub fn check_and_mark(&mut self, seq: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.bitmap[0] = 1;
            return true;
        }

        if seq > self.highest {
            let shift = seq - self.highest;
            self.shift_left(shift);
            self.highest = seq;
            self.bitmap[0] |= 1;
            return true;
        }

        let diff = self.highest - seq;
        if diff >= SLIDING_WINDOW_BITS {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = 1u64 << (diff % 64);
        if (self.bitmap[word] & bit) != 0 {
            return false;
        }
        self.bitmap[word] |= bit;
        true
    }

    fn shift_left(&mut self, shift: u64) {
        if shift >= SLIDING_WINDOW_BITS {
            self.bitmap = [0u64; WINDOW_WORDS];
            return;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = (shift % 64) as u32;
        for i in (0..WINDOW_WORDS).rev() {
            let mut val = 0u64;
            if i >= word_shift {
                val = self.bitmap[i - word_shift] << bit_shift;
                if bit_shift > 0 && i > word_shift {
                    val |= self.bitmap[i - word_shift - 1] >> (64 - bit_shift);
                }
            }
            self.bitmap[i] = val;
        }
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn verify_timestamp(ts: u64, now: u64, max_skew: u64) -> bool {
    now.abs_diff(ts) <= max_skew
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_cache_rejects_dups_rotates_and_fails_closed() {
        let cache = ReplayCache::new(Duration::from_millis(50), 2);
        let t1 = [1u8; 24];
        let t2 = [2u8; 24];
        let t3 = [3u8; 24];
        assert!(cache.check_and_insert(t1));
        assert!(!cache.check_and_insert(t1));
        assert!(cache.check_and_insert(t2));
        // Saturated: fail closed.
        assert!(!cache.check_and_insert(t3));

        // Rotate once: t1/t2 move to previous, still rejected; t3 now accepted.
        std::thread::sleep(Duration::from_millis(60));
        assert!(!cache.check_and_insert(t1));
        assert!(cache.check_and_insert(t3));

        // Rotate twice: t1 evicted from previous, accepted again.
        std::thread::sleep(Duration::from_millis(60));
        assert!(cache.check_and_insert(t1));
    }

    #[test]
    fn sliding_window_handles_inorder_ooo_dup_and_old() {
        let mut w = SlidingWindow::new();
        assert!(w.check_and_mark(10));
        assert!(!w.check_and_mark(10));
        assert!(w.check_and_mark(5));
        assert!(!w.check_and_mark(5));
        assert!(w.check_and_mark(200));
        assert!(w.check_and_mark(100));
        assert!(!w.check_and_mark(100));
        assert!(w.check_and_mark(3000));
        // Older than 2048 window.
        assert!(!w.check_and_mark(3000 - SLIDING_WINDOW_BITS));
        assert!(w.check_and_mark(3000 - SLIDING_WINDOW_BITS + 1));
    }

    #[test]
    fn timestamp_skew() {
        assert!(verify_timestamp(1000, 1060, 60));
        assert!(verify_timestamp(1060, 1000, 60));
        assert!(!verify_timestamp(1000, 1061, 60));
    }
}
