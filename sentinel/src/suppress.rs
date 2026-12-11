use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use rustc_hash::FxHashMap;

use crate::config::{RateLimitConfig, SuppressionConfig};

const MAX_TRACKED_BUCKETS: usize = 65_536;
const GC_INTERVAL_OPS: u32 = 4096;
const GC_TIME_INTERVAL_NS: u64 = 5_000_000_000; // 5s

#[derive(Debug, Clone, Copy)]
struct RateLimit {
    max_alerts: u32,
    window_ns: u64,
}

impl From<&RateLimitConfig> for RateLimit {
    fn from(cfg: &RateLimitConfig) -> Self {
        Self {
            max_alerts: cfg.max_alerts,
            window_ns: cfg.window_secs.saturating_mul(1_000_000_000),
        }
    }
}

#[inline]
fn ring_idx(head: usize, offset: usize, stride: usize) -> usize {
    let sum = head + offset;
    if sum >= stride {
        sum - stride
    } else {
        sum
    }
}

#[derive(Clone, Copy)]
struct SlotMeta {
    slot: u32,
    head: u8,
    len: u8,
}

/// Cache-friendly per-rule PID bucket storage specialized by `max_alerts`.
enum PidBuckets {
    /// `max_alerts == 1`: stores only the single most-recent allowed timestamp per PID.
    Single(FxHashMap<u32, u64>),
    /// `2 <= max_alerts <= 16`: compact circular ring slab (`stride = max_alerts`).
    /// Keeps the hash table 12 bytes/PID and expires in O(1) without `copy_within`.
    Slab {
        stride: usize,
        pids: FxHashMap<u32, SlotMeta>,
        slab: Vec<u64>,
        free: Vec<u32>,
    },
    /// `max_alerts > 16`: heap `VecDeque` per PID.
    Heap(FxHashMap<u32, VecDeque<u64>>),
}

impl PidBuckets {
    fn new(max_alerts: u32) -> Self {
        if max_alerts <= 1 {
            Self::Single(FxHashMap::default())
        } else if max_alerts <= 16 {
            Self::Slab {
                stride: max_alerts as usize,
                pids: FxHashMap::default(),
                slab: Vec::new(),
                free: Vec::new(),
            }
        } else {
            Self::Heap(FxHashMap::default())
        }
    }

    fn gc(&mut self, now_ns: u64, window_ns: u64) -> usize {
        match self {
            Self::Single(map) => {
                map.retain(|_, &mut ts| now_ns.saturating_sub(ts) < window_ns);
                map.len()
            }
            Self::Slab {
                stride,
                pids,
                slab,
                free,
            } => {
                let s = *stride;
                pids.retain(|_, meta| {
                    let base = (meta.slot as usize) * s;
                    let mut head = meta.head as usize;
                    let mut len = meta.len as usize;
                    while len > 0 && now_ns.saturating_sub(slab[base + head]) >= window_ns {
                        head += 1;
                        if head == s {
                            head = 0;
                        }
                        len -= 1;
                    }
                    meta.head = head as u8;
                    meta.len = len as u8;
                    if len == 0 {
                        free.push(meta.slot);
                        false
                    } else {
                        true
                    }
                });
                pids.len()
            }
            Self::Heap(map) => {
                map.retain(|_, q| {
                    while q
                        .front()
                        .is_some_and(|&ts| now_ns.saturating_sub(ts) >= window_ns)
                    {
                        q.pop_front();
                    }
                    !q.is_empty()
                });
                map.len()
            }
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Single(map) => map.clear(),
            Self::Slab {
                pids, slab, free, ..
            } => {
                pids.clear();
                slab.clear();
                free.clear();
            }
            Self::Heap(map) => map.clear(),
        }
    }

    /// Evaluate and update the rate-limit window for `pid`.
    /// Returns `(allowed, inserted_new_pid_bucket)`.
    #[inline]
    fn check_and_record(&mut self, pid: u32, timestamp_ns: u64, limit: RateLimit) -> (bool, bool) {
        match self {
            Self::Single(map) => {
                if let Some(prev) = map.get_mut(&pid) {
                    let eval_now = timestamp_ns.max(*prev);
                    if eval_now.saturating_sub(*prev) >= limit.window_ns {
                        *prev = eval_now;
                        (true, false)
                    } else {
                        (false, false)
                    }
                } else {
                    map.insert(pid, timestamp_ns);
                    (true, true)
                }
            }
            Self::Slab {
                stride,
                pids,
                slab,
                free,
            } => {
                let s = *stride;
                if let Some(meta) = pids.get_mut(&pid) {
                    let base = (meta.slot as usize) * s;
                    let mut head = meta.head as usize;
                    let mut len = meta.len as usize;
                    let newest = if len > 0 {
                        slab[base + ring_idx(head, len - 1, s)]
                    } else {
                        0
                    };
                    let eval_now = timestamp_ns.max(newest);
                    while len > 0 && eval_now.saturating_sub(slab[base + head]) >= limit.window_ns {
                        head += 1;
                        if head == s {
                            head = 0;
                        }
                        len -= 1;
                    }
                    if len >= s {
                        meta.head = head as u8;
                        meta.len = len as u8;
                        return (false, false);
                    }
                    // Clamp stale out-of-order timestamps so they cannot expire immediately
                    // on the next call and bypass the rate limit.
                    let stored_ts = if eval_now.saturating_sub(timestamp_ns) >= limit.window_ns {
                        eval_now
                    } else {
                        timestamp_ns
                    };
                    if len == 0 {
                        slab[base + head] = stored_ts;
                    } else {
                        let last_off = ring_idx(head, len - 1, s);
                        if stored_ts >= slab[base + last_off] {
                            let next_off = ring_idx(head, len, s);
                            slab[base + next_off] = stored_ts;
                        } else {
                            let mut pos = len;
                            while pos > 0 {
                                let prev_off = ring_idx(head, pos - 1, s);
                                let prev_val = slab[base + prev_off];
                                if prev_val <= stored_ts {
                                    break;
                                }
                                let cur_off = ring_idx(head, pos, s);
                                slab[base + cur_off] = prev_val;
                                pos -= 1;
                            }
                            let ins_off = ring_idx(head, pos, s);
                            slab[base + ins_off] = stored_ts;
                        }
                    }
                    meta.head = head as u8;
                    meta.len = (len + 1) as u8;
                    (true, false)
                } else {
                    let slot = if let Some(reused) = free.pop() {
                        reused
                    } else {
                        let slot = (slab.len() / s) as u32;
                        slab.resize(slab.len() + s, 0);
                        slot
                    };
                    slab[(slot as usize) * s] = timestamp_ns;
                    pids.insert(
                        pid,
                        SlotMeta {
                            slot,
                            head: 0,
                            len: 1,
                        },
                    );
                    (true, true)
                }
            }
            Self::Heap(map) => {
                let mut inserted = false;
                let q = map.entry(pid).or_insert_with(|| {
                    inserted = true;
                    VecDeque::with_capacity((limit.max_alerts as usize).min(64))
                });
                let eval_now = timestamp_ns.max(q.back().copied().unwrap_or(0));
                while q
                    .front()
                    .is_some_and(|&ts| eval_now.saturating_sub(ts) >= limit.window_ns)
                {
                    q.pop_front();
                }
                if q.len() >= limit.max_alerts as usize {
                    return (false, inserted);
                }
                let stored_ts = if eval_now.saturating_sub(timestamp_ns) >= limit.window_ns {
                    eval_now
                } else {
                    timestamp_ns
                };
                if q.back().is_none_or(|&b| stored_ts >= b) {
                    q.push_back(stored_ts);
                } else {
                    let pos = q.partition_point(|&x| x <= stored_ts);
                    q.insert(pos, stored_ts);
                }
                (true, inserted)
            }
        }
    }
}

struct RuleBuckets {
    rule_id: Box<str>,
    limit: RateLimit,
    pids: PidBuckets,
}

struct SuppressorState {
    by_rule: FxHashMap<String, usize>,
    rules: Vec<RuleBuckets>,
    last_rule: Option<usize>,
    total_buckets: usize,
    ops_since_gc: u32,
    max_seen_ns: u64,
    last_gc_ns: u64,
    suppressed: u64,
}

impl SuppressorState {
    fn new() -> Self {
        Self {
            by_rule: FxHashMap::default(),
            rules: Vec::new(),
            last_rule: None,
            total_buckets: 0,
            ops_since_gc: 0,
            max_seen_ns: 0,
            last_gc_ns: 0,
            suppressed: 0,
        }
    }

    #[inline]
    fn resolve_rule_idx(
        &mut self,
        rule_id: &str,
        default: RateLimit,
        per_rule: &FxHashMap<String, RateLimit>,
    ) -> usize {
        if let Some(&idx) = self.by_rule.get(rule_id) {
            return idx;
        }
        let limit = if per_rule.is_empty() {
            default
        } else {
            per_rule.get(rule_id).copied().unwrap_or(default)
        };
        let idx = self.rules.len();
        self.rules.push(RuleBuckets {
            rule_id: rule_id.into(),
            limit,
            pids: PidBuckets::new(limit.max_alerts),
        });
        self.by_rule.insert(rule_id.to_owned(), idx);
        idx
    }

    fn gc(&mut self) {
        let now_ns = self.max_seen_ns;
        let mut remaining = 0usize;
        for rb in &mut self.rules {
            remaining += rb.pids.gc(now_ns, rb.limit.window_ns);
        }
        self.total_buckets = remaining;
        self.ops_since_gc = 0;
        self.last_gc_ns = now_ns;

        if self.total_buckets > MAX_TRACKED_BUCKETS {
            for rb in &mut self.rules {
                rb.pids.clear();
            }
            self.total_buckets = 0;
        }
    }
}

pub struct AlertSuppressor {
    default: RateLimit,
    per_rule: FxHashMap<String, RateLimit>,
    state: Mutex<SuppressorState>,
    suppressed: AtomicU64,
}

impl AlertSuppressor {
    pub fn new(config: &SuppressionConfig) -> Self {
        let per_rule: FxHashMap<String, RateLimit> = config
            .rules
            .iter()
            .map(|(id, cfg)| (id.clone(), RateLimit::from(cfg)))
            .collect();
        Self {
            default: RateLimit::from(&config.default),
            per_rule,
            state: Mutex::new(SuppressorState::new()),
            suppressed: AtomicU64::new(0),
        }
    }

    pub fn allow(&self, rule_id: &str, pid: u32, timestamp_ns: u64) -> bool {
        let mut state = self.state.lock();
        if timestamp_ns > state.max_seen_ns {
            state.max_seen_ns = timestamp_ns;
        }
        state.ops_since_gc += 1;
        let time_due = state.total_buckets > 1024
            && state.max_seen_ns.saturating_sub(state.last_gc_ns) >= GC_TIME_INTERVAL_NS;
        if state.ops_since_gc >= GC_INTERVAL_OPS
            || state.total_buckets > MAX_TRACKED_BUCKETS
            || time_due
        {
            state.gc();
        }

        let rule_idx = match state.last_rule {
            Some(idx) if state.rules[idx].rule_id.as_ref() == rule_id => idx,
            _ => {
                let idx = state.resolve_rule_idx(rule_id, self.default, &self.per_rule);
                state.last_rule = Some(idx);
                idx
            }
        };

        let limit = state.rules[rule_idx].limit;
        if limit.max_alerts == 0 {
            state.suppressed += 1;
            self.suppressed.store(state.suppressed, Ordering::Relaxed);
            return false;
        }
        if limit.window_ns == 0 {
            return true;
        }

        let (allowed, inserted_bucket) =
            state.rules[rule_idx]
                .pids
                .check_and_record(pid, timestamp_ns, limit);

        if inserted_bucket {
            state.total_buckets += 1;
        }
        if !allowed {
            state.suppressed += 1;
            self.suppressed.store(state.suppressed, Ordering::Relaxed);
        }
        allowed
    }

    pub fn suppressed_total(&self) -> u64 {
        self.suppressed.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::config::SuppressionConfig;

    fn test_suppressor(max: u32, window_secs: u64) -> AlertSuppressor {
        AlertSuppressor::new(&SuppressionConfig {
            default: RateLimitConfig {
                max_alerts: max,
                window_secs,
            },
            rules: HashMap::new(),
        })
    }

    #[test]
    fn allows_up_to_max_within_window() {
        let s = test_suppressor(2, 60);
        assert!(s.allow("R1", 1, 1_000_000_000));
        assert!(s.allow("R1", 1, 2_000_000_000));
        assert!(!s.allow("R1", 1, 3_000_000_000));
        assert_eq!(s.suppressed_total(), 1);
    }

    #[test]
    fn separate_keys_independent() {
        let s = test_suppressor(1, 60);
        assert!(s.allow("R1", 1, 1));
        assert!(s.allow("R1", 2, 2));
        assert!(!s.allow("R1", 1, 3));
    }

    #[test]
    fn window_expires_old_entries_and_handles_zero_window() {
        let s = test_suppressor(1, 1);
        assert!(s.allow("R1", 1, 0));
        assert!(!s.allow("R1", 1, 500_000_000));
        assert!(s.allow("R1", 1, 1_000_000_000));

        let zero_win = test_suppressor(1, 0);
        assert!(zero_win.allow("R1", 1, 100));
        assert!(zero_win.allow("R1", 1, 100));
    }

    #[test]
    fn handles_smp_out_of_order_timestamps() {
        let s = test_suppressor(2, 1);
        // Newer event arrives slightly before older event from another CPU.
        assert!(s.allow("R1", 1, 2_000_000_000));
        assert!(s.allow("R1", 1, 1_500_000_000));
        // Both still within 1s window at t=2.2s -> suppressed
        assert!(!s.allow("R1", 1, 2_200_000_000));
        // At t=2.6s, 1.5s entry has expired -> allowed!
        assert!(s.allow("R1", 1, 2_600_000_000));
    }

    #[test]
    fn stale_out_of_order_timestamps_cannot_bypass_rate_limit() {
        let s = test_suppressor(2, 60);
        assert!(s.allow("R1", 1, 100_000_000_000));
        // Stale event older than 60s window relative to newest timestamp: allowed once (slot 2),
        // clamped to `eval_now` so repeated stale events CANNOT keep bypassing suppression.
        assert!(s.allow("R1", 1, 30_000_000_000));
        assert!(!s.allow("R1", 1, 30_000_000_000));
        assert!(!s.allow("R1", 1, 20_000_000_000));
        assert_eq!(s.suppressed_total(), 2);

        // Same invariant on the Heap (>16) path.
        let heap = test_suppressor(18, 60);
        assert!(heap.allow("R2", 7, 100_000_000_000));
        for _ in 0..17 {
            assert!(heap.allow("R2", 7, 10_000_000_000));
        }
        assert!(!heap.allow("R2", 7, 10_000_000_000));
    }

    #[test]
    fn zero_max_alerts_increments_suppressed_counter() {
        let s = test_suppressor(0, 60);
        assert!(!s.allow("R1", 1, 10));
        assert_eq!(s.suppressed_total(), 1);
    }

    #[test]
    fn gc_prunes_expired_pid_buckets() {
        let s = test_suppressor(1, 1);
        for pid in 0..5000u32 {
            assert!(s.allow("R1", pid, 1_000_000_000));
        }
        assert!(s.allow("R1", 99999, 10_000_000_000));
        let state = s.state.lock();
        assert!(
            state.total_buckets < 5000,
            "expected expired buckets to be pruned, remaining={}",
            state.total_buckets
        );
    }

    #[test]
    fn slab_circular_wrap_and_reuse() {
        let s = test_suppressor(3, 1);
        assert!(s.allow("R1", 10, 1_000_000_000));
        assert!(s.allow("R1", 10, 1_200_000_000));
        assert!(s.allow("R1", 10, 1_400_000_000));
        assert!(!s.allow("R1", 10, 1_500_000_000));
        // Expire first two, wrap head past end of stride=3
        assert!(s.allow("R1", 10, 2_300_000_000));
        assert!(s.allow("R1", 10, 2_350_000_000));
        // Out-of-order insert while wrapped
        assert!(!s.allow("R1", 10, 2_320_000_000));
    }
}
