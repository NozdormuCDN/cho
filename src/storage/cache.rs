//! Tier 1 scan-resistant `ShardedS3Fifo` plaintext hot cache (`10% Small / 90% Main + Ghost`
//! compact-slot arena with explicit `Zeroizing<Vec<u8>>` zeroization on eviction) and
//! `RangeSingleflight` read coalescer.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

use crate::proto::{KeyValue, RangeRequest, RangeResponse};
use parking_lot::{Mutex, RwLock};
use tokio::sync::Notify;
use zeroize::{Zeroize, Zeroizing};

use crate::storage::error::StorageError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueKind {
    Empty,
    Small,
    Main,
}

#[derive(Debug)]
struct Slot {
    key: Vec<u8>,
    create_revision: u64,
    mod_revision: u64,
    version: u64,
    lease: i64,
    value: Zeroizing<Vec<u8>>,
    weight: usize,
    freq: AtomicU8,
    queue: QueueKind,
}

impl Slot {
    fn empty() -> Self {
        Self {
            key: Vec::new(),
            create_revision: 0,
            mod_revision: 0,
            version: 0,
            lease: 0,
            value: Zeroizing::new(Vec::new()),
            weight: 0,
            freq: AtomicU8::new(0),
            queue: QueueKind::Empty,
        }
    }

    fn zeroize_and_clear(&mut self) {
        self.value.zeroize();
        self.key.zeroize();
        *self = Self::empty();
    }
}

#[derive(Debug)]
struct S3FifoShard {
    generation: u64,
    slots: Vec<Slot>,
    free_list: Vec<u32>,
    index: HashMap<Vec<u8>, u32>,
    small: VecDeque<u32>,
    main: VecDeque<u32>,
    ghost: VecDeque<Vec<u8>>,
    ghost_set: HashSet<Vec<u8>>,
    small_bytes: usize,
    main_bytes: usize,
    entry_count: usize,
    max_bytes: usize,
    max_entries: usize,
    max_ghost_entries: usize,
}

impl S3FifoShard {
    fn new(max_bytes: usize, max_entries: usize) -> Self {
        let cap_entries = max_entries.max(4);
        Self {
            generation: 0,
            slots: Vec::new(),
            free_list: Vec::new(),
            index: HashMap::new(),
            small: VecDeque::new(),
            main: VecDeque::new(),
            ghost: VecDeque::new(),
            ghost_set: HashSet::new(),
            small_bytes: 0,
            main_bytes: 0,
            entry_count: 0,
            max_bytes: max_bytes.max(256),
            max_entries: cap_entries,
            max_ghost_entries: cap_entries.saturating_mul(2).max(8),
        }
    }

    fn total_bytes(&self) -> usize {
        self.small_bytes + self.main_bytes
    }

    fn small_byte_target(&self) -> usize {
        (self.max_bytes / 10).max(64)
    }

    fn small_entry_target(&self) -> usize {
        (self.max_entries / 10).max(1)
    }

    fn alloc_slot(&mut self, slot: Slot) -> u32 {
        if let Some(idx) = self.free_list.pop() {
            self.slots[idx as usize] = slot;
            idx
        } else {
            let idx = u32::try_from(self.slots.len()).unwrap_or(u32::MAX);
            self.slots.push(slot);
            idx
        }
    }

    fn free_slot(&mut self, idx: u32) {
        self.slots[idx as usize].zeroize_and_clear();
        self.free_list.push(idx);
    }

    fn push_ghost(&mut self, key: Vec<u8>) {
        if self.ghost_set.contains(&key) {
            return;
        }
        while self.ghost.len() >= self.max_ghost_entries {
            if let Some(old) = self.ghost.pop_front() {
                self.ghost_set.remove(&old);
            }
        }
        self.ghost_set.insert(key.clone());
        self.ghost.push_back(key);
    }
}

/// Telemetry counters for [`ShardedS3Fifo`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct S3FifoStats {
    /// Total bytes stored across all shards.
    pub bytes_used: usize,
    /// Total cached entries across `Small` and `Main`.
    pub entries: usize,
    /// Entries residing in the `10% Small` probationary queue.
    pub small_entries: usize,
    /// Entries residing in the `90% Main` protected queue.
    pub main_entries: usize,
    /// Keys tracked in the `Ghost` history ring.
    pub ghost_entries: usize,
    /// Total L1 cache hits.
    pub hits: u64,
    /// Total L1 cache misses.
    pub misses: u64,
    /// Total promotions from `Small` (or `Ghost`) into `Main`.
    pub promotions: u64,
    /// Total evicted/invalidated buffers explicitly zeroized.
    pub zeroized_evictions: u64,
}

/// Sharded `S3-FIFO` (`10% Small / 90% Main + Ghost`) compact-slot plaintext cache.
#[derive(Debug)]
pub struct ShardedS3Fifo {
    shards: Vec<RwLock<S3FifoShard>>,
    hits: AtomicU64,
    misses: AtomicU64,
    promotions: AtomicU64,
    zeroized_evictions: AtomicU64,
}

impl ShardedS3Fifo {
    /// Creates a new [`ShardedS3Fifo`] with `num_shards`, `max_total_bytes`, and `max_total_entries`.
    #[must_use]
    pub fn new(num_shards: usize, max_total_bytes: usize, max_total_entries: usize) -> Self {
        let count = num_shards.max(1);
        let shard_bytes = (max_total_bytes.max(512) / count).max(256);
        let shard_entries = (max_total_entries.max(count * 4) / count).max(4);
        let shards = (0..count)
            .map(|_| RwLock::new(S3FifoShard::new(shard_bytes, shard_entries)))
            .collect();
        Self {
            shards,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            promotions: AtomicU64::new(0),
            zeroized_evictions: AtomicU64::new(0),
        }
    }

    fn shard_index(&self, key: &[u8]) -> usize {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut hasher);
        usize::try_from(hasher.finish() % u64::try_from(self.shards.len()).unwrap_or(1))
            .unwrap_or(0)
    }

    /// Looks up `key` under a shared read lock, lazily bumping `freq` (`0..=3`) without taking a
    /// write lock.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<KeyValue> {
        self.lookup(key).0
    }

    pub(super) fn lookup(&self, key: &[u8]) -> (Option<KeyValue>, u64) {
        let shard = self.shards[self.shard_index(key)].read();
        let Some(&idx) = shard.index.get(key) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return (None, shard.generation);
        };
        let slot = &shard.slots[idx as usize];
        let mut cur = slot.freq.load(Ordering::Relaxed);
        while cur < 3 {
            match slot.freq.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        let value = KeyValue {
            key: slot.key.clone(),
            create_revision: slot.create_revision,
            mod_revision: slot.mod_revision,
            version: slot.version,
            value: (*slot.value).clone(),
            lease: slot.lease,
        };
        (Some(value), shard.generation)
    }

    /// Inserts or updates a decrypted [`KeyValue`] in the arena.
    ///
    /// - Existing cached keys are updated in-place if `kv.mod_revision >= slot.mod_revision`
    ///   (explicitly zeroizing the superseded value buffer).
    /// - Keys present in `Ghost` enter `Main` directly; fresh keys enter `Small`.
    pub fn put(&self, kv: &KeyValue) {
        let mut shard = self.shards[self.shard_index(&kv.key)].write();
        shard.generation = shard.generation.wrapping_add(1);
        self.insert(&mut shard, kv);
    }

    pub(super) fn fill(&self, kv: &KeyValue, generation: u64) {
        let mut shard = self.shards[self.shard_index(&kv.key)].write();
        if shard.generation == generation && !shard.index.contains_key(&kv.key) {
            self.insert(&mut shard, kv);
        }
    }

    fn insert(&self, shard: &mut S3FifoShard, kv: &KeyValue) {
        let weight = kv.key.len().saturating_add(kv.value.len()).max(1);
        let resident = shard.index.get(&kv.key).copied();
        if resident.is_some_and(|idx| kv.mod_revision < shard.slots[idx as usize].mod_revision) {
            return;
        }
        if weight > shard.max_bytes {
            self.remove(shard, &kv.key);
            return;
        }
        if let Some(idx) = resident {
            let slot = &mut shard.slots[idx as usize];
            let old_weight = slot.weight;
            let queue = slot.queue;
            slot.value.zeroize();
            (*slot.value).clone_from(&kv.value);
            slot.create_revision = kv.create_revision;
            slot.mod_revision = kv.mod_revision;
            slot.version = kv.version;
            slot.lease = kv.lease;
            slot.weight = weight;
            let cur = slot.freq.load(Ordering::Relaxed);
            if cur < 3 {
                slot.freq.store(cur + 1, Ordering::Relaxed);
            }
            match queue {
                QueueKind::Small => {
                    shard.small_bytes = shard.small_bytes.saturating_sub(old_weight) + weight;
                }
                QueueKind::Main => {
                    shard.main_bytes = shard.main_bytes.saturating_sub(old_weight) + weight;
                }
                QueueKind::Empty => {}
            }
            self.zeroized_evictions.fetch_add(1, Ordering::Relaxed);
            self.evict_until_within_budget(shard);
            return;
        }

        let in_ghost = shard.ghost_set.remove(&kv.key);
        let target_queue = if in_ghost {
            self.promotions.fetch_add(1, Ordering::Relaxed);
            QueueKind::Main
        } else {
            QueueKind::Small
        };

        let slot = Slot {
            key: kv.key.clone(),
            create_revision: kv.create_revision,
            mod_revision: kv.mod_revision,
            version: kv.version,
            lease: kv.lease,
            value: Zeroizing::new(kv.value.clone()),
            weight,
            freq: AtomicU8::new(0),
            queue: target_queue,
        };
        let idx = shard.alloc_slot(slot);
        shard.index.insert(kv.key.clone(), idx);
        shard.entry_count += 1;
        match target_queue {
            QueueKind::Small => {
                shard.small_bytes += weight;
                shard.small.push_back(idx);
            }
            QueueKind::Main => {
                shard.main_bytes += weight;
                shard.main.push_back(idx);
            }
            QueueKind::Empty => {}
        }

        self.evict_until_within_budget(shard);
    }

    /// Invalidates `key` from L1 (e.g. on `DeleteRange` or `ExpireLease`), explicitly zeroizing
    /// its plaintext buffer.
    pub fn invalidate(&self, key: &[u8]) {
        let mut shard = self.shards[self.shard_index(key)].write();
        shard.generation = shard.generation.wrapping_add(1);
        self.remove(&mut shard, key);
    }

    fn remove(&self, shard: &mut S3FifoShard, key: &[u8]) {
        let Some(idx) = shard.index.remove(key) else {
            return;
        };
        let slot = &shard.slots[idx as usize];
        let weight = slot.weight;
        let queue = slot.queue;
        match queue {
            QueueKind::Small => {
                shard.small_bytes = shard.small_bytes.saturating_sub(weight);
                shard.small.retain(|&i| i != idx);
            }
            QueueKind::Main => {
                shard.main_bytes = shard.main_bytes.saturating_sub(weight);
                shard.main.retain(|&i| i != idx);
            }
            QueueKind::Empty => {}
        }
        shard.entry_count = shard.entry_count.saturating_sub(1);
        shard.free_slot(idx);
        self.zeroized_evictions.fetch_add(1, Ordering::Relaxed);
    }

    /// Zeroizes and clears all cached slots across all shards.
    pub fn clear(&self) {
        for lock in &self.shards {
            let mut shard = lock.write();
            shard.generation = shard.generation.wrapping_add(1);
            let evicted = shard.entry_count as u64;
            for slot in &mut shard.slots {
                if slot.queue != QueueKind::Empty {
                    slot.zeroize_and_clear();
                }
            }
            shard.slots.clear();
            shard.free_list.clear();
            shard.index.clear();
            shard.small.clear();
            shard.main.clear();
            shard.ghost.clear();
            shard.ghost_set.clear();
            shard.small_bytes = 0;
            shard.main_bytes = 0;
            shard.entry_count = 0;
            self.zeroized_evictions
                .fetch_add(evicted, Ordering::Relaxed);
        }
    }

    fn evict_until_within_budget(&self, shard: &mut S3FifoShard) {
        while shard.total_bytes() > shard.max_bytes || shard.entry_count > shard.max_entries {
            let evict_small = !shard.small.is_empty()
                && (shard.main.is_empty()
                    || shard.small_bytes > shard.small_byte_target()
                    || shard.small.len() > shard.small_entry_target());
            if evict_small {
                if !self.evict_one_from_small(shard) && !self.evict_one_from_main(shard) {
                    break;
                }
            } else if !self.evict_one_from_main(shard) && !self.evict_one_from_small(shard) {
                break;
            }
        }
    }

    fn evict_one_from_small(&self, shard: &mut S3FifoShard) -> bool {
        while let Some(idx) = shard.small.pop_front() {
            let slot = &mut shard.slots[idx as usize];
            if slot.queue != QueueKind::Small {
                continue;
            }
            let weight = slot.weight;
            shard.small_bytes = shard.small_bytes.saturating_sub(weight);
            let freq = slot.freq.swap(0, Ordering::Relaxed);
            if freq > 0 {
                slot.queue = QueueKind::Main;
                shard.main_bytes += weight;
                shard.main.push_back(idx);
                self.promotions.fetch_add(1, Ordering::Relaxed);
            } else {
                let evicted_key = slot.key.clone();
                shard.index.remove(&evicted_key);
                shard.entry_count = shard.entry_count.saturating_sub(1);
                shard.free_slot(idx);
                shard.push_ghost(evicted_key);
                self.zeroized_evictions.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    fn evict_one_from_main(&self, shard: &mut S3FifoShard) -> bool {
        let max_iters = shard.main.len().saturating_mul(4).max(1);
        for _ in 0..max_iters {
            let Some(idx) = shard.main.pop_front() else {
                return false;
            };
            let slot = &mut shard.slots[idx as usize];
            if slot.queue != QueueKind::Main {
                continue;
            }
            let freq = slot.freq.load(Ordering::Relaxed);
            if freq > 0 {
                slot.freq.store(freq - 1, Ordering::Relaxed);
                shard.main.push_back(idx);
            } else {
                let weight = slot.weight;
                let evicted_key = slot.key.clone();
                shard.main_bytes = shard.main_bytes.saturating_sub(weight);
                shard.index.remove(&evicted_key);
                shard.entry_count = shard.entry_count.saturating_sub(1);
                shard.free_slot(idx);
                self.zeroized_evictions.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    /// Returns an aggregated [`S3FifoStats`] snapshot across all shards.
    #[must_use]
    pub fn stats(&self) -> S3FifoStats {
        let mut out = S3FifoStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            promotions: self.promotions.load(Ordering::Relaxed),
            zeroized_evictions: self.zeroized_evictions.load(Ordering::Relaxed),
            ..S3FifoStats::default()
        };
        for lock in &self.shards {
            let shard = lock.read();
            out.bytes_used += shard.total_bytes();
            out.entries += shard.entry_count;
            out.small_entries += shard.small.len();
            out.main_entries += shard.main.len();
            out.ghost_entries += shard.ghost_set.len();
        }
        out
    }
}

/// Coalescing key identifying concurrent identical read-only range scans.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RangeFlightKey {
    /// Start key.
    pub key: Vec<u8>,
    /// Range end bound.
    pub range_end: Vec<u8>,
    /// Effective snapshot revision.
    pub revision: u64,
    #[doc = "Historical revision requested by the caller, zero for latest."]
    pub requested_revision: u64,
    /// Pagination limit.
    pub limit: u64,
    /// Keys-only flag.
    pub keys_only: bool,
    /// Count-only flag.
    pub count_only: bool,
}

impl RangeFlightKey {
    /// Builds a [`RangeFlightKey`] from a [`RangeRequest`] resolved at `effective_revision`.
    #[must_use]
    pub fn from_request(req: &RangeRequest, effective_revision: u64) -> Self {
        Self {
            key: req.key.clone(),
            range_end: req.range_end.clone(),
            revision: effective_revision,
            requested_revision: req.revision,
            limit: req.limit,
            keys_only: req.keys_only,
            count_only: req.count_only,
        }
    }
}

#[derive(Debug)]
struct InFlightRange {
    result: Mutex<Option<Result<RangeResponse, String>>>,
    done: Notify,
}

/// Singleflight read coalescer deduplicating concurrent identical `(key, range_end, revision, limit)`
/// range scans against `redb`.
#[derive(Debug, Default)]
pub struct RangeSingleflight {
    flights: Mutex<HashMap<RangeFlightKey, Arc<InFlightRange>>>,
    coalesced_followers: AtomicUsize,
}

impl RangeSingleflight {
    /// Creates an empty [`RangeSingleflight`] coordinator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the total number of concurrent follower requests served by an already in-flight scan.
    #[must_use]
    pub fn coalesced_followers(&self) -> usize {
        self.coalesced_followers.load(Ordering::Relaxed)
    }

    /// Executes `compute` once for `flight_key`, sharing the resulting [`RangeResponse`] across
    /// any concurrent callers arriving before `compute` finishes.
    ///
    /// # Errors
    ///
    /// Propagates any [`StorageError`] produced by `compute`.
    pub async fn execute<F, Fut>(
        &self,
        flight_key: RangeFlightKey,
        compute: F,
    ) -> Result<RangeResponse, StorageError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<RangeResponse, StorageError>>,
    {
        let existing = {
            let mut map = self.flights.lock();
            if let Some(flight) = map.get(&flight_key) {
                Some(Arc::clone(flight))
            } else {
                let flight = Arc::new(InFlightRange {
                    result: Mutex::new(None),
                    done: Notify::new(),
                });
                map.insert(flight_key.clone(), Arc::clone(&flight));
                None
            }
        };

        if let Some(flight) = existing {
            self.coalesced_followers.fetch_add(1, Ordering::Relaxed);
            loop {
                let notified = flight.done.notified();
                if let Some(res) = flight.result.lock().as_ref() {
                    return res.clone().map_err(StorageError::Redb);
                }
                notified.await;
            }
        }

        let outcome = compute().await;
        let stored = match &outcome {
            Ok(resp) => Ok(resp.clone()),
            Err(err) => Err(err.to_string()),
        };

        let removed = self.flights.lock().remove(&flight_key);
        if let Some(flight) = removed {
            *flight.result.lock() = Some(stored);
            flight.done.notify_waiters();
        }
        outcome
    }
}
