//! Fixed-point NVMe & write-admission congestion controller backed by `windlord-prob`
//! (`104B ProbEngine` + `16B BudgetPacer` calibrated at `tick_scale = 10`, `100 ns/tick`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::Notify;
pub use windlord::prob::core::{Q_HIGH_U16, Q_LOW_U16};
use windlord::prob::{
    BudgetPacer, PACING_SHIFT, ProbControlCore, ProbEngine, ProbParams, RttSnapshot,
};

/// Calibrated `tick_scale` for `cho` local NVMe I/O: `10` ticks per virtual unit (`100 ns/tick`),
/// keeping `~80 µs` (`800` ticks = `80.0` virtual units) well above `ProbControlCore`'s `0.1` floor.
pub const CHO_TICK_SCALE: u32 = 10;

/// Congestion probability threshold (`0.80` in `Q0.16`: `round(0.80 * 65535) = 52428`) at which
/// client write admission backpressure tightens concurrency.
pub const WRITE_BACKPRESSURE_CONG_Q: u16 = 52_428;

/// Default `ProbParams` used by [`ChoCongestionController`].
pub const CHO_NVME_PROB_PARAMS: ProbParams = ProbParams {
    tick_scale: CHO_TICK_SCALE,
    mss: 4_096,
    cwnd_max: 64 * 1024 * 1024,
};

/// Point-in-time congestion telemetry snapshot exported for `Maintenance/Status` and node metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionTelemetry {
    /// Instantaneous combined congestion probability `q` (`0..=65535`).
    pub cong_q: u16,
    /// Exponentially smoothed congestion probability `cong_q_ema` (`0..=65535`).
    pub cong_q_ema: u16,
    /// Whether `ProbEngine` is currently in the `DEC` hysteresis phase.
    pub is_dec: bool,
    /// Current `ProbEngine` congestion window in bytes.
    pub cwnd: u32,
    /// Computed adaptive WAL group-commit window in microseconds.
    pub group_commit_delay_us: u64,
    /// `true` when background MVCC compaction is paused (`is_dec == true`).
    pub compaction_paused: bool,
    /// Active client write admission concurrency ceiling.
    pub effective_write_limit: usize,
}

#[derive(Debug)]
struct ControllerState {
    params: ProbParams,
    engine: ProbEngine,
    pacer: BudgetPacer,
    now32: u32,
    srtt_ticks: u32,
    rtt_base_ticks: u32,
    rtt_jitter_ticks: u32,
    samples: u64,
}

/// Adaptive storage congestion controller coupling WAL group-commit delay, `BudgetPacer`-paced
/// background compaction, and client write backpressure to `windlord-prob`.
#[derive(Debug)]
pub struct ChoCongestionController {
    state: Mutex<ControllerState>,
    min_write_concurrency: usize,
    max_write_concurrency: usize,
    effective_limit: AtomicUsize,
    active_writes: AtomicUsize,
    write_notify: Notify,
}

impl Default for ChoCongestionController {
    fn default() -> Self {
        Self::new(2, 256)
    }
}

impl ChoCongestionController {
    /// Creates a new [`ChoCongestionController`] with client write concurrency bounds
    /// `[min_write_concurrency, max_write_concurrency]`.
    #[must_use]
    pub fn new(min_write_concurrency: usize, max_write_concurrency: usize) -> Self {
        let min_c = min_write_concurrency.max(1);
        let max_c = max_write_concurrency.max(min_c);
        let params = CHO_NVME_PROB_PARAMS;
        Self {
            state: Mutex::new(ControllerState {
                params,
                engine: ProbEngine::new(params),
                pacer: BudgetPacer::new(0),
                now32: 0,
                srtt_ticks: 0,
                rtt_base_ticks: 0,
                rtt_jitter_ticks: 0,
                samples: 0,
            }),
            min_write_concurrency: min_c,
            max_write_concurrency: max_c,
            effective_limit: AtomicUsize::new(max_c),
            active_writes: AtomicUsize::new(0),
            write_notify: Notify::new(),
        }
    }

    /// Returns the configured `ProbParams` (`tick_scale == 10`).
    #[must_use]
    pub fn params(&self) -> ProbParams {
        self.state.lock().params
    }

    /// Records a completed WAL or `redb` I/O operation and updates `ProbEngine`, `BudgetPacer`,
    /// and the client write admission limit.
    pub fn observe_io(
        &self,
        inflight_write_bytes: u32,
        io_latency: Duration,
        completed_bytes: u32,
        failed: bool,
    ) -> CongestionTelemetry {
        let lat_ns = u64::try_from(io_latency.as_nanos()).unwrap_or(u64::MAX);
        let rtt_ticks = u32::try_from((lat_ns / 100).max(1)).unwrap_or(u32::MAX);
        let acked = completed_bytes.max(1);

        let (telemetry, prev_limit, new_limit) = {
            let mut st = self.state.lock();
            st.samples = st.samples.saturating_add(1);
            st.now32 = st.now32.wrapping_add(rtt_ticks.max(1));

            if st.rtt_base_ticks == 0 || rtt_ticks < st.rtt_base_ticks {
                st.rtt_base_ticks = rtt_ticks;
            }
            if st.srtt_ticks == 0 {
                st.srtt_ticks = rtt_ticks;
                st.rtt_jitter_ticks = rtt_ticks >> 2;
            } else {
                let diff = st.srtt_ticks.abs_diff(rtt_ticks);
                st.rtt_jitter_ticks =
                    u32::try_from((u64::from(st.rtt_jitter_ticks) * 3 + u64::from(diff)) >> 2)
                        .unwrap_or(u32::MAX);
                st.srtt_ticks =
                    u32::try_from((u64::from(st.srtt_ticks) * 7 + u64::from(rtt_ticks)) >> 3)
                        .unwrap_or(u32::MAX);
            }

            let params = st.params;
            let now32 = st.now32;
            let srtt = st.srtt_ticks;
            let rtt_base = st.rtt_base_ticks;
            let rtt_jitter = st.rtt_jitter_ticks;
            let snap = RttSnapshot {
                now32,
                srtt,
                rtt_sample: rtt_ticks,
                rtt_base,
                rtt_jitter,
                flight: inflight_write_bytes,
            };

            ProbControlCore::on_rtt(&mut st.engine, params, now32, rtt_ticks, rtt_base);
            ProbControlCore::on_sample(&mut st.engine, params, snap, inflight_write_bytes);
            let segs = acked.div_ceil(params.mss.max(1)).max(1);
            if failed {
                ProbControlCore::record_outcomes(&mut st.engine, 0, segs);
                ProbControlCore::on_timeout(&mut st.engine);
            } else {
                ProbControlCore::record_outcomes(&mut st.engine, segs, 0);
            }
            let ControllerState { engine, pacer, .. } = &mut *st;
            ProbControlCore::update_pacer_gain(engine, pacer, now32, srtt, false, 0);
            ProbControlCore::on_ack(engine, pacer, params, snap, acked);

            let new_limit = self.compute_write_limit(&st.engine, params);
            let prev_limit = self.effective_limit.swap(new_limit, Ordering::AcqRel);
            let delay = compute_group_commit_delay(st.engine.cong_q, st.engine.is_dec());
            let snap_tel = CongestionTelemetry {
                cong_q: st.engine.cong_q,
                cong_q_ema: st.engine.cong_q_ema,
                is_dec: st.engine.is_dec(),
                cwnd: st.engine.cwnd,
                group_commit_delay_us: u64::try_from(delay.as_micros()).unwrap_or(u64::MAX),
                compaction_paused: st.engine.is_dec(),
                effective_write_limit: new_limit,
            };
            (snap_tel, prev_limit, new_limit)
        };

        if new_limit > prev_limit {
            self.write_notify.notify_waiters();
        }
        telemetry
    }

    fn compute_write_limit(&self, engine: &ProbEngine, params: ProbParams) -> usize {
        if engine.cong_q < WRITE_BACKPRESSURE_CONG_Q {
            return self.max_write_concurrency;
        }
        // Scale down concurrency when cong_q >= 52428 (0.80), combining cwnd contraction and
        // remaining headroom in [52428, 65535].
        let cwnd_segs = usize::try_from(engine.cwnd / params.mss.max(1)).unwrap_or(1);
        let headroom = u64::from(65_535u16.saturating_sub(engine.cong_q));
        let span = u64::from(65_535u16 - WRITE_BACKPRESSURE_CONG_Q);
        let scaled_by_q = usize::try_from(
            (u64::try_from(self.max_write_concurrency).unwrap_or(1) * headroom) / span.max(1),
        )
        .unwrap_or(self.min_write_concurrency);
        cwnd_segs
            .min(scaled_by_q)
            .clamp(self.min_write_concurrency, self.max_write_concurrency)
    }

    /// Returns the current adaptive WAL group-commit window:
    /// - `0 µs` when `!is_dec() && cong_q <= Q_LOW_U16`
    /// - linear `100 µs .. 1 ms` in `Q_LOW_U16 .. Q_HIGH_U16`
    /// - `2 ms .. 5 ms` when `is_dec()`
    #[must_use]
    pub fn group_commit_delay(&self) -> Duration {
        let st = self.state.lock();
        compute_group_commit_delay(st.engine.cong_q, st.engine.is_dec())
    }

    /// Computes the `BudgetPacer` inter-step delay for background MVCC compaction of `chunk_bytes`.
    /// Returns `None` (`paused`) when `ProbEngine::is_dec()` is active so foreground reads/writes
    /// receive uncontested NVMe bandwidth.
    #[must_use]
    pub fn compaction_step_delay(&self, chunk_bytes: u32) -> Option<Duration> {
        let mut st = self.state.lock();
        if st.engine.is_dec() {
            return None;
        }
        let params = st.params;
        let srtt = st.srtt_ticks.max(params.tick_scale);
        let jitter = st.rtt_jitter_ticks;
        let cwnd = st.engine.cwnd;
        let frag = chunk_bytes.max(512);
        let work_q32 = ProbControlCore::pacing_work_q32(&st.engine, params, 0, cwnd, frag);
        st.pacer.add_work(work_q32);
        let interval_q32 = st
            .pacer
            .interval_q32(params.tick_scale, srtt, jitter, cwnd, frag);
        st.pacer.sub_work(work_q32);
        let ticks_100ns = interval_q32 >> PACING_SHIFT;
        Some(Duration::from_nanos(ticks_100ns.saturating_mul(100)))
    }

    /// Returns a point-in-time [`CongestionTelemetry`] snapshot.
    #[must_use]
    pub fn telemetry(&self) -> CongestionTelemetry {
        let st = self.state.lock();
        let delay = compute_group_commit_delay(st.engine.cong_q, st.engine.is_dec());
        CongestionTelemetry {
            cong_q: st.engine.cong_q,
            cong_q_ema: st.engine.cong_q_ema,
            is_dec: st.engine.is_dec(),
            cwnd: st.engine.cwnd,
            group_commit_delay_us: u64::try_from(delay.as_micros()).unwrap_or(u64::MAX),
            compaction_paused: st.engine.is_dec(),
            effective_write_limit: self.effective_limit.load(Ordering::Acquire),
        }
    }

    /// Returns the number of client writes currently holding an admission permit.
    #[must_use]
    pub fn active_writes(&self) -> usize {
        self.active_writes.load(Ordering::Acquire)
    }

    /// Acquires a client write admission permit, applying backpressure queuing when
    /// `cong_q >= 52428` shrinks `effective_write_limit`.
    pub async fn acquire_write_permit(self: &Arc<Self>) -> WriteAdmissionPermit {
        loop {
            let notified = self.write_notify.notified();
            let limit = self.effective_limit.load(Ordering::Acquire).max(1);
            let cur = self.active_writes.load(Ordering::Acquire);
            if cur < limit
                && self
                    .active_writes
                    .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                return WriteAdmissionPermit {
                    controller: Arc::clone(self),
                };
            }
            notified.await;
        }
    }

    /// Explicitly sets `(cong_q, cong_q_ema, is_dec)` for deterministic threshold boundary tests.
    pub fn set_state_for_testing(&self, cong_q: u16, is_dec: bool) {
        let new_limit = {
            let mut st = self.state.lock();
            st.engine.cong_q = cong_q;
            st.engine.cong_q_ema = cong_q;
            if is_dec {
                st.engine.flags |= windlord::prob::core::FLAG_PHASE_DEC;
            } else {
                st.engine.flags &= !windlord::prob::core::FLAG_PHASE_DEC;
            }
            let params = st.params;
            self.compute_write_limit(&st.engine, params)
        };
        self.effective_limit.store(new_limit, Ordering::Release);
        self.write_notify.notify_waiters();
    }
}

/// Pure integer calculation of the adaptive group-commit delay from `(cong_q, is_dec)`.
#[must_use]
pub fn compute_group_commit_delay(cong_q: u16, is_dec: bool) -> Duration {
    if is_dec {
        // Linear 2..5 ms (2000..5000 µs) across [Q_LOW_U16, 65535].
        let numer = u64::from(cong_q.saturating_sub(Q_LOW_U16)) * 3_000;
        let denom = u64::from(65_535u16 - Q_LOW_U16);
        let us = 2_000 + (numer / denom.max(1));
        Duration::from_micros(us.clamp(2_000, 5_000))
    } else if cong_q <= Q_LOW_U16 {
        Duration::ZERO
    } else {
        // Linear 100 µs .. 1000 µs (1 ms) across (Q_LOW_U16 .. Q_HIGH_U16].
        let clamped_q = cong_q.min(Q_HIGH_U16);
        let numer = u64::from(clamped_q - Q_LOW_U16) * 900;
        let denom = u64::from(Q_HIGH_U16 - Q_LOW_U16);
        let us = 100 + (numer / denom.max(1));
        Duration::from_micros(us.clamp(100, 1_000))
    }
}

/// RAII guard releasing a client write admission slot on drop.
#[derive(Debug)]
pub struct WriteAdmissionPermit {
    controller: Arc<ChoCongestionController>,
}

impl Drop for WriteAdmissionPermit {
    fn drop(&mut self) {
        self.controller.active_writes.fetch_sub(1, Ordering::AcqRel);
        self.controller.write_notify.notify_one();
    }
}
