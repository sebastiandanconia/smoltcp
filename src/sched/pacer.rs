// SPDX-License-Identifier: BSD-3-Clause

//! Pure `#![no_std]` packet pacing primitives with caller-injected time.

use crate::time::{Duration, Instant};

/// Pacing policy governing minimum transmission intervals or byte rates.
pub trait Pacer {
    /// Earliest time a packet of `pkt_len` bytes may be transmitted.
    /// Returns `now` (or `<= now`) if immediately permitted.
    fn next_tx_time(&self, pkt_len: usize, now: Instant) -> Instant;

    /// Record that a packet of `pkt_len` bytes was transmitted at `now`.
    fn on_transmit(&mut self, pkt_len: usize, now: Instant);
}

/// Byte-rate token bucket pacer using exact integer microsecond accounting.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate_bytes_per_sec: u64,
    burst_bytes: u64,
    tokens_scaled: u128,
    last_refill: Option<Instant>,
}

const SCALE: u128 = 1_000_000;

impl TokenBucket {
    /// Create a token bucket pacer initialized with a full burst.
    ///
    /// Panics if `rate_bytes_per_sec == 0` or `burst_bytes == 0`.
    pub fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        assert!(rate_bytes_per_sec > 0, "rate_bytes_per_sec must be non-zero");
        assert!(burst_bytes > 0, "burst_bytes must be non-zero");
        Self {
            rate_bytes_per_sec,
            burst_bytes,
            tokens_scaled: (burst_bytes as u128).saturating_mul(SCALE),
            last_refill: None,
        }
    }

    /// Update the rate and burst cap, clamping currently available tokens to the new burst.
    ///
    /// Panics if `rate_bytes_per_sec == 0` or `burst_bytes == 0`.
    pub fn set_rate(&mut self, rate_bytes_per_sec: u64, burst_bytes: u64) {
        assert!(rate_bytes_per_sec > 0, "rate_bytes_per_sec must be non-zero");
        assert!(burst_bytes > 0, "burst_bytes must be non-zero");
        self.rate_bytes_per_sec = rate_bytes_per_sec;
        self.burst_bytes = burst_bytes;
        let max_scaled = (burst_bytes as u128).saturating_mul(SCALE);
        if self.tokens_scaled > max_scaled {
            self.tokens_scaled = max_scaled;
        }
    }

    fn refilled_tokens(&self, now: Instant) -> u128 {
        let max_scaled = (self.burst_bytes as u128).saturating_mul(SCALE);
        let Some(last) = self.last_refill else {
            return self.tokens_scaled.min(max_scaled);
        };
        if now <= last {
            return self.tokens_scaled.min(max_scaled);
        }
        let elapsed_us = (now - last).total_micros() as u128;
        let added = elapsed_us.saturating_mul(self.rate_bytes_per_sec as u128);
        self.tokens_scaled.saturating_add(added).min(max_scaled)
    }
}

impl Pacer for TokenBucket {
    fn next_tx_time(&self, pkt_len: usize, now: Instant) -> Instant {
        let available = self.refilled_tokens(now);
        // Oversized packets (> burst_bytes) wait for a full bucket rather than deadlocking.
        let required_bytes = (pkt_len as u64).min(self.burst_bytes);
        let required_scaled = (required_bytes as u128).saturating_mul(SCALE);
        if available >= required_scaled {
            return now;
        }
        let deficit = required_scaled - available;
        let rate = self.rate_bytes_per_sec as u128;
        let wait_us = deficit.div_ceil(rate).min(u64::MAX as u128) as u64;
        now + Duration::from_micros(wait_us)
    }

    fn on_transmit(&mut self, pkt_len: usize, now: Instant) {
        let available = self.refilled_tokens(now);
        let cost = (pkt_len as u128).saturating_mul(SCALE);
        self.tokens_scaled = available.saturating_sub(cost);
        if self.last_refill.is_none_or(|last| now >= last) {
            self.last_refill = Some(now);
        }
    }
}

/// Minimum inter-packet gap pacer (the first packet is never delayed).
#[derive(Debug, Clone)]
pub struct MinGap {
    gap: Duration,
    last_tx: Option<Instant>,
}

impl MinGap {
    pub const fn new(gap: Duration) -> Self {
        Self { gap, last_tx: None }
    }

    pub const fn gap(&self) -> Duration {
        self.gap
    }

    pub fn set_gap(&mut self, gap: Duration) {
        self.gap = gap;
    }

    pub fn reset(&mut self) {
        self.last_tx = None;
    }
}

impl Pacer for MinGap {
    fn next_tx_time(&self, _pkt_len: usize, now: Instant) -> Instant {
        let Some(last) = self.last_tx else {
            return now;
        };
        let earliest = last + self.gap;
        if earliest > now { earliest } else { now }
    }

    fn on_transmit(&mut self, _pkt_len: usize, now: Instant) {
        if self.last_tx.is_none_or(|last| now >= last) {
            self.last_tx = Some(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Intent: Before any packet is transmitted, MinGap never delays the first packet.
    #[test]
    fn min_gap_first_packet_never_delayed() {
        let pacer = MinGap::new(Duration::from_millis(200));
        let t0 = Instant::from_millis(1000);
        assert_eq!(pacer.next_tx_time(100, t0), t0);
    }

    // Intent: After transmitting at t0 with gap=200ms, checking at t0+50ms yields t0+200ms.
    #[test]
    fn min_gap_enforces_exact_remainder() {
        let mut pacer = MinGap::new(Duration::from_millis(200));
        let t0 = Instant::from_millis(1000);
        pacer.on_transmit(100, t0);
        assert_eq!(
            pacer.next_tx_time(100, t0 + Duration::from_millis(50)),
            t0 + Duration::from_millis(200)
        );
    }

    // Intent: Once the full gap has elapsed (exactly at or past t0+gap), next_tx_time returns now.
    #[test]
    fn min_gap_allows_immediately_after_gap_elapsed() {
        let mut pacer = MinGap::new(Duration::from_millis(200));
        let t0 = Instant::from_millis(1000);
        pacer.on_transmit(100, t0);
        let t_exact = t0 + Duration::from_millis(200);
        let t_later = t0 + Duration::from_millis(500);
        assert_eq!(pacer.next_tx_time(100, t_exact), t_exact);
        assert_eq!(pacer.next_tx_time(100, t_later), t_later);
    }

    // Intent: reset() clears transmission history and set_gap() takes effect on subsequent checks.
    #[test]
    fn min_gap_reset_and_live_set_gap() {
        let mut pacer = MinGap::new(Duration::from_millis(200));
        let t0 = Instant::from_millis(1000);
        pacer.on_transmit(100, t0);
        pacer.set_gap(Duration::from_millis(50));
        assert_eq!(pacer.gap(), Duration::from_millis(50));
        assert_eq!(
            pacer.next_tx_time(100, t0 + Duration::from_millis(10)),
            t0 + Duration::from_millis(50)
        );
        pacer.reset();
        assert_eq!(
            pacer.next_tx_time(100, t0 + Duration::from_millis(10)),
            t0 + Duration::from_millis(10)
        );
    }

    // Intent: TokenBucket permits an initial burst up to burst_bytes at t0, then delays
    // the next packet by exact ceil(deficit / rate) microseconds.
    #[test]
    fn token_bucket_allows_initial_burst_up_to_burst_bytes() {
        // 1_000_000 B/s => 1 byte per microsecond; burst = 1000 B.
        let mut tb = TokenBucket::new(1_000_000, 1000);
        let t0 = Instant::from_millis(10);
        assert_eq!(tb.next_tx_time(600, t0), t0);
        tb.on_transmit(600, t0);
        assert_eq!(tb.next_tx_time(400, t0), t0);
        tb.on_transmit(400, t0);
        // Bucket is now empty; 250 B requires 250 us.
        assert_eq!(tb.next_tx_time(250, t0), t0 + Duration::from_micros(250));

        // Check ceiling rounding when deficit is not evenly divisible by rate:
        // rate = 3_000 B/s => 1 byte takes 333.333... us -> ceil = 334 us.
        let mut tb2 = TokenBucket::new(3_000, 100);
        tb2.on_transmit(100, t0);
        assert_eq!(tb2.next_tx_time(1, t0), t0 + Duration::from_micros(334));
    }

    // Intent: TokenBucket refills proportionally over elapsed time and caps at burst_bytes.
    #[test]
    fn token_bucket_refills_proportionally_and_caps_at_burst() {
        let mut tb = TokenBucket::new(1_000_000, 1000);
        let t0 = Instant::from_millis(10);
        tb.on_transmit(1000, t0);
        // After 400 us, 400 B available -> 500 B needs 100 us more.
        let t1 = t0 + Duration::from_micros(400);
        assert_eq!(tb.next_tx_time(500, t1), t1 + Duration::from_micros(100));
        // After 10 seconds idle, bucket caps at 1000 B (not 10 MB).
        let t2 = t0 + Duration::from_secs(10);
        assert_eq!(tb.next_tx_time(1000, t2), t2);
        tb.on_transmit(1000, t2);
        assert_eq!(tb.next_tx_time(100, t2), t2 + Duration::from_micros(100));
    }

    // Intent: A packet larger than burst_bytes waits until the bucket is full and transmits
    // without underflow or panic, leaving the bucket drained via saturating subtraction.
    #[test]
    fn token_bucket_handles_oversized_packet_greater_than_burst() {
        let mut tb = TokenBucket::new(1_000_000, 500);
        let t0 = Instant::from_millis(10);
        // Initially full -> oversized 1500 B packet can transmit at t0.
        assert_eq!(tb.next_tx_time(1500, t0), t0);
        tb.on_transmit(1500, t0);
        // Bucket is drained to 0 (no underflow); another oversized packet waits for full burst (500 us).
        assert_eq!(tb.next_tx_time(1500, t0), t0 + Duration::from_micros(500));
        let t_full = t0 + Duration::from_micros(500);
        assert_eq!(tb.next_tx_time(1500, t_full), t_full);
    }

    // Intent: A non-monotonic clock (now < last_refill) treats elapsed time as zero without underflow.
    #[test]
    fn token_bucket_non_monotonic_clock_does_not_underflow() {
        let mut tb = TokenBucket::new(1_000_000, 1000);
        let t0 = Instant::from_millis(100);
        tb.on_transmit(800, t0);
        let t_back = Instant::from_millis(50);
        // 200 B remain; requesting 300 B needs 100 us from t_back, no panic/underflow.
        assert_eq!(tb.next_tx_time(300, t_back), t_back + Duration::from_micros(100));
        tb.on_transmit(200, t_back);
        assert_eq!(tb.next_tx_time(100, t_back), t_back + Duration::from_micros(100));
    }
}
