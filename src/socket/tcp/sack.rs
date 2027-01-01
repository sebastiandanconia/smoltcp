// Sender-side SACK loss detection and selective retransmission scoreboard.
//
// Implements the state and pure helpers for RFC 2018 (SACK), RFC 6675 (SACK-based
// loss recovery) and the bounded one-segment-per-RTO cursor from RFC 6298. The
// module mirrors the layout of `congestion.rs`: pure value types with no clock,
// device or heap access.

use crate::wire::TcpSeqNumber;

/// A contiguous unsacked range `[start, end)` in sequence space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct Hole {
    pub(super) start: TcpSeqNumber,
    pub(super) end: TcpSeqNumber,
}

/// Maximum number of holes retained in the scoreboard.
pub(super) const MAX_HOLES: usize = 8;

/// RFC 5681 duplicate-ACK threshold.
const DUP_THRESH: usize = 3;

/// RFC 6675 SACK scoreboard state for one TCP socket.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct SackScoreboard {
    /// Ordered by start, disjoint and coalesced, all inside the send window.
    holes: [Option<Hole>; MAX_HOLES],
    /// Exclusive right edge of the highest retained SACKed run.
    high_sacked: Option<TcpSeqNumber>,
    /// Lower bound on the region whose SACK knowledge was dropped by overflow.
    unknown_above: Option<TcpSeqNumber>,
    /// RFC 6675 HighRxt: highest octet retransmitted in this recovery phase.
    high_rxt: Option<TcpSeqNumber>,
    /// RFC 6675 RecoveryPoint; retained after `terminate_on_rto`.
    recovery_point: Option<TcpSeqNumber>,
    /// RFC 6675 recovery-phase latch.
    recovery_active: bool,
    /// True once congestion control has been notified (`on_loss`) for the current recovery episode.
    loss_signaled: bool,
}

impl Default for SackScoreboard {
    fn default() -> Self {
        Self {
            holes: [None; MAX_HOLES],
            high_sacked: None,
            unknown_above: None,
            high_rxt: None,
            recovery_point: None,
            recovery_active: false,
            loss_signaled: false,
        }
    }
}

impl SackScoreboard {
    /// Empty the scoreboard completely.
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    /// Drop SACK knowledge but keep an outstanding `recovery_point`.
    pub(super) fn clear_sack_knowledge(&mut self) {
        self.holes = [None; MAX_HOLES];
        self.high_sacked = None;
        self.unknown_above = None;
        self.high_rxt = None;
    }

    /// Clear the overflow marker once `snd_una` has reached it.
    pub(super) fn clear_unknown_above(&mut self) {
        self.unknown_above = None;
    }

    /// Incremental RFC 6675 `Update()`. Returns true when new SACK information
    /// was learned.
    pub(super) fn update(
        &mut self,
        snd_una: TcpSeqNumber,
        snd_nxt: TcpSeqNumber,
        sack: &[Option<(u32, u32)>; 3],
    ) -> bool {
        // Worst-case working set: MAX_HOLES retained + 1 step (2b) insert +
        // 3 step (4) carve splits = MAX_HOLES + 4.
        const SCRATCH: usize = MAX_HOLES + 4;
        let mut work: [Option<Hole>; SCRATCH] = [None; SCRATCH];
        let mut len = 0usize;

        // (1) Drop holes fully below snd_una, clip any hole straddling it.
        // (2) Clip the top of every hole at snd_nxt.
        for slot in self.holes.iter() {
            let Some(mut h) = *slot else { continue };
            if h.end <= snd_una {
                continue;
            }
            if h.start < snd_una {
                h.start = snd_una;
            }
            if h.end > snd_nxt {
                h.end = snd_nxt;
            }
            if h.start < h.end {
                work[len] = Some(h);
                len += 1;
            }
        }

        // (2b) Establish or extend the hole set, never re-seed while SACK
        // knowledge is retained. The extend/insert starts at
        // max(high_sacked, snd_una) and does nothing unless start < snd_nxt
        // (B4 clamp and B6 empty-extend guard).
        if snd_una < snd_nxt {
            match self.high_sacked {
                None => {
                    // The hole set becomes the single hole [snd_una, snd_nxt).
                    work[0] = Some(Hole {
                        start: snd_una,
                        end: snd_nxt,
                    });
                    len = 1;
                }
                Some(hs) => {
                    let start = hs.max(snd_una);
                    if start < snd_nxt {
                        let mut merged = Hole {
                            start,
                            end: snd_nxt,
                        };
                        let mut write = 0usize;
                        for i in 0..len {
                            let h = work[i].unwrap();
                            if h.end < merged.start || h.start > merged.end {
                                work[write] = Some(h);
                                write += 1;
                            } else {
                                merged.start = merged.start.min(h.start);
                                merged.end = merged.end.max(h.end);
                            }
                        }
                        len = write;
                        work[len] = Some(merged);
                        len += 1;
                    }
                }
            }
        }
        sort_work(&mut work[..len]);

        // (3) Reject malformed blocks in SeqNumber ordering (zero-length or
        // wrapping span >= 2^31) before range arithmetic, then clip the rest
        // to [snd_una, snd_nxt).
        let mut blocks = [(snd_una, snd_una); 3];
        let mut nblocks = 0usize;
        for slot in sack.iter() {
            let Some((left, right)) = *slot else { continue };
            let l = TcpSeqNumber(left as i32);
            let r = TcpSeqNumber(right as i32);
            if r <= l {
                continue;
            }
            let cl = l.max(snd_una);
            let cr = r.min(snd_nxt);
            if cl < cr {
                blocks[nblocks] = (cl, cr);
                nblocks += 1;
            }
        }

        // (4) Carve this ACK's SACKed blocks out of the hole set.
        let mut new_info = false;
        for &(bl, br) in blocks.iter().take(nblocks) {
            if work[..len]
                .iter()
                .flatten()
                .any(|h| h.start < br && bl < h.end)
            {
                new_info = true;
            }
            let src = work;
            let mut write = 0usize;
            for slot in src.iter().take(len) {
                let h = slot.unwrap();
                if h.end <= bl || h.start >= br {
                    work[write] = Some(h);
                    write += 1;
                } else {
                    if h.start < bl {
                        work[write] = Some(Hole {
                            start: h.start,
                            end: bl,
                        });
                        write += 1;
                    }
                    if br < h.end {
                        work[write] = Some(Hole {
                            start: br,
                            end: h.end,
                        });
                        write += 1;
                    }
                }
            }
            len = write;
        }
        sort_work(&mut work[..len]);

        // (5) Coalesce overlapping and adjacent holes.
        let src = work;
        let mut write = 0usize;
        for slot in src.iter().take(len) {
            let h = slot.unwrap();
            if write > 0 {
                let prev = work[write - 1].unwrap();
                if prev.end >= h.start {
                    work[write - 1] = Some(Hole {
                        start: prev.start,
                        end: prev.end.max(h.end),
                    });
                    continue;
                }
            }
            work[write] = Some(h);
            write += 1;
        }
        len = write;

        // (7) Retention: keep the earliest MAX_HOLES holes by start, drop the
        // highest, lower unknown_above on every drop (a lower bound, not
        // monotone), and keep [unknown_above, snd_nxt) inside a hole.
        if len > MAX_HOLES {
            for slot in work.iter().skip(MAX_HOLES).take(len - MAX_HOLES) {
                let start = slot.unwrap().start;
                self.unknown_above = Some(match self.unknown_above {
                    Some(u) => u.min(start),
                    None => start,
                });
            }
            len = MAX_HOLES;
            let last = work[len - 1].unwrap();
            if last.end < snd_nxt {
                self.unknown_above = Some(match self.unknown_above {
                    Some(u) => u.min(last.end),
                    None => last.end,
                });
                work[len - 1] = Some(Hole {
                    start: last.start,
                    end: snd_nxt,
                });
            }
        }

        self.holes = [None; MAX_HOLES];
        for (i, slot) in work.iter().take(len).enumerate() {
            self.holes[i] = *slot;
        }

        // (6) Recompute high_sacked: the greatest exclusive right edge of a
        // maximal non-empty SACKed run in [snd_una, snd_nxt) (a gap between
        // holes, or between snd_una/snd_nxt and a hole) lying entirely below
        // unknown_above, ignoring empty runs; None when none exists.
        self.high_sacked = self.compute_high_sacked(snd_una, snd_nxt);

        debug_assert!({
            self.check_invariants(snd_una, snd_nxt);
            true
        });

        new_info
    }

    /// RFC 6675 `IsLost(seq)` with DupThresh = 3.
    ///
    /// The byte and discontiguous inputs are computed over (seq, high_sacked)
    /// from the retained holes only (no window bounds are stored): the bytes
    /// SACKed above seq are the length of [seq + 1, high_sacked) minus the
    /// retained hole octets clipped to that interval, and the discontiguous
    /// count is the number of maximal SACKed runs (gaps between holes) in it.
    pub(super) fn is_lost(&self, seq: TcpSeqNumber, smss: usize) -> bool {
        let Some(ceiling) = self.high_sacked else {
            return false;
        };
        if seq >= ceiling {
            return false;
        }
        // Octets with sequence numbers strictly greater than `seq`.
        let start = seq + 1;
        if start >= ceiling {
            return false;
        }
        let mut cursor = start;
        let mut sacked_octets = 0usize;
        let mut runs = 0usize;
        for slot in self.holes.iter() {
            let Some(h) = *slot else { break };
            let hs = h.start.max(start);
            let he = h.end.min(ceiling);
            if hs >= he {
                continue;
            }
            if cursor < hs {
                runs += 1;
                sacked_octets += hs - cursor;
            }
            if cursor < he {
                cursor = he;
            }
        }
        if cursor < ceiling {
            runs += 1;
            sacked_octets += ceiling - cursor;
        }
        runs >= DUP_THRESH || sacked_octets > (DUP_THRESH - 1) * smss
    }

    /// RFC 6675 `NextSeg()` rule (1), advancing through multi-MSS holes.
    ///
    /// For each retained hole `[h.start, h.end)`, the first un-retransmitted
    /// octet is `cand = max(h.start, high_rxt)` (since `high_rxt` is exclusive).
    /// Offered when `cand < h.end`, `cand < high_sacked`, below `unknown_above`,
    /// and `is_lost(cand, smss)`.
    pub(super) fn next_seg(&self, smss: usize) -> Option<(TcpSeqNumber, usize)> {
        let high_sacked = self.high_sacked?;
        for slot in self.holes.iter() {
            let Some(h) = *slot else { break };
            let cand = match self.high_rxt {
                Some(high_rxt) if high_rxt > h.start => high_rxt,
                _ => h.start,
            };
            if cand >= h.end {
                continue;
            }
            if cand >= high_sacked {
                continue;
            }
            if let Some(u) = self.unknown_above
                && cand >= u
            {
                continue;
            }
            if self.is_lost(cand, smss) {
                let len = smss.min(h.end - cand);
                return Some((cand, len));
            }
        }
        None
    }

    /// Total octets in `[snd_una, snd_nxt)` proven SACKed by the retained holes
    /// (for RFC 6675 `pipe` accounting: `pipe = flight_size - sacked_octets`).
    pub(super) fn sacked_octets(&self, snd_una: TcpSeqNumber, snd_nxt: TcpSeqNumber) -> usize {
        let Some(ceiling) = self.high_sacked else {
            return 0;
        };
        let end = ceiling.min(snd_nxt);
        if snd_una >= end {
            return 0;
        }
        let mut cursor = snd_una;
        let mut sacked = 0usize;
        for slot in self.holes.iter() {
            let Some(h) = *slot else { break };
            let hs = h.start.max(snd_una);
            let he = h.end.min(end);
            if hs >= he {
                continue;
            }
            if cursor < hs {
                sacked += hs - cursor;
            }
            if cursor < he {
                cursor = he;
            }
        }
        if cursor < end {
            sacked += end - cursor;
        }
        sacked
    }

    /// Record a retransmitted segment; advances `high_rxt` to `seq + len`.
    pub(super) fn mark_retransmitted(&mut self, seq: TcpSeqNumber, len: usize) {
        let end = seq + len;
        self.high_rxt = Some(match self.high_rxt {
            Some(h) => h.max(end),
            None => end,
        });
    }

    /// Enter an RFC 6675 recovery phase at `recovery_point`.
    pub(super) fn enter_recovery(&mut self, recovery_point: TcpSeqNumber) {
        self.recovery_point = Some(recovery_point);
        self.recovery_active = true;
        self.high_rxt = None;
        self.loss_signaled = false;
    }

    /// Returns `true` exactly once per SACK recovery episode so congestion
    /// control halves `cwnd`/`ssthresh` once rather than on every repair segment.
    pub(super) fn take_loss_signal(&mut self) -> bool {
        if self.loss_signaled {
            false
        } else {
            self.loss_signaled = true;
            true
        }
    }

    /// Leave the recovery phase and clear `recovery_point`.
    pub(super) fn exit_recovery(&mut self) {
        self.recovery_active = false;
        self.recovery_point = None;
        self.high_rxt = None;
        self.loss_signaled = false;
    }

    /// True while an RFC 6675 recovery phase is active.
    pub(super) fn in_recovery(&self) -> bool {
        self.recovery_active
    }

    /// Current `RecoveryPoint`, retained across an RTO until released.
    pub(super) fn recovery_point(&self) -> Option<TcpSeqNumber> {
        self.recovery_point
    }

    /// RFC 6675 section 5.1 guard: no new recovery phase until `snd_una`
    /// reaches a retained `recovery_point`.
    pub(super) fn may_enter_recovery(&self, snd_una: TcpSeqNumber) -> bool {
        match self.recovery_point {
            Some(point) => snd_una >= point,
            None => true,
        }
    }

    /// Clear a retained `recovery_point` once `snd_una` reaches it while no
    /// recovery phase is active.
    pub(super) fn release_if_elapsed(&mut self, snd_una: TcpSeqNumber) {
        if !self.recovery_active
            && let Some(point) = self.recovery_point
            && snd_una >= point
        {
            self.recovery_point = None;
            self.high_rxt = None;
        }
    }

    /// RFC 6675 section 5.1: an RTO terminates recovery and retains the point.
    pub(super) fn terminate_on_rto(&mut self, snd_nxt: TcpSeqNumber) {
        self.recovery_point = Some(snd_nxt);
        self.recovery_active = false;
        self.high_rxt = None;
        self.loss_signaled = false;
    }

    /// Return the first unsacked octet at or after `from`, bounded by `limit`.
    pub(super) fn next_unsacked(&self, from: TcpSeqNumber, limit: TcpSeqNumber) -> TcpSeqNumber {
        if from >= limit {
            return limit;
        }
        if self.high_sacked.is_none() {
            return from;
        }
        for slot in self.holes.iter() {
            let Some(h) = *slot else { break };
            if h.end <= from {
                continue;
            }
            if h.start >= limit {
                break;
            }
            if h.start <= from {
                return from;
            }
            return h.start.min(limit);
        }
        limit
    }

    /// Overflow marker accessor.
    pub(super) fn unknown_above(&self) -> Option<TcpSeqNumber> {
        self.unknown_above
    }

    /// Exclusive right edge of the highest retained SACKed run.
    pub(super) fn high_sacked(&self) -> Option<TcpSeqNumber> {
        self.high_sacked
    }

    /// True when no SACK knowledge is retained (test/introspection seam).
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.high_sacked.is_none()
    }

    /// Debug/test-only invariant check I1-I6 against the caller's window.
    pub(super) fn check_invariants(&self, snd_una: TcpSeqNumber, snd_nxt: TcpSeqNumber) {
        let mut prev_end: Option<TcpSeqNumber> = None;
        let mut seen_none = false;
        let mut count = 0usize;
        for slot in self.holes.iter() {
            match slot {
                Some(h) => {
                    assert!(!seen_none, "holes must be packed at the front");
                    assert!(snd_una <= h.start, "I1: hole start below snd_una");
                    assert!(h.start < h.end, "I3: hole must be non-empty");
                    assert!(h.end <= snd_nxt, "I1: hole end above snd_nxt");
                    if let Some(pe) = prev_end {
                        assert!(
                            pe < h.start,
                            "I1/I3: holes must be disjoint, ordered, and coalesced"
                        );
                    }
                    prev_end = Some(h.end);
                    count += 1;
                }
                None => seen_none = true,
            }
        }
        assert!(count <= MAX_HOLES);
        if let Some(hs) = self.high_sacked {
            assert!(hs <= snd_nxt, "I4: high_sacked above snd_nxt");
        }
        if let Some(u) = self.unknown_above {
            assert!(
                snd_una <= u && u <= snd_nxt,
                "unknown_above outside the window"
            );
            if u < snd_nxt {
                let top = self.holes.iter().rev().find_map(|slot| *slot);
                let top = top.expect("uncertain region requires a covering hole");
                assert!(
                    top.start <= u && top.end == snd_nxt,
                    "I6: unknown region not covered by the top hole"
                );
            }
        }
        let computed = if self.high_sacked.is_none() && count == 0 {
            None
        } else {
            self.compute_high_sacked(snd_una, snd_nxt)
        };
        assert_eq!(
            self.high_sacked, computed,
            "high_sacked is out of sync with the hole set"
        );
    }

    /// Test/introspection seam: the hole containing `seq`, if any.
    pub(super) fn hole_at(&self, seq: TcpSeqNumber) -> Option<Hole> {
        for slot in self.holes.iter() {
            let h = (*slot)?;
            if seq < h.start {
                return None;
            }
            if seq < h.end {
                return Some(h);
            }
        }
        None
    }

    fn gap_below_marker(&self, gap_end: TcpSeqNumber) -> bool {
        match self.unknown_above {
            Some(u) => gap_end <= u,
            None => true,
        }
    }

    fn compute_high_sacked(
        &self,
        snd_una: TcpSeqNumber,
        snd_nxt: TcpSeqNumber,
    ) -> Option<TcpSeqNumber> {
        let mut best: Option<TcpSeqNumber> = None;
        let mut cursor = snd_una;
        for slot in self.holes.iter() {
            let Some(h) = *slot else { break };
            if cursor < h.start {
                let gap_end = h.start;
                if self.gap_below_marker(gap_end) {
                    best = Some(match best {
                        Some(b) => b.max(gap_end),
                        None => gap_end,
                    });
                }
            }
            if h.end > cursor {
                cursor = h.end;
            }
        }
        if cursor < snd_nxt {
            let gap_end = snd_nxt;
            if self.gap_below_marker(gap_end) {
                best = Some(match best {
                    Some(b) => b.max(gap_end),
                    None => gap_end,
                });
            }
        }
        best
    }
}

fn sort_work(work: &mut [Option<Hole>]) {
    for i in 1..work.len() {
        let key = work[i].unwrap();
        let mut j = i;
        while j > 0 && work[j - 1].unwrap().start > key.start {
            work[j] = work[j - 1];
            j -= 1;
        }
        work[j] = Some(key);
    }
}

/// Select the next segment to retransmit after an RTO from the RTO cursor.
pub(super) fn select_rto_segment(
    una: TcpSeqNumber,
    frontier: TcpSeqNumber,
    cursor: TcpSeqNumber,
    scoreboard: &SackScoreboard,
    smss: usize,
    buf_len: usize,
    fin_outstanding: bool,
) -> Option<(TcpSeqNumber, usize)> {
    let mut start = cursor.max(una);
    if start < una || start >= frontier {
        start = una;
    }

    // FIN-only: select the FIN octet before the buffer guard.
    if buf_len == 0 && fin_outstanding {
        return Some((una, 0));
    }

    let mut seq = scoreboard.next_unsacked(start, frontier);
    if seq >= frontier {
        seq = scoreboard.next_unsacked(una, frontier);
    }
    if seq < una || seq >= frontier {
        return None;
    }
    let off = seq - una;
    if off >= buf_len {
        if fin_outstanding {
            return Some((una + buf_len, 0));
        }
        return None;
    }
    let run_end = match scoreboard.high_sacked() {
        None => frontier,
        Some(_) => match scoreboard.hole_at(seq) {
            Some(h) => h.end.min(frontier),
            None => frontier,
        },
    };
    let len = smss
        .min(frontier - seq)
        .min(buf_len - off)
        .min(run_end - seq);
    Some((seq, len))
}

#[cfg(test)]
mod test {
    use super::*;

    fn seq(n: i32) -> TcpSeqNumber {
        TcpSeqNumber(n)
    }

    fn sack(a: i32, b: i32) -> Option<(u32, u32)> {
        Some((a as u32, b as u32))
    }

    #[test]
    fn update_splits_hole_on_sack() {
        // given all of [una, nxt) outstanding, when a middle range is SACKed,
        // then exactly two holes remain, both inside the window, neither
        // overlapping the SACK (RFC 6675 Update).
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(100));
        assert!(sb.update(una, nxt, &[sack(40, 60), None, None]));
        assert_eq!(
            sb.hole_at(seq(0)),
            Some(Hole {
                start: seq(0),
                end: seq(40)
            })
        );
        assert_eq!(sb.hole_at(seq(40)), None);
        assert_eq!(
            sb.hole_at(seq(60)),
            Some(Hole {
                start: seq(60),
                end: seq(100)
            })
        );
        assert_eq!(sb.high_sacked(), Some(seq(60)));
        sb.check_invariants(una, nxt);
    }

    #[test]
    fn update_deletes_hole_fully_sacked() {
        // given a hole between two SACKed ranges, when a new SACK covers the
        // whole hole, then the hole disappears and invariants hold.
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(100));
        assert!(sb.update(una, nxt, &[sack(20, 40), None, None]));
        assert_eq!(
            sb.hole_at(seq(0)),
            Some(Hole {
                start: seq(0),
                end: seq(20)
            })
        );
        assert!(sb.update(una, nxt, &[sack(0, 20), None, None]));
        assert_eq!(sb.hole_at(seq(0)), None);
        assert_eq!(
            sb.hole_at(seq(40)),
            Some(Hole {
                start: seq(40),
                end: seq(100)
            })
        );
        sb.check_invariants(una, nxt);
    }

    #[test]
    fn update_coalesces_adjacent_sacks() {
        // given two adjacent SACK ranges, when they are carved from the hole
        // set, then they form one SACKed run and no zero-length or adjacent
        // holes remain (I3).
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(100));
        assert!(sb.update(una, nxt, &[sack(20, 30), sack(30, 50), None]));
        assert_eq!(sb.hole_at(seq(20)), None);
        assert_eq!(
            sb.hole_at(seq(50)),
            Some(Hole {
                start: seq(50),
                end: seq(100)
            })
        );
        assert_eq!(sb.high_sacked(), Some(seq(50)));
        sb.check_invariants(una, nxt);
    }

    #[test]
    fn update_ignores_sack_outside_window() {
        // given SACK endpoints below snd_una or above snd_nxt, when update
        // runs, then the blocks are clipped to the window (I1).
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(10), seq(50));
        assert!(sb.update(una, nxt, &[sack(0, 5), sack(45, 60), None]));
        assert_eq!(
            sb.hole_at(una),
            Some(Hole {
                start: seq(10),
                end: seq(45)
            })
        );
        assert_eq!(sb.hole_at(seq(45)), None);
        assert_eq!(sb.high_sacked(), Some(seq(50)));
        sb.check_invariants(una, nxt);
    }

    #[test]
    fn update_returns_true_only_for_new_sack_info() {
        // given a fresh scoreboard, when the same SACK is repeated, then the
        // first update returns true and the repeat returns false; a new octet
        // returns true; a pure cumulative-ACK advance returns false.
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(100));
        assert!(sb.update(una, nxt, &[sack(20, 30), None, None]));
        assert!(!sb.update(una, nxt, &[sack(20, 30), None, None]));
        assert!(sb.update(una, nxt, &[sack(20, 40), None, None]));
        assert!(!sb.update(seq(10), nxt, &[None, None, None]));
        sb.check_invariants(seq(10), nxt);
    }

    #[test]
    fn update_preserves_sack_across_no_sack_ack() {
        // given a SACK already recorded, when a following ACK carries no SACK
        // option, then the recorded holes are unchanged (RFC 6675 Update is
        // incremental); only a cumulative advance past a range removes it.
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(100));
        assert!(sb.update(una, nxt, &[sack(20, 30), None, None]));
        assert!(!sb.update(una, nxt, &[None, None, None]));
        assert_eq!(
            sb.hole_at(seq(0)),
            Some(Hole {
                start: seq(0),
                end: seq(20)
            })
        );
        assert_eq!(
            sb.hole_at(seq(30)),
            Some(Hole {
                start: seq(30),
                end: seq(100)
            })
        );
        assert_eq!(sb.high_sacked(), Some(seq(30)));
        assert!(!sb.update(seq(20), nxt, &[None, None, None]));
        assert_eq!(sb.hole_at(seq(0)), None);
        assert_eq!(sb.hole_at(seq(20)), None);
        assert_eq!(
            sb.hole_at(seq(30)),
            Some(Hole {
                start: seq(30),
                end: seq(100)
            })
        );
        assert_eq!(sb.high_sacked(), Some(seq(30)));
        sb.check_invariants(seq(20), nxt);
    }

    #[test]
    fn update_seeds_whole_window_before_first_sack() {
        // given a fresh scoreboard and one middle SACK, when update runs, then
        // two holes remain and is_lost(una) is true (the seed, not a
        // pre-built hole).
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(100));
        assert!(sb.update(una, nxt, &[sack(20, 80), None, None]));
        assert_eq!(
            sb.hole_at(una),
            Some(Hole {
                start: seq(0),
                end: seq(20)
            })
        );
        assert_eq!(
            sb.hole_at(seq(80)),
            Some(Hole {
                start: seq(80),
                end: seq(100)
            })
        );
        assert!(sb.is_lost(una, 10));
        assert!(!sb.is_empty());
        sb.check_invariants(una, nxt);
    }

    #[test]
    fn update_does_not_reseed_after_full_sack() {
        // given the whole window SACKed, when a later no-SACK update keeps
        // snd_nxt unchanged, then nothing is inserted (B6); when it extends
        // snd_nxt, then the only new hole is [old_nxt, new_nxt) and the SACKed
        // range is not resurrected.
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(50));
        assert!(sb.update(una, nxt, &[sack(0, 50), None, None]));
        assert_eq!(sb.hole_at(una), None);
        assert_eq!(sb.high_sacked(), Some(nxt));
        assert!(!sb.is_empty());
        sb.check_invariants(una, nxt);

        // B6: unchanged snd_nxt must not insert a zero-length [nxt, nxt) hole.
        assert!(!sb.update(una, nxt, &[None, None, None]));
        assert_eq!(sb.hole_at(una), None);
        assert_eq!(sb.high_sacked(), Some(nxt));
        assert!(!sb.is_empty());
        sb.check_invariants(una, nxt);

        assert!(!sb.update(una, seq(70), &[None, None, None]));
        assert_eq!(sb.hole_at(una), None);
        assert_eq!(
            sb.hole_at(seq(50)),
            Some(Hole {
                start: seq(50),
                end: seq(70)
            })
        );
        assert_eq!(sb.high_sacked(), Some(seq(50)));
        sb.check_invariants(una, seq(70));
    }

    #[test]
    fn update_extend_clamps_to_snd_una() {
        // given a SACK whose cumulative ACK advances past the old high_sacked,
        // when the window extends, then no hole is inserted below snd_una and
        // a stale high_sacked is not retained (B4 / L6-3).
        let mut sb = SackScoreboard::default();
        assert!(sb.update(seq(1), seq(19), &[sack(10, 13), None, None]));
        assert_eq!(
            sb.hole_at(seq(1)),
            Some(Hole {
                start: seq(1),
                end: seq(10)
            })
        );
        assert_eq!(
            sb.hole_at(seq(13)),
            Some(Hole {
                start: seq(13),
                end: seq(19)
            })
        );
        assert_eq!(sb.high_sacked(), Some(seq(13)));
        sb.check_invariants(seq(1), seq(19));

        assert!(!sb.update(seq(19), seq(25), &[None, None, None]));
        sb.check_invariants(seq(19), seq(25));
        assert_eq!(sb.hole_at(seq(13)), None);
        assert_eq!(
            sb.hole_at(seq(19)),
            Some(Hole {
                start: seq(19),
                end: seq(25)
            })
        );
        assert_eq!(sb.high_sacked(), None);

        // L6-3: the post-B4 state transitions to one non-overlapping hole.
        assert!(!sb.update(seq(25), seq(31), &[None, None, None]));
        sb.check_invariants(seq(25), seq(31));
        assert_eq!(sb.hole_at(seq(19)), None);
        assert_eq!(
            sb.hole_at(seq(25)),
            Some(Hole {
                start: seq(25),
                end: seq(31)
            })
        );
        assert_eq!(sb.high_sacked(), None);
    }

    #[test]
    fn update_ignores_malformed_sack() {
        // given a zero-length SACK block or one whose wrapping span is at
        // least 2^31, when update runs, then the block is rejected before any
        // range arithmetic and no panic occurs.
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(100));
        let bad_span = (10u32).wrapping_add(0x8000_0001);
        assert!(!sb.update(una, nxt, &[Some((10, 10)), Some((10, bad_span)), None]));
        assert_eq!(
            sb.hole_at(una),
            Some(Hole {
                start: seq(0),
                end: seq(100)
            })
        );
        assert_eq!(sb.high_sacked(), None);
        sb.check_invariants(una, nxt);
    }

    #[test]
    fn update_accepts_boundary_straddling_sack() {
        // given a SACK block with left=0xFFFF_FF00 and right=0x0000_0100, when
        // update runs, then the block is accepted as a 0x200-octet forward
        // range and never panics.
        let mut sb = SackScoreboard::default();
        let una = TcpSeqNumber(0xFFFF_FF00u32 as i32);
        let nxt = TcpSeqNumber(0x0000_0200u32 as i32);
        assert!(sb.update(una, nxt, &[Some((0xFFFF_FF00, 0x0000_0100)), None, None]));
        assert_eq!(sb.hole_at(una), None);
        assert_eq!(
            sb.hole_at(seq(0x100)),
            Some(Hole {
                start: seq(0x100),
                end: seq(0x200)
            })
        );
        assert_eq!(sb.high_sacked(), Some(seq(0x100)));
        sb.check_invariants(una, nxt);
    }

    #[test]
    fn is_lost_byte_threshold() {
        // given smss=1000, when exactly (DupThresh-1)*SMSS = 2000 bytes above
        // S are SACKed, then is_lost(S) is false (RFC 6675 IsLost is strictly
        // greater-and); 2001 bytes makes it true.
        let mut exact = SackScoreboard::default();
        assert!(exact.update(seq(0), seq(2001), &[sack(1, 2001), None, None]));
        assert!(!exact.is_lost(seq(0), 1000));
        exact.check_invariants(seq(0), seq(2001));

        let mut over = SackScoreboard::default();
        assert!(over.update(seq(0), seq(2002), &[sack(1, 2002), None, None]));
        assert!(over.is_lost(seq(0), 1000));
        over.check_invariants(seq(0), seq(2002));
    }

    #[test]
    fn is_lost_discontiguous_threshold() {
        // given three discontiguous SACKed sequences above S, when each is
        // only one byte, then is_lost(S) is true (DupThresh = 3); two are not
        // enough.
        let mut three = SackScoreboard::default();
        assert!(three.update(
            seq(0),
            seq(100),
            &[sack(10, 11), sack(20, 21), sack(30, 31)]
        ));
        assert!(three.is_lost(seq(0), 1000));

        let mut two = SackScoreboard::default();
        assert!(two.update(seq(0), seq(100), &[sack(10, 11), sack(20, 21), None]));
        assert!(!two.is_lost(seq(0), 1000));
    }

    #[test]
    fn is_lost_after_overflow_is_conservative() {
        // given a scoreboard that overflowed MAX_HOLES, when next_seg and
        // is_lost run, then (i) every S2 from next_seg starts a retained hole
        // below unknown_above, and (iii) a retained hole below the drop with
        // more than (DupThresh-1)*SMSS retained-SACKed octets above its start
        // is still reported lost.
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(100));
        assert!(sb.update(una, nxt, &[sack(5, 6), sack(7, 8), sack(9, 10)]));
        assert!(sb.update(una, nxt, &[sack(11, 12), sack(13, 14), sack(15, 16)]));
        assert!(sb.update(una, nxt, &[sack(17, 18), sack(19, 20), sack(21, 22)]));
        let u = sb.unknown_above().expect("overflow sets unknown_above");
        sb.check_invariants(una, nxt);

        // (i) every offered S2 is a retained hole start below the marker.
        loop {
            let Some((s2, len)) = sb.next_seg(1) else {
                break;
            };
            assert!(sb.hole_at(s2).is_some());
            assert!(s2 < u);
            sb.mark_retransmitted(s2, len);
        }

        // (iii) a hole below the drop stays lost with more than 2*SMSS
        // retained-SACKed octets above its start.
        assert!(sb.is_lost(seq(0), 1));
    }

    #[test]
    fn next_seg_respects_high_rxt_and_high_sacked() {
        // given two multi-MSS lost holes, when segments are marked retransmitted,
        // next_seg advances through every MSS of each hole using exclusive high_rxt
        // and stops once reaching high_sacked (RFC 6675 rule 1).
        let mut sb = SackScoreboard::default();
        assert!(sb.update(seq(0), seq(60), &[sack(10, 20), sack(30, 40), None]));
        assert_eq!(sb.high_sacked(), Some(seq(40)));
        assert_eq!(sb.next_seg(4), Some((seq(0), 4)));
        sb.mark_retransmitted(seq(0), 4);
        assert_eq!(sb.next_seg(4), Some((seq(4), 4)));
        sb.mark_retransmitted(seq(4), 4);
        assert_eq!(sb.next_seg(4), Some((seq(8), 2)));
        sb.mark_retransmitted(seq(8), 2);
        assert_eq!(sb.next_seg(4), Some((seq(20), 4)));
        sb.mark_retransmitted(seq(20), 4);
        assert_eq!(sb.next_seg(4), Some((seq(24), 4)));
        sb.mark_retransmitted(seq(24), 4);
        assert_eq!(sb.next_seg(4), Some((seq(28), 2)));
        sb.mark_retransmitted(seq(28), 2);
        assert_eq!(sb.next_seg(4), None);
    }

    #[test]
    fn next_seg_excludes_unknown_region() {
        // given an overflowed scoreboard, when next_seg runs, then it never
        // offers a segment at or above unknown_above.
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(100));
        sb.update(una, nxt, &[sack(5, 6), sack(7, 8), sack(9, 10)]);
        sb.update(una, nxt, &[sack(11, 12), sack(13, 14), sack(15, 16)]);
        sb.update(una, nxt, &[sack(17, 18), sack(19, 20), sack(21, 22)]);
        let u = sb.unknown_above().expect("overflow sets unknown_above");
        loop {
            let Some((s2, len)) = sb.next_seg(1) else {
                break;
            };
            assert!(s2 < u);
            assert!(sb.hole_at(s2).is_some());
            sb.mark_retransmitted(s2, len);
        }
        // A first hole below the marker (if one is lost) is never at/above u.
        if let Some((s2, _)) = sb.next_seg(1) {
            assert!(s2 < u);
        }
    }

    #[test]
    fn next_seg_returns_bounded_len() {
        // given a hole, when next_seg runs with SMSS smaller or larger than
        // the hole, then the returned length is min(smss, hole_len).
        let mut sb = SackScoreboard::default();
        assert!(sb.update(seq(0), seq(100), &[sack(5, 95), None, None]));
        assert_eq!(sb.next_seg(3), Some((seq(0), 3)));
        assert_eq!(sb.next_seg(10), Some((seq(0), 5)));
    }

    #[test]
    fn mark_retransmitted_advances_high_rxt() {
        // given lost holes, when segments are marked retransmitted, then
        // high_rxt advances to seq + len (taking the max) and suppresses
        // already-retransmitted candidates.
        let mut sb = SackScoreboard::default();
        assert!(sb.update(seq(0), seq(100), &[sack(2, 10), sack(20, 90), None]));
        assert_eq!(sb.next_seg(1), Some((seq(0), 1)));
        sb.mark_retransmitted(seq(0), 3);
        assert_eq!(sb.next_seg(1), Some((seq(10), 1)));
        // Hole [10, 20) still has [15, 20) left after marking [10, 15).
        sb.mark_retransmitted(seq(10), 5);
        assert_eq!(sb.next_seg(1), Some((seq(15), 1)));
        // Mark the rest of [15, 20); now nothing lost remains below high_sacked.
        sb.mark_retransmitted(seq(15), 5);
        assert_eq!(sb.next_seg(1), None);
        // A lower high_rxt write must not move the marker backwards.
        sb.mark_retransmitted(seq(5), 2);
        assert_eq!(sb.next_seg(1), None);
    }

    #[test]
    fn recovery_state_transitions() {
        // given recovery entry, when exit and RTO termination happen, then
        // recovery_point is cleared on exit, retained on terminate_on_rto, and
        // clear_sack_knowledge empties knowledge without dropping the point.
        let mut sb = SackScoreboard::default();
        assert!(!sb.in_recovery());
        assert_eq!(sb.recovery_point(), None);
        sb.enter_recovery(seq(100));
        assert!(sb.in_recovery());
        assert_eq!(sb.recovery_point(), Some(seq(100)));
        sb.exit_recovery();
        assert!(!sb.in_recovery());
        assert_eq!(sb.recovery_point(), None);

        sb.enter_recovery(seq(50));
        sb.terminate_on_rto(seq(120));
        assert!(!sb.in_recovery());
        assert_eq!(sb.recovery_point(), Some(seq(120)));

        assert!(sb.update(seq(0), seq(100), &[sack(20, 30), None, None]));
        assert!(!sb.is_empty());
        assert_eq!(sb.high_sacked(), Some(seq(30)));
        sb.clear_sack_knowledge();
        assert!(sb.is_empty());
        assert_eq!(sb.high_sacked(), None);
        assert_eq!(sb.unknown_above(), None);
        assert_eq!(sb.recovery_point(), Some(seq(120)));
        assert!(!sb.in_recovery());
    }

    #[test]
    fn recovery_no_reentry_before_recovery_point() {
        // given a retained recovery_point from terminate_on_rto, when snd_una
        // is still below it, then may_enter_recovery is false; once snd_una
        // reaches it, release_if_elapsed clears the point and entry is allowed
        // again.
        let mut sb = SackScoreboard::default();
        sb.terminate_on_rto(seq(100));
        assert_eq!(sb.recovery_point(), Some(seq(100)));
        assert!(!sb.may_enter_recovery(seq(50)));
        assert!(!sb.may_enter_recovery(seq(99)));
        assert!(sb.may_enter_recovery(seq(100)));
        assert!(sb.may_enter_recovery(seq(120)));

        sb.release_if_elapsed(seq(99));
        assert_eq!(sb.recovery_point(), Some(seq(100)));
        sb.release_if_elapsed(seq(100));
        assert_eq!(sb.recovery_point(), None);
        assert!(sb.may_enter_recovery(seq(0)));

        // While a recovery phase is active, release_if_elapsed does nothing.
        let mut sb = SackScoreboard::default();
        sb.enter_recovery(seq(10));
        sb.release_if_elapsed(seq(20));
        assert_eq!(sb.recovery_point(), Some(seq(10)));
    }

    #[test]
    fn holes_overflow_keeps_earliest() {
        // given 12 SACK ranges across ACKs, when the scoreboard is full, then
        // the earliest 8 holes are retained, unknown_above marks the first
        // dropped hole start (lowered by the ensure clause), and high_sacked
        // is the highest octet the retained holes prove SACKed.
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(100));
        assert!(sb.update(una, nxt, &[sack(5, 6), sack(7, 8), sack(9, 10)]));
        assert!(sb.update(una, nxt, &[sack(11, 12), sack(13, 14), sack(15, 16)]));
        assert!(sb.update(una, nxt, &[sack(17, 18), sack(19, 20), sack(21, 22)]));
        assert!(sb.update(una, nxt, &[sack(23, 24), sack(25, 26), sack(27, 28)]));
        assert_eq!(sb.unknown_above(), Some(seq(19)));
        assert_eq!(sb.high_sacked(), Some(seq(18)));
        assert_eq!(
            sb.hole_at(seq(0)),
            Some(Hole {
                start: seq(0),
                end: seq(5)
            })
        );
        assert_eq!(
            sb.hole_at(seq(18)),
            Some(Hole {
                start: seq(18),
                end: seq(100)
            })
        );
        sb.check_invariants(una, nxt);
    }

    #[test]
    fn holes_second_overflow_lowers_unknown_above() {
        // given a scoreboard whose marker is Some(24), when a later update
        // overflows again with an earlier dropped hole, then the marker
        // decreases to Some(22) (B5) and invariants hold.
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(50));
        assert!(sb.update(una, nxt, &[sack(10, 11), sack(12, 13), sack(14, 15)]));
        assert!(sb.update(una, nxt, &[sack(16, 17), sack(18, 19), sack(20, 21)]));
        assert!(sb.update(una, nxt, &[sack(22, 23), sack(24, 25), sack(26, 27)]));
        assert_eq!(sb.unknown_above(), Some(seq(24)));
        assert_eq!(
            sb.hole_at(seq(23)),
            Some(Hole {
                start: seq(23),
                end: seq(50)
            })
        );
        sb.check_invariants(una, nxt);

        assert!(sb.update(una, nxt, &[sack(4, 6), None, None]));
        assert_eq!(sb.unknown_above(), Some(seq(22)));
        assert_eq!(
            sb.hole_at(seq(21)),
            Some(Hole {
                start: seq(21),
                end: seq(50)
            })
        );
        assert!(!sb.is_lost(seq(19), 1));
        sb.check_invariants(una, nxt);
    }

    #[test]
    fn overflow_region_is_retransmittable() {
        // given an overflowed scoreboard, when next_unsacked runs, then it
        // reaches the region [unknown_above, snd_nxt) (the no-strand contract).
        let mut sb = SackScoreboard::default();
        let (una, nxt) = (seq(0), seq(100));
        sb.update(una, nxt, &[sack(5, 6), sack(7, 8), sack(9, 10)]);
        sb.update(una, nxt, &[sack(11, 12), sack(13, 14), sack(15, 16)]);
        sb.update(una, nxt, &[sack(17, 18), sack(19, 20), sack(21, 22)]);
        let u = sb.unknown_above().expect("overflow sets unknown_above");
        assert_eq!(sb.next_unsacked(u, nxt), u);
        assert_eq!(sb.next_unsacked(seq(90), nxt), seq(90));
    }

    #[test]
    fn seq_wrap_around_2_pow_32() {
        // given sequence numbers near 0xFFFF_FF00, when a SACK block and the
        // window straddle the 2^32 boundary, then comparisons are correct and
        // no subtraction panics (SeqNumber wraps).
        let mut sb = SackScoreboard::default();
        let una = TcpSeqNumber(0xFFFF_FF00u32 as i32);
        let nxt = TcpSeqNumber(0x0000_0100u32 as i32);
        assert!(una < nxt);
        assert!(sb.update(una, nxt, &[Some((0xFFFF_FFC0, 0x0000_0040)), None, None]));
        assert_eq!(
            sb.hole_at(una),
            Some(Hole {
                start: una,
                end: TcpSeqNumber(0xFFFF_FFC0u32 as i32)
            })
        );
        assert_eq!(
            sb.hole_at(seq(0x40)),
            Some(Hole {
                start: TcpSeqNumber(0x40),
                end: nxt
            })
        );
        assert_eq!(sb.high_sacked(), Some(seq(0x40)));
        assert!(sb.is_lost(una, 10));
        assert_eq!(
            sb.next_unsacked(TcpSeqNumber(0xFFFF_FFC0u32 as i32), nxt),
            TcpSeqNumber(0x40)
        );
        assert_eq!(sb.next_unsacked(una, nxt), una);
        sb.check_invariants(una, nxt);
    }

    #[test]
    fn clear_empties_scoreboard() {
        // given a populated scoreboard in recovery, when clear runs, then all
        // state is reset including high_rxt (proved behaviourally via next_seg).
        let mut sb = SackScoreboard::default();
        assert!(sb.update(seq(0), seq(100), &[sack(20, 30), None, None]));
        sb.enter_recovery(seq(50));
        sb.mark_retransmitted(seq(0), 5);
        sb.clear();
        assert!(sb.is_empty());
        assert_eq!(sb.high_sacked(), None);
        assert_eq!(sb.unknown_above(), None);
        assert_eq!(sb.hole_at(seq(0)), None);
        assert!(!sb.in_recovery());
        assert_eq!(sb.recovery_point(), None);
        assert_eq!(sb.next_seg(4), None);

        assert!(sb.update(seq(0), seq(100), &[sack(20, 30), None, None]));
        assert_eq!(sb.next_seg(4), Some((seq(0), 4)));
    }

    #[test]
    fn rto_cursor_advances_past_retransmitted() {
        // given no SACK knowledge and a cursor ahead of snd_una, when the RTO
        // selector runs, then it returns the cursor, not snd_una (T2).
        let sb = SackScoreboard::default();
        assert_eq!(
            select_rto_segment(seq(10), seq(40), seq(16), &sb, 6, 30, false),
            Some((seq(16), 6))
        );
    }

    #[test]
    fn rto_cursor_cycles_at_frontier() {
        // given a cursor at or past remote_last_seq, when selection runs, then
        // it wraps once to snd_una (T3).
        let sb = SackScoreboard::default();
        assert_eq!(
            select_rto_segment(seq(10), seq(40), seq(40), &sb, 6, 30, false),
            Some((seq(10), 6))
        );
        assert_eq!(
            select_rto_segment(seq(10), seq(40), seq(50), &sb, 6, 30, false),
            Some((seq(10), 6))
        );
    }

    #[test]
    fn rto_cursor_skips_sacked_range() {
        // given SACK holes still present, when the cursor sits in a SACKed
        // range, then selection skips to the next hole; after
        // clear_sack_knowledge the RTO path does not skip and returns snd_una.
        let mut sb = SackScoreboard::default();
        assert!(sb.update(seq(10), seq(50), &[sack(16, 20), None, None]));
        assert_eq!(
            select_rto_segment(seq(10), seq(50), seq(16), &sb, 5, 40, false),
            Some((seq(20), 5))
        );
        sb.clear_sack_knowledge();
        assert_eq!(
            select_rto_segment(seq(10), seq(50), seq(10), &sb, 5, 40, false),
            Some((seq(10), 5))
        );
    }

    #[test]
    fn rto_cursor_resets_on_ack() {
        // given a cursor behind the new snd_una, when selection runs, then it
        // starts at the new snd_una (T1).
        let sb = SackScoreboard::default();
        assert_eq!(
            select_rto_segment(seq(25), seq(40), seq(10), &sb, 6, 15, false),
            Some((seq(25), 6))
        );
    }

    #[test]
    fn select_rto_segment_clamps_to_window() {
        // given a default/negative-ISN cursor or a stale old-connection
        // cursor, when selection runs, then the start is clamped into
        // [una, frontier) and buf_len underflow is guarded.
        let sb = SackScoreboard::default();

        // Negative ISN with the default (zero) cursor.
        assert_eq!(
            select_rto_segment(seq(-1000), seq(-990), seq(0), &sb, 5, 10, false),
            Some((seq(-1000), 5))
        );
        // Stale cursor behind the window.
        assert_eq!(
            select_rto_segment(seq(100), seq(120), seq(50), &sb, 5, 20, false),
            Some((seq(100), 5))
        );
        // Cursor at/above the frontier wraps to snd_una.
        assert_eq!(
            select_rto_segment(seq(100), seq(120), seq(120), &sb, 5, 20, false),
            Some((seq(100), 5))
        );
        assert_eq!(
            select_rto_segment(seq(100), seq(120), seq(130), &sb, 5, 20, false),
            Some((seq(100), 5))
        );
        // Buffer guard: seq - una >= buf_len with no FIN returns None.
        assert_eq!(
            select_rto_segment(seq(10), seq(50), seq(40), &sb, 5, 20, false),
            None
        );
        // Empty buffer with an outstanding FIN returns the FIN octet.
        assert_eq!(
            select_rto_segment(seq(10), seq(11), seq(10), &sb, 6, 0, true),
            Some((seq(10), 0))
        );
    }

    #[test]
    fn next_unsacked_out_of_range_returns_limit() {
        // given from >= limit, when next_unsacked runs, then it returns limit
        // immediately without walking; in-range walks skip SACKed ranges.
        let mut sb = SackScoreboard::default();
        assert!(sb.update(seq(0), seq(100), &[sack(20, 30), None, None]));
        assert_eq!(sb.next_unsacked(seq(50), seq(50)), seq(50));
        assert_eq!(sb.next_unsacked(seq(60), seq(50)), seq(50));
        assert_eq!(sb.next_unsacked(seq(101), seq(100)), seq(100));
        assert_eq!(sb.next_unsacked(seq(25), seq(100)), seq(30));
        assert_eq!(sb.next_unsacked(seq(30), seq(100)), seq(30));
        assert_eq!(sb.next_unsacked(seq(25), seq(28)), seq(28));
    }

    #[test]
    fn size_of_layout() {
        // given the scoreboard layout, when sizes are measured, then the
        // option and array sizes match the documented bound.
        assert_eq!(core::mem::size_of::<Option<TcpSeqNumber>>(), 8);
        assert_eq!(core::mem::size_of::<Option<Hole>>(), 12);
        assert_eq!(core::mem::size_of::<[Option<Hole>; MAX_HOLES]>(), 96);
        let size = core::mem::size_of::<SackScoreboard>();
        println!("size_of::<SackScoreboard>() = {size}");
        assert!((96..=192).contains(&size), "SackScoreboard is {size} bytes");
        assert_eq!(SackScoreboard::default().high_sacked(), None);
    }
}
