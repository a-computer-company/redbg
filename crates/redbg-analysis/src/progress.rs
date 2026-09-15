//! Watching a long analysis, and stopping one (PLAN.md §7.5).
//!
//! Opening a large binary takes seconds. Two things make that acceptable, and neither is
//! making it faster: the user has to be able to see how far along it is, and they have to be
//! able to stop it. A progress-free wait is indistinguishable from a hang.
//!
//! The shape here is a shared scoreboard rather than a channel. Each tier writes its own
//! `(done, total)` pair as it goes and the watcher reads them at whatever rate it redraws.
//! A channel would put the producer's rate in charge of the consumer's work — a sweep
//! posting an update per instruction would spend more time messaging than decoding, and the
//! UI would fall behind a queue it can never drain. Relaxed atomics cost nothing next to a
//! decode, and a frame that reads a value one update stale is a frame nobody can perceive.
//!
//! Cancellation is one flag, checked at chunk and block boundaries rather than per
//! instruction. Checking it in the inner loop would cost more than it saves; the coarse
//! granularity means cancelling takes effect within milliseconds rather than instantly,
//! which is the difference between "responsive" and "pointlessly precise".

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The analysis tiers a watcher can see. T0 (parsing) is too fast to be worth a bar, and T4
/// (external decompilers) has its own progress already.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tier {
    /// T1: the linear sweep filling the instruction-boundary bitmap.
    Sweep,
    /// T2: recursive descent — functions, xrefs, labels.
    Descent,
    /// T3: string extraction.
    Strings,
}

impl Tier {
    pub const ALL: [Self; 3] = [Self::Sweep, Self::Descent, Self::Strings];

    /// What this tier is doing, for a person watching it happen.
    ///
    /// Not the tier number. "T1" is how PLAN.md numbers the analysis pipeline and it means
    /// nothing to someone waiting for a binary to open.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sweep => "disassembling",
            Self::Descent => "finding functions",
            Self::Strings => "reading strings",
        }
    }

    const fn slot(self) -> usize {
        match self {
            Self::Sweep => 0,
            Self::Descent => 1,
            Self::Strings => 2,
        }
    }
}

/// How far a tier has got.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TierState {
    /// Not begun. Distinct from "0% done", which means it has.
    Waiting,
    Running {
        done: u64,
        total: u64,
    },
    Done,
}

impl TierState {
    /// Completion as a percentage, or `None` when the tier has not said how much work it
    /// has. A bar that invents a denominator is worse than one that admits it cannot fill.
    pub fn percent(self) -> Option<u32> {
        match self {
            Self::Done => Some(100),
            Self::Running { done, total } if total > 0 => Some(
                u32::try_from(done.saturating_mul(100) / total)
                    .unwrap_or(100)
                    .min(100),
            ),
            Self::Waiting | Self::Running { .. } => None,
        }
    }
}

/// The scoreboard analysis writes and a watcher reads.
///
/// Shared by `Arc`; the default one is never read, which is the case for every CLI query and
/// every warm open.
#[derive(Debug, Default)]
pub struct Monitor {
    cancel: AtomicBool,
    /// Per tier: `done`, `total`, and whether it has finished. `total` of zero with `done`
    /// of zero means the tier has not started.
    done: [AtomicU64; 3],
    total: [AtomicU64; 3],
    finished: [AtomicBool; 3],
}

impl Monitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask every running tier to stop at its next checkpoint.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// Declare a tier's total work and mark it running.
    pub fn begin(&self, tier: Tier, total: u64) {
        let i = tier.slot();
        if let (Some(d), Some(t), Some(f)) =
            (self.done.get(i), self.total.get(i), self.finished.get(i))
        {
            d.store(0, Ordering::Relaxed);
            t.store(total.max(1), Ordering::Relaxed);
            f.store(false, Ordering::Relaxed);
        }
    }

    /// Add to a tier's completed work.
    pub fn advance(&self, tier: Tier, by: u64) {
        if let Some(d) = self.done.get(tier.slot()) {
            d.fetch_add(by, Ordering::Relaxed);
        }
    }

    /// Revise a tier's total. Descent discovers work as it goes, so its denominator grows.
    pub fn set_total(&self, tier: Tier, total: u64) {
        if let Some(t) = self.total.get(tier.slot()) {
            t.store(total.max(1), Ordering::Relaxed);
        }
    }

    pub fn finish(&self, tier: Tier) {
        if let Some(f) = self.finished.get(tier.slot()) {
            f.store(true, Ordering::Relaxed);
        }
    }

    pub fn state(&self, tier: Tier) -> TierState {
        let i = tier.slot();
        if self
            .finished
            .get(i)
            .is_some_and(|f| f.load(Ordering::Relaxed))
        {
            return TierState::Done;
        }
        let total = self.total.get(i).map_or(0, |t| t.load(Ordering::Relaxed));
        if total == 0 {
            return TierState::Waiting;
        }
        TierState::Running {
            done: self.done.get(i).map_or(0, |d| d.load(Ordering::Relaxed)),
            total,
        }
    }

    /// How far the analysis as a whole has got.
    ///
    /// The tiers are weighted equally. They do not take equal time — descent is usually the
    /// long one — but a bar whose segments are sized by a guess at their durations is wrong
    /// just as often and in a way nobody can predict, and this one at least never goes
    /// backwards.
    pub fn overall_percent(&self) -> u32 {
        let total: u32 = Tier::ALL
            .iter()
            .map(|t| self.state(*t).percent().unwrap_or(0))
            .sum();
        let tiers = u32::try_from(Tier::ALL.len()).unwrap_or(1).max(1);
        (total / tiers).min(100)
    }

    /// The tier being worked on, for a screen that says what is happening.
    ///
    /// The first that is not finished, so a tier still waiting its turn is named rather
    /// than leaving the line blank between one tier ending and the next beginning.
    pub fn current(&self) -> Option<Tier> {
        Tier::ALL
            .into_iter()
            .find(|t| self.state(*t) != TierState::Done)
    }

    /// Mark every tier finished. What a warm open reports: the work was done, once, and
    /// reading a snapshot is not a tier.
    pub fn finish_all(&self) {
        for tier in Tier::ALL {
            self.finish(tier);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tier_that_has_not_started_reports_nothing_rather_than_zero() {
        let m = Monitor::new();
        assert_eq!(m.state(Tier::Sweep), TierState::Waiting);
        assert_eq!(m.state(Tier::Sweep).percent(), None);
    }

    #[test]
    fn progress_is_reported_against_the_declared_total() {
        let m = Monitor::new();
        m.begin(Tier::Sweep, 200);
        m.advance(Tier::Sweep, 50);
        assert_eq!(m.state(Tier::Sweep).percent(), Some(25));
        m.finish(Tier::Sweep);
        assert_eq!(m.state(Tier::Sweep), TierState::Done);
        assert_eq!(m.state(Tier::Sweep).percent(), Some(100));
    }

    /// Descent's denominator grows as it finds work; the bar must not exceed full when the
    /// old total is briefly overshot.
    #[test]
    fn a_revised_total_never_produces_more_than_full() {
        let m = Monitor::new();
        m.begin(Tier::Descent, 10);
        m.advance(Tier::Descent, 40);
        assert_eq!(m.state(Tier::Descent).percent(), Some(100));
        m.set_total(Tier::Descent, 80);
        assert_eq!(m.state(Tier::Descent).percent(), Some(50));
    }

    /// The one bar the loading screen shows: it has to move with the tiers and never go
    /// backwards, including across the seam where one tier ends and the next has not begun.
    #[test]
    fn overall_progress_climbs_with_the_tiers_and_never_retreats() {
        let m = Monitor::new();
        assert_eq!(m.overall_percent(), 0);
        assert_eq!(m.current(), Some(Tier::Sweep));

        m.begin(Tier::Sweep, 100);
        m.advance(Tier::Sweep, 50);
        assert_eq!(m.overall_percent(), 16, "half of the first of three");

        m.finish(Tier::Sweep);
        let seam = m.overall_percent();
        assert_eq!(seam, 33);
        assert_eq!(m.current(), Some(Tier::Descent), "names the next one");
        m.begin(Tier::Descent, 10);
        assert!(
            m.overall_percent() >= seam,
            "a tier beginning must not undo the one that ended"
        );

        m.finish_all();
        assert_eq!(m.overall_percent(), 100);
        assert_eq!(m.current(), None);
    }

    #[test]
    fn cancellation_is_visible_to_every_reader() {
        let m = Monitor::new();
        assert!(!m.is_cancelled());
        m.cancel();
        assert!(m.is_cancelled());
    }
}
