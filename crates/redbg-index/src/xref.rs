//! The cross-reference index (PLAN.md §7.3.2).
//!
//! Stored as CSR — compressed sparse row — which is the standard way to hold a static graph:
//! one array of edges sorted by source, and one array of offsets into it. Two of them, one
//! per direction.
//!
//! The payoff is that **counts are free**: the number of callers of a function is
//! `offsets[i+1] - offsets[i]`, an O(1) subtraction, which is what lets the Functions panel
//! show `→in`/`←out` columns and sort by them without computing anything at render time.
//! A `HashMap<Va, Vec<Va>>` would answer the same questions while fragmenting memory across
//! millions of tiny allocations and costing a hash per lookup.

use redbg_model::{RefKind, Va};

/// One edge, as stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Edge {
    pub from: Va,
    pub to: Va,
    pub kind: RefKind,
}

/// How many references point at, or out of, an address.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct XrefCounts {
    pub calls: u32,
    pub jumps: u32,
    pub data: u32,
}

impl XrefCounts {
    pub const fn total(self) -> u32 {
        self.calls
            .saturating_add(self.jumps)
            .saturating_add(self.data)
    }

    pub const fn is_empty(self) -> bool {
        self.total() == 0
    }
}

/// A reference, as returned by a query.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Xref {
    pub addr: Va,
    pub kind: RefKind,
}

/// One direction of the graph: sources sorted, with their edges adjacent.
#[derive(Clone, Debug, Default)]
struct Csr {
    /// Distinct source addresses, ascending.
    keys: Vec<Va>,
    /// `edges[offsets[i]..offsets[i+1]]` belong to `keys[i]`. Length is `keys.len() + 1`.
    offsets: Vec<u32>,
    targets: Vec<Va>,
    kinds: Vec<RefKind>,
}

impl Csr {
    fn build(mut pairs: Vec<(Va, Va, RefKind)>) -> Self {
        pairs.sort_unstable_by_key(|(k, t, _)| (k.raw(), t.raw()));
        pairs.dedup_by_key(|(k, t, kind)| (k.raw(), t.raw(), *kind as u8));

        let mut keys = Vec::new();
        let mut offsets = vec![0u32];
        let mut targets = Vec::with_capacity(pairs.len());
        let mut kinds = Vec::with_capacity(pairs.len());

        for (key, target, kind) in pairs {
            if keys.last() != Some(&key) {
                keys.push(key);
                offsets.push(u32::try_from(targets.len()).unwrap_or(u32::MAX));
            }
            targets.push(target);
            kinds.push(kind);
            if let Some(last) = offsets.last_mut() {
                *last = u32::try_from(targets.len()).unwrap_or(u32::MAX);
            }
        }
        Self {
            keys,
            offsets,
            targets,
            kinds,
        }
    }

    /// Edge range for the key at index `i`.
    fn slot_at(&self, i: usize) -> Option<(usize, usize)> {
        let start = usize::try_from(*self.offsets.get(i)?).ok()?;
        let end = usize::try_from(*self.offsets.get(i + 1)?).ok()?;
        (start <= end).then_some((start, end))
    }

    fn slot(&self, key: Va) -> Option<(usize, usize)> {
        let i = self
            .keys
            .binary_search_by_key(&key.raw(), |k| k.raw())
            .ok()?;
        let start = usize::try_from(*self.offsets.get(i)?).ok()?;
        let end = usize::try_from(*self.offsets.get(i + 1)?).ok()?;
        (start <= end).then_some((start, end))
    }

    fn entries(&self, key: Va) -> impl Iterator<Item = Xref> + '_ {
        let (start, end) = self.slot(key).unwrap_or((0, 0));
        (start..end).filter_map(move |i| {
            Some(Xref {
                addr: *self.targets.get(i)?,
                kind: *self.kinds.get(i)?,
            })
        })
    }

    fn counts(&self, key: Va) -> XrefCounts {
        let Some((start, end)) = self.slot(key) else {
            return XrefCounts::default();
        };
        let mut counts = XrefCounts::default();
        for i in start..end {
            match self.kinds.get(i) {
                Some(RefKind::Call) => counts.calls = counts.calls.saturating_add(1),
                Some(RefKind::Jump) => counts.jumps = counts.jumps.saturating_add(1),
                Some(_) => counts.data = counts.data.saturating_add(1),
                None => {}
            }
        }
        counts
    }

    fn len(&self) -> usize {
        self.targets.len()
    }

    fn view(&self) -> CsrView<'_> {
        CsrView {
            keys: &self.keys,
            offsets: &self.offsets,
            targets: &self.targets,
            kinds: &self.kinds,
        }
    }
}

/// Both directions of the reference graph.
#[derive(Clone, Debug, Default)]
pub struct XrefIndex {
    /// from → to
    forward: Csr,
    /// to → from
    reverse: Csr,
}

impl XrefIndex {
    pub fn build(edges: &[Edge]) -> Self {
        let forward = Csr::build(edges.iter().map(|e| (e.from, e.to, e.kind)).collect());
        let reverse = Csr::build(edges.iter().map(|e| (e.to, e.from, e.kind)).collect());
        Self { forward, reverse }
    }

    /// Total edges stored (one direction; both hold the same set).
    pub fn len(&self) -> usize {
        self.forward.len()
    }

    pub fn is_empty(&self) -> bool {
        self.forward.len() == 0
    }

    /// What refers *to* `va` — the question a reverse engineer asks constantly.
    pub fn to(&self, va: Va) -> impl Iterator<Item = Xref> + '_ {
        self.reverse.entries(va)
    }

    /// What `va` refers to.
    pub fn from(&self, va: Va) -> impl Iterator<Item = Xref> + '_ {
        self.forward.entries(va)
    }

    /// Incoming reference counts. O(1).
    pub fn counts_to(&self, va: Va) -> XrefCounts {
        self.reverse.counts(va)
    }

    /// Outgoing reference counts. O(1).
    pub fn counts_from(&self, va: Va) -> XrefCounts {
        self.forward.counts(va)
    }

    /// Everything referenced from anywhere in `[start, end)`, as `(source, reference)`.
    ///
    /// A function's outgoing calls belong to the instructions inside it, not to its entry
    /// address, so "what does this function call" is a range question rather than a point
    /// one. CSR keys are sorted, so this is a binary search and a walk.
    pub fn from_range(&self, start: Va, end: Va) -> impl Iterator<Item = (Va, Xref)> + '_ {
        let first = self.forward.keys.partition_point(|k| k.raw() < start.raw());
        self.forward
            .keys
            .iter()
            .enumerate()
            .skip(first)
            .take_while(move |(_, k)| k.raw() < end.raw())
            .flat_map(move |(i, key)| {
                let (lo, hi) = self.forward.slot_at(i).unwrap_or((0, 0));
                (lo..hi).filter_map(move |j| {
                    Some((
                        *key,
                        Xref {
                            addr: *self.forward.targets.get(j)?,
                            kind: *self.forward.kinds.get(j)?,
                        },
                    ))
                })
            })
    }

    /// Does anything point here? The test the listing runs for every visible line, so it
    /// has to be cheap.
    pub fn has_refs_to(&self, va: Va) -> bool {
        self.reverse.slot(va).is_some_and(|(s, e)| e > s)
    }

    /// The forward direction's arrays, for the on-disk snapshot (PLAN.md §7.3.3).
    pub fn forward_raw(&self) -> CsrView<'_> {
        self.forward.view()
    }

    /// The reverse direction's arrays.
    ///
    /// Stored alongside the forward one rather than derived from it: rebuilding a direction
    /// means sorting every edge again, which is the expensive half of building the index.
    pub fn reverse_raw(&self) -> CsrView<'_> {
        self.reverse.view()
    }

    /// Rebuild from stored arrays, or `None` when they are not a shape [`Csr::build`] could
    /// have produced. A snapshot that fails this is discarded rather than trusted, because
    /// every query here assumes sorted keys and monotonic offsets.
    pub fn from_raw(forward: CsrParts, reverse: CsrParts) -> Option<Self> {
        Some(Self {
            forward: forward.into_csr()?,
            reverse: reverse.into_csr()?,
        })
    }
}

/// One direction's arrays, borrowed. What the snapshot writer sees.
#[derive(Clone, Copy, Debug)]
pub struct CsrView<'a> {
    pub keys: &'a [Va],
    pub offsets: &'a [u32],
    pub targets: &'a [Va],
    pub kinds: &'a [RefKind],
}

/// One direction's arrays, owned. What the snapshot reader hands back.
#[derive(Clone, Debug, Default)]
pub struct CsrParts {
    pub keys: Vec<Va>,
    pub offsets: Vec<u32>,
    pub targets: Vec<Va>,
    pub kinds: Vec<RefKind>,
}

impl CsrParts {
    fn into_csr(self) -> Option<Csr> {
        if self.offsets.len() != self.keys.len().checked_add(1)?
            || self.kinds.len() != self.targets.len()
            || self.offsets.first() != Some(&0)
        {
            return None;
        }
        let end = u32::try_from(self.targets.len()).ok()?;
        if self.offsets.last() != Some(&end) {
            return None;
        }
        if !self.offsets.is_sorted() || !self.keys.is_sorted_by(|a, b| a.raw() < b.raw()) {
            return None;
        }
        Some(Csr {
            keys: self.keys,
            offsets: self.offsets,
            targets: self.targets,
            kinds: self.kinds,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn edge(from: u64, to: u64, kind: RefKind) -> Edge {
        Edge {
            from: Va(from),
            to: Va(to),
            kind,
        }
    }

    fn sample() -> XrefIndex {
        XrefIndex::build(&[
            edge(0x1000, 0x2000, RefKind::Call),
            edge(0x1010, 0x2000, RefKind::Call),
            edge(0x1020, 0x2000, RefKind::Jump),
            edge(0x1000, 0x3000, RefKind::Read),
            edge(0x2000, 0x3000, RefKind::Pointer),
        ])
    }

    #[test]
    fn queries_both_directions() {
        let x = sample();
        let to: Vec<Va> = x.to(Va(0x2000)).map(|r| r.addr).collect();
        assert_eq!(to, vec![Va(0x1000), Va(0x1010), Va(0x1020)]);

        let from: Vec<Va> = x.from(Va(0x1000)).map(|r| r.addr).collect();
        assert_eq!(from, vec![Va(0x2000), Va(0x3000)]);
    }

    #[test]
    fn counts_are_split_by_kind() {
        let x = sample();
        let c = x.counts_to(Va(0x2000));
        assert_eq!(c.calls, 2);
        assert_eq!(c.jumps, 1);
        assert_eq!(c.data, 0);
        assert_eq!(c.total(), 3);

        let d = x.counts_to(Va(0x3000));
        assert_eq!(d.data, 2, "read and pointer are both data references");
        assert_eq!(d.calls, 0);
    }

    #[test]
    fn addresses_with_no_references_answer_empty() {
        let x = sample();
        assert!(x.counts_to(Va(0x9999)).is_empty());
        assert_eq!(x.to(Va(0x9999)).count(), 0);
        assert!(!x.has_refs_to(Va(0x9999)));
        assert!(x.has_refs_to(Va(0x2000)));
    }

    #[test]
    fn duplicate_edges_are_collapsed() {
        // The same call discovered twice by two analysis passes must not double the count.
        let x = XrefIndex::build(&[
            edge(0x1000, 0x2000, RefKind::Call),
            edge(0x1000, 0x2000, RefKind::Call),
        ]);
        assert_eq!(x.counts_to(Va(0x2000)).calls, 1);
        assert_eq!(x.len(), 1);
    }

    #[test]
    fn distinct_kinds_between_the_same_pair_are_kept() {
        // An instruction can both call and read the same address in different passes; they
        // are different facts and both are worth showing.
        let x = XrefIndex::build(&[
            edge(0x1000, 0x2000, RefKind::Call),
            edge(0x1000, 0x2000, RefKind::Read),
        ]);
        assert_eq!(x.to(Va(0x2000)).count(), 2);
    }

    #[test]
    fn range_query_collects_a_functions_outgoing_references() {
        // The question "what does this function call" is about the whole body, not the
        // entry address, because the calls belong to the instructions inside it.
        let x = XrefIndex::build(&[
            edge(0x1000, 0x9000, RefKind::Call),
            edge(0x1010, 0x9100, RefKind::Call),
            edge(0x1020, 0x9200, RefKind::Read),
            edge(0x2000, 0x9300, RefKind::Call), // a different function
        ]);
        let out: Vec<u64> = x
            .from_range(Va(0x1000), Va(0x2000))
            .map(|(_, r)| r.addr.raw())
            .collect();
        assert_eq!(out, vec![0x9000, 0x9100, 0x9200]);

        let sources: Vec<u64> = x
            .from_range(Va(0x1000), Va(0x2000))
            .map(|(from, _)| from.raw())
            .collect();
        assert_eq!(sources, vec![0x1000, 0x1010, 0x1020]);
    }

    #[test]
    fn range_query_excludes_the_end_bound() {
        let x = XrefIndex::build(&[edge(0x1000, 0x9000, RefKind::Call)]);
        assert_eq!(x.from_range(Va(0x1000), Va(0x1000)).count(), 0);
        assert_eq!(x.from_range(Va(0x1001), Va(0x2000)).count(), 0);
        assert_eq!(x.from_range(Va(0x0), Va(0x1001)).count(), 1);
    }

    #[test]
    fn empty_index_is_harmless() {
        let x = XrefIndex::build(&[]);
        assert!(x.is_empty());
        assert_eq!(x.to(Va(0x1000)).count(), 0);
        assert!(x.counts_from(Va(0x1000)).is_empty());
    }

    #[test]
    fn edges_are_returned_in_address_order() {
        // Sorted output matters: the xref panel lists them, and a stable order means the
        // list does not reshuffle between runs.
        let x = XrefIndex::build(&[
            edge(0x3000, 0x1000, RefKind::Call),
            edge(0x1000, 0x1000, RefKind::Call),
            edge(0x2000, 0x1000, RefKind::Call),
        ]);
        let to: Vec<u64> = x.to(Va(0x1000)).map(|r| r.addr.raw()).collect();
        assert_eq!(to, vec![0x1000, 0x2000, 0x3000]);
    }
}
