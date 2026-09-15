//! Binary diffing: matching functions between two builds of the same program.
//!
//! The research question is "what changed" — between a patched and an unpatched binary,
//! between two malware samples, across a version bump. Addresses and auto-generated names
//! move on every recompile, so matching on them is useless; what survives is a function's
//! *shape*. redbg fingerprints each function by the sequence of instruction mnemonics in its
//! body, which is invariant under relocation and stable under the small operand changes a
//! rebuild introduces, then matches the two sets by fingerprint first and name second.
//!
//! This is deliberately a structural diff, not a semantic one: it will call two functions
//! "identical" when their mnemonic streams match even if an immediate differs, and it will
//! not see through heavy optimisation changes. It answers "which functions are new, gone, or
//! altered" well and cheaply, which is the triage question; a byte-exact or decompiler-level
//! diff is a heavier follow-up on the handful it flags.

use std::collections::HashMap;

use redbg_model::Va;
use serde::Serialize;

use crate::document::Document;

/// One function reduced to what a cross-build match can rely on.
#[derive(Clone, Debug, Serialize)]
pub struct FunctionFingerprint {
    pub va: String,
    pub name: String,
    pub size: u64,
    pub calls_out: u32,
    /// Named by a symbol, as opposed to an invented `sub_…`. A rename only means something
    /// between two real names.
    pub named: bool,
    /// Structural hash of the mnemonic sequence. Deliberately coarse — it ignores operands
    /// entirely — because that is what survives a rebuild and makes it the right key for
    /// *matching* a function to its counterpart.
    pub hash: u64,
    /// Finer hash: mnemonics plus operands, with addresses normalised away but immediates
    /// kept. Two matched functions whose content hashes differ have really changed, which is
    /// how a patch that only edits a constant is caught — the coarse hash cannot see it.
    pub content: u64,
    /// A `MinHash` sketch of the function's mnemonic 3-grams: the smallest few gram hashes,
    /// which estimate how much two functions overlap without storing either in full. This is
    /// what finds a counterpart whose body was reorganised — inlined into, unrolled, or
    /// reordered by the optimiser — where neither hash nor name matches.
    pub sketch: Vec<u64>,
}

/// Every function of one binary, fingerprinted, with the binary's identity.
#[derive(Clone, Debug, Serialize)]
pub struct BinaryFingerprint {
    pub path: String,
    pub identity: String,
    pub functions: Vec<FunctionFingerprint>,
}

/// Fingerprint every function in a document.
#[must_use]
pub fn fingerprint(doc: &mut Document) -> BinaryFingerprint {
    let path = doc.image().path().display().to_string();
    let identity = doc.identity();

    let functions: Vec<(Va, String, u64, u32, bool)> = doc
        .functions()
        .iter()
        .map(|f| {
            (
                f.va,
                f.name.clone(),
                f.size.unwrap_or(0),
                f.calls_out,
                f.is_named,
            )
        })
        .collect();

    let functions = functions
        .into_iter()
        .map(|(va, name, size, calls_out, named)| {
            let (hash, content, sketch) = hashes(doc, va, size);
            FunctionFingerprint {
                va: format!("{:#x}", va.raw()),
                hash,
                content,
                sketch,
                name,
                size,
                calls_out,
                named,
            }
        })
        .collect();

    BinaryFingerprint {
        path,
        identity,
        functions,
    }
}

/// Hash a function two ways: coarsely for matching, finely for change detection.
///
/// The coarse hash is the mnemonic sequence alone. It is invariant under relocation and under
/// the operand churn a rebuild produces, which is exactly what a cross-build *match* needs.
///
/// The fine hash adds the operands with addresses normalised out — any hex literal long
/// enough to be an address becomes a placeholder, while small immediates are kept. Without it
/// a patch that changes `x * 3` to `x * 5` reads as no change at all, because the mnemonics
/// are identical; with it the pair still matches but is correctly reported as changed.
fn hashes(doc: &mut Document, va: Va, size: u64) -> (u64, u64, Vec<u64>) {
    if size == 0 {
        return (0, 0, Vec::new());
    }
    // At most one instruction per byte, capped so a bogus size cannot ask for a million
    // decodes.
    let count = usize::try_from(size).unwrap_or(0).min(20_000);
    let Ok(insns) = doc.disassemble(va, count) else {
        return (0, 0, Vec::new());
    };
    let end = va.raw().saturating_add(size);
    let mut coarse = FNV_OFFSET;
    let mut fine = FNV_OFFSET;
    let mut mnemonics: Vec<&str> = Vec::new();
    for insn in insns.iter().take_while(|i| i.va.raw() < end) {
        coarse = fnv(coarse, insn.mnemonic.as_bytes());
        fine = fnv(fine, insn.mnemonic.as_bytes());
        fine = fnv(fine, normalise_operands(&insn.operands).as_bytes());
        mnemonics.push(&insn.mnemonic);
    }
    (coarse, fine, sketch_of(&mnemonics))
}

/// How many gram hashes a sketch keeps. Enough to estimate overlap, small enough that a
/// binary's worth of them costs nothing.
const SKETCH_SIZE: usize = 64;

/// The `MinHash` sketch of a mnemonic sequence: the smallest `SKETCH_SIZE` 3-gram hashes.
///
/// Keeping the *smallest* hashes rather than a random sample is what makes two sketches
/// comparable — the same gram hashes to the same value in both functions, so the overlap of
/// the sketches estimates the overlap of the full gram sets.
fn sketch_of(mnemonics: &[&str]) -> Vec<u64> {
    const GRAM: usize = 3;
    if mnemonics.len() < GRAM {
        return Vec::new();
    }
    let mut grams: Vec<u64> = mnemonics
        .windows(GRAM)
        .map(|w| {
            let mut h = FNV_OFFSET;
            for m in w {
                h = fnv(h, m.as_bytes());
            }
            h
        })
        .collect();
    grams.sort_unstable();
    grams.dedup();
    grams.truncate(SKETCH_SIZE);
    grams
}

/// Estimated Jaccard overlap of two sketches, 0.0 to 1.0.
fn similarity(a: &[u64], b: &[u64]) -> f32 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    // Both are sorted and deduped, so the intersection is one merge pass.
    let (mut i, mut j, mut shared) = (0usize, 0usize, 0usize);
    while let (Some(x), Some(y)) = (a.get(i), b.get(j)) {
        match x.cmp(y) {
            std::cmp::Ordering::Equal => {
                shared += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    let union = a.len() + b.len() - shared;
    if union == 0 {
        return 0.0;
    }
    // Both counts are sketch-sized (at most `SKETCH_SIZE`), so the cast is exact.
    let (shared, union) = (
        u16::try_from(shared).unwrap_or(u16::MAX),
        u16::try_from(union).unwrap_or(u16::MAX),
    );
    f32::from(shared) / f32::from(union)
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a over `bytes`, then a separator so `mov`+`add` cannot collide with `mova`+`dd`.
fn fnv(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= 0xff;
    hash.wrapping_mul(0x0000_0100_0000_01b3)
}

/// Replace address-sized hex literals with `@`, leaving smaller immediates alone.
///
/// Five hex digits is the dividing line: an address in a real image needs at least that many,
/// and a constant the programmer wrote almost never does. Normalising them is what lets the
/// fine hash survive relocation while still noticing that a multiplier changed.
fn normalise_operands(operands: &str) -> String {
    let mut out = String::with_capacity(operands.len());
    let mut rest = operands;
    while let Some(at) = rest.find("0x") {
        out.push_str(rest.get(..at).unwrap_or_default());
        let tail = rest.get(at + 2..).unwrap_or_default();
        let digits = tail.chars().take_while(char::is_ascii_hexdigit).count();
        if digits >= 5 {
            out.push('@');
        } else {
            out.push_str("0x");
            out.push_str(tail.get(..digits).unwrap_or_default());
        }
        rest = tail.get(digits..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// How a function in the old binary relates to one in the new.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchKind {
    /// Same shape, same name (or both unnamed).
    Identical,
    /// Same shape, different real name.
    Renamed,
    /// Matched by name, but the shape changed.
    Changed,
    /// Only in the new binary.
    Added,
    /// Only in the old binary.
    Removed,
}

/// One matched or unmatched function pair.
#[derive(Clone, Debug, Serialize)]
pub struct DiffEntry {
    pub kind: MatchKind,
    pub old: Option<FunctionFingerprint>,
    pub new: Option<FunctionFingerprint>,
    /// How alike the two bodies are, for a pair found by the similarity pass. Absent for a
    /// pair matched exactly or by name, where the match needs no qualification.
    pub similarity: Option<f32>,
}

/// The whole comparison.
#[derive(Clone, Debug, Serialize)]
pub struct DiffReport {
    pub old: BinaryInfo,
    pub new: BinaryInfo,
    pub identical: usize,
    pub renamed: Vec<DiffEntry>,
    pub changed: Vec<DiffEntry>,
    pub added: Vec<DiffEntry>,
    pub removed: Vec<DiffEntry>,
}

/// The identity of one side of a diff.
#[derive(Clone, Debug, Serialize)]
pub struct BinaryInfo {
    pub path: String,
    pub identity: String,
    pub functions: usize,
}

/// Diff two fingerprinted binaries.
///
/// Three passes, each removing what it matched so a later, looser pass cannot re-match it:
/// exact shape (the strong signal), then name (catches a function whose body was edited),
/// leaving the genuinely added and removed. Structural matching runs first because a renamed
/// function with an unchanged body should read as a rename, not as one removal and one add.
#[must_use]
pub fn diff(old: &BinaryFingerprint, new: &BinaryFingerprint) -> DiffReport {
    let mut report = DiffReport {
        old: BinaryInfo {
            path: old.path.clone(),
            identity: old.identity.clone(),
            functions: old.functions.len(),
        },
        new: BinaryInfo {
            path: new.path.clone(),
            identity: new.identity.clone(),
            functions: new.functions.len(),
        },
        identical: 0,
        renamed: Vec::new(),
        changed: Vec::new(),
        added: Vec::new(),
        removed: Vec::new(),
    };

    let mut old_used = vec![false; old.functions.len()];
    let mut new_used = vec![false; new.functions.len()];

    // Pass 1: by structural hash. A zero hash is "no body" and must not match by shape, or
    // every extentless stub in one binary pairs with every one in the other.
    let mut by_hash: HashMap<u64, Vec<usize>> = HashMap::new();
    for (j, f) in new.functions.iter().enumerate() {
        if f.hash != 0 {
            by_hash.entry(f.hash).or_default().push(j);
        }
    }
    for (i, of) in old.functions.iter().enumerate() {
        if of.hash == 0 {
            continue;
        }
        let Some(candidates) = by_hash.get_mut(&of.hash) else {
            continue;
        };
        // Many functions can share a shape — Swift accessors and thunks are structurally
        // identical by the dozen — so among the candidates prefer the one with the same
        // name. Without this a binary diffed against itself reports every collision as a
        // rename, pairing each accessor with an arbitrary sibling.
        let named_match = candidates.iter().position(|&j| {
            is_free(&new_used, j) && new.functions.get(j).is_some_and(|f| f.name == of.name)
        });
        let pick = named_match.or_else(|| candidates.iter().position(|&j| is_free(&new_used, j)));
        let Some(pos) = pick else {
            continue;
        };
        let j = candidates.swap_remove(pos);
        let Some(nf) = new.functions.get(j) else {
            continue;
        };
        mark(&mut old_used, i);
        mark(&mut new_used, j);
        // The shapes match, so this is the same function; whether it *changed* is the finer
        // hash's question. A constant edited in place matches here and differs there.
        if of.content != nf.content {
            report.changed.push(DiffEntry {
                kind: MatchKind::Changed,
                old: Some(of.clone()),
                new: Some(nf.clone()),
                similarity: None,
            });
        } else if of.named && nf.named && of.name != nf.name {
            // A rename only counts between two real names; `sub_1000` → `sub_2000` is the
            // same nameless function at a new address, not a rename worth reporting.
            report.renamed.push(DiffEntry {
                kind: MatchKind::Renamed,
                old: Some(of.clone()),
                new: Some(nf.clone()),
                similarity: None,
            });
        } else {
            report.identical += 1;
        }
    }

    match_by_name(old, new, &mut old_used, &mut new_used, &mut report);
    match_by_similarity(old, new, &mut old_used, &mut new_used, &mut report);
    collect_unmatched(old, new, &old_used, &new_used, &mut report);
    report
}

/// How alike two functions must be before the similarity pass will call them a pair.
///
/// Set where a reorganised function still reads as itself but two unrelated ones do not. Too
/// low and every small function pairs with every other; too high and the pass never fires on
/// the optimiser changes it exists to catch.
const SIMILARITY_THRESHOLD: f32 = 0.45;

/// Pass 3: pair what is left by how much of their instruction shape they share.
///
/// This is the pass that survives inlining and optimisation, where neither the exact shape nor
/// the name matches but the body is recognisably the same code. Candidates are found through
/// an inverted index on gram hashes, so a binary with thousands of unmatched functions does
/// not become a quadratic comparison; the best pair is taken first, so a strong match is never
/// stolen by a weaker one that happened to be considered earlier.
fn match_by_similarity(
    old: &BinaryFingerprint,
    new: &BinaryFingerprint,
    old_used: &mut [bool],
    new_used: &mut [bool],
    report: &mut DiffReport,
) {
    let mut by_gram: HashMap<u64, Vec<usize>> = HashMap::new();
    for (j, f) in new.functions.iter().enumerate() {
        if is_free(new_used, j) {
            for gram in &f.sketch {
                by_gram.entry(*gram).or_default().push(j);
            }
        }
    }
    if by_gram.is_empty() {
        return;
    }

    // Score every plausible pair once, then take them best-first.
    let mut scored: Vec<(f32, usize, usize)> = Vec::new();
    for (i, of) in old.functions.iter().enumerate() {
        if !is_free(old_used, i) || of.sketch.is_empty() {
            continue;
        }
        let mut seen: std::collections::HashSet<usize> = std::collections::HashSet::new();
        for gram in &of.sketch {
            for &j in by_gram.get(gram).map(Vec::as_slice).unwrap_or_default() {
                if !seen.insert(j) {
                    continue;
                }
                let Some(nf) = new.functions.get(j) else {
                    continue;
                };
                let score = similarity(&of.sketch, &nf.sketch);
                if score >= SIMILARITY_THRESHOLD {
                    scored.push((score, i, j));
                }
            }
        }
    }
    scored.sort_by(|a, b| b.0.total_cmp(&a.0));

    for (score, i, j) in scored {
        if !is_free(old_used, i) || !is_free(new_used, j) {
            continue;
        }
        let (Some(of), Some(nf)) = (old.functions.get(i), new.functions.get(j)) else {
            continue;
        };
        mark(old_used, i);
        mark(new_used, j);
        report.changed.push(DiffEntry {
            kind: MatchKind::Changed,
            old: Some(of.clone()),
            new: Some(nf.clone()),
            similarity: Some(score),
        });
    }
}

/// True when position `j` of a used-map is present and not yet matched.
fn is_free(used: &[bool], j: usize) -> bool {
    matches!(used.get(j), Some(false))
}

fn mark(used: &mut [bool], j: usize) {
    if let Some(slot) = used.get_mut(j) {
        *slot = true;
    }
}

/// Pass 2: pair what shape did not match by name. Same name, different shape, is a function
/// whose body was edited — the interesting case.
fn match_by_name(
    old: &BinaryFingerprint,
    new: &BinaryFingerprint,
    old_used: &mut [bool],
    new_used: &mut [bool],
    report: &mut DiffReport,
) {
    let mut new_by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (j, f) in new.functions.iter().enumerate() {
        if is_free(new_used, j) && f.named {
            new_by_name.entry(f.name.as_str()).or_default().push(j);
        }
    }
    for (i, of) in old.functions.iter().enumerate() {
        if !is_free(old_used, i) || !of.named {
            continue;
        }
        let Some(candidates) = new_by_name.get_mut(of.name.as_str()) else {
            continue;
        };
        let Some(pos) = candidates.iter().position(|&j| is_free(new_used, j)) else {
            continue;
        };
        let j = candidates.swap_remove(pos);
        let Some(nf) = new.functions.get(j) else {
            continue;
        };
        mark(old_used, i);
        mark(new_used, j);
        report.changed.push(DiffEntry {
            kind: MatchKind::Changed,
            old: Some(of.clone()),
            new: Some(nf.clone()),
            similarity: None,
        });
    }
}

/// Whatever neither pass matched belongs to one binary only.
fn collect_unmatched(
    old: &BinaryFingerprint,
    new: &BinaryFingerprint,
    old_used: &[bool],
    new_used: &[bool],
    report: &mut DiffReport,
) {
    for (i, of) in old.functions.iter().enumerate() {
        if is_free(old_used, i) {
            report.removed.push(DiffEntry {
                kind: MatchKind::Removed,
                old: Some(of.clone()),
                new: None,
                similarity: None,
            });
        }
    }
    for (j, nf) in new.functions.iter().enumerate() {
        if is_free(new_used, j) {
            report.added.push(DiffEntry {
                kind: MatchKind::Added,
                old: None,
                new: Some(nf.clone()),
                similarity: None,
            });
        }
    }
}

/// One line of a unified-ish diff between two decompilations.
#[derive(Clone, Debug, Serialize)]
pub struct DiffLine {
    /// `" "` context, `"-"` only in the old, `"+"` only in the new.
    pub tag: char,
    pub text: String,
}

/// Line-diff two blocks of pseudocode.
///
/// A longest-common-subsequence diff over whole lines — the same shape `diff` produces, and
/// enough to see what changed in a function the structural pass flagged. Bounded because the
/// table is quadratic and a decompiled function can be thousands of lines; past the bound the
/// two are reported as wholly replaced rather than stalling the command.
#[must_use]
pub fn diff_lines(old: &str, new: &str) -> Vec<DiffLine> {
    const MAX: usize = 2000;
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    if a.len() > MAX || b.len() > MAX {
        return a
            .iter()
            .map(|l| DiffLine {
                tag: '-',
                text: (*l).to_string(),
            })
            .chain(b.iter().map(|l| DiffLine {
                tag: '+',
                text: (*l).to_string(),
            }))
            .collect();
    }

    // lcs[i][j] = length of the longest common subsequence of a[i..] and b[j..].
    let mut lcs = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            let same = a.get(i) == b.get(j);
            let next = if same {
                lcs.get(i + 1)
                    .and_then(|r| r.get(j + 1))
                    .copied()
                    .unwrap_or(0)
                    + 1
            } else {
                let down = lcs.get(i + 1).and_then(|r| r.get(j)).copied().unwrap_or(0);
                let right = lcs.get(i).and_then(|r| r.get(j + 1)).copied().unwrap_or(0);
                down.max(right)
            };
            if let Some(cell) = lcs.get_mut(i).and_then(|r| r.get_mut(j)) {
                *cell = next;
            }
        }
    }

    let mut out = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        if a.get(i) == b.get(j) {
            out.push(DiffLine {
                tag: ' ',
                text: a.get(i).copied().unwrap_or_default().to_string(),
            });
            i += 1;
            j += 1;
        } else {
            let down = lcs.get(i + 1).and_then(|r| r.get(j)).copied().unwrap_or(0);
            let right = lcs.get(i).and_then(|r| r.get(j + 1)).copied().unwrap_or(0);
            if down >= right {
                out.push(DiffLine {
                    tag: '-',
                    text: a.get(i).copied().unwrap_or_default().to_string(),
                });
                i += 1;
            } else {
                out.push(DiffLine {
                    tag: '+',
                    text: b.get(j).copied().unwrap_or_default().to_string(),
                });
                j += 1;
            }
        }
    }
    for line in a.get(i..).unwrap_or_default() {
        out.push(DiffLine {
            tag: '-',
            text: (*line).to_string(),
        });
    }
    for line in b.get(j..).unwrap_or_default() {
        out.push(DiffLine {
            tag: '+',
            text: (*line).to_string(),
        });
    }
    out
}

/// Drop unchanged runs longer than `context` lines, the way a unified diff does.
#[must_use]
pub fn condense(lines: &[DiffLine], context: usize) -> Vec<DiffLine> {
    let changed: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.tag != ' ')
        .map(|(i, _)| i)
        .collect();
    if changed.is_empty() {
        return Vec::new();
    }
    let keep: std::collections::BTreeSet<usize> = changed
        .iter()
        .flat_map(|&i| i.saturating_sub(context)..=(i + context))
        .filter(|i| *i < lines.len())
        .collect();
    let mut out = Vec::new();
    let mut last: Option<usize> = None;
    for i in keep {
        // Mark every run of dropped lines, including one before the first kept line, so the
        // output never reads as though it were the whole function.
        let gap = last.map_or(i > 0, |l| i > l + 1);
        if gap {
            out.push(DiffLine {
                tag: '~',
                text: "…".to_string(),
            });
        }
        if let Some(line) = lines.get(i) {
            out.push(line.clone());
        }
        last = Some(i);
    }
    if last.is_some_and(|l| l + 1 < lines.len()) {
        out.push(DiffLine {
            tag: '~',
            text: "…".to_string(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn fp(va: &str, name: &str, hash: u64, named: bool) -> FunctionFingerprint {
        FunctionFingerprint {
            va: va.to_string(),
            name: name.to_string(),
            size: 16,
            calls_out: 0,
            named,
            hash,
            content: hash,
            sketch: Vec::new(),
        }
    }

    /// A fingerprint with a gram sketch, for the similarity pass.
    fn fp_sketch(va: &str, name: &str, grams: &[u64]) -> FunctionFingerprint {
        FunctionFingerprint {
            sketch: grams.to_vec(),
            ..fp(va, name, 0, false)
        }
    }

    /// Same shape, different detail — a constant edited in place.
    fn fp_edited(va: &str, name: &str, hash: u64, content: u64) -> FunctionFingerprint {
        FunctionFingerprint {
            content,
            ..fp(va, name, hash, true)
        }
    }

    fn binary(path: &str, funcs: Vec<FunctionFingerprint>) -> BinaryFingerprint {
        BinaryFingerprint {
            path: path.to_string(),
            identity: format!("hash-of-{path}"),
            functions: funcs,
        }
    }

    #[test]
    fn a_reorganised_function_is_matched_by_similarity_not_lost() {
        // Neither hash nor name matches, but most of the instruction shape is shared — the
        // signature of a function the optimiser rearranged.
        let a = binary(
            "old",
            vec![fp_sketch("0x1000", "sub_1000", &[1, 2, 3, 4, 5, 6, 7, 8])],
        );
        let b = binary(
            "new",
            vec![fp_sketch("0x2000", "sub_2000", &[1, 2, 3, 4, 5, 6, 9, 10])],
        );
        let d = diff(&a, &b);
        assert_eq!(d.changed.len(), 1, "matched by similarity");
        assert!(d.added.is_empty() && d.removed.is_empty());
        assert!(d.changed[0].similarity.is_some_and(|s| s > 0.45));
    }

    #[test]
    fn unrelated_functions_are_not_forced_together_by_similarity() {
        let a = binary("old", vec![fp_sketch("0x1000", "a", &[1, 2, 3, 4])]);
        let b = binary("new", vec![fp_sketch("0x2000", "b", &[90, 91, 92, 93])]);
        let d = diff(&a, &b);
        assert!(d.changed.is_empty(), "nothing in common, so no pair");
        assert_eq!(d.added.len(), 1);
        assert_eq!(d.removed.len(), 1);
    }

    #[test]
    fn the_best_similarity_pair_wins_over_a_weaker_one() {
        let a = binary(
            "old",
            vec![fp_sketch("0x1000", "target", &[1, 2, 3, 4, 5, 6])],
        );
        let b = binary(
            "new",
            vec![
                // A weak candidate first in order, and the real counterpart second.
                fp_sketch("0x2000", "weak", &[1, 2, 3, 70, 80, 90]),
                fp_sketch("0x3000", "strong", &[1, 2, 3, 4, 5, 99]),
            ],
        );
        let d = diff(&a, &b);
        assert_eq!(d.changed.len(), 1);
        assert_eq!(
            d.changed[0].new.as_ref().map(|f| f.name.as_str()),
            Some("strong"),
            "the stronger match takes the pairing"
        );
    }

    #[test]
    fn a_constant_edited_in_place_is_a_change_not_an_identical_match() {
        // The mnemonics are the same, so the coarse hash matches and the two are paired —
        // but the content hash differs, which is what a patch analyst is looking for.
        let a = binary("old", vec![fp_edited("0x1000", "check", 42, 1)]);
        let b = binary("new", vec![fp_edited("0x1000", "check", 42, 2)]);
        let d = diff(&a, &b);
        assert_eq!(d.changed.len(), 1);
        assert_eq!(d.identical, 0);
        assert!(d.added.is_empty() && d.removed.is_empty());
    }

    #[test]
    fn addresses_are_normalised_out_of_the_content_hash_but_immediates_are_not() {
        // A relocated call must not read as a change; a changed multiplier must.
        assert_eq!(
            normalise_operands("call 0x100004f20"),
            normalise_operands("call 0x100005a80")
        );
        assert_ne!(
            normalise_operands("imul eax, eax, 3"),
            normalise_operands("imul eax, eax, 5")
        );
        assert_eq!(
            normalise_operands("eax, dword ptr [rbp - 8]"),
            "eax, dword ptr [rbp - 8]"
        );
    }

    #[test]
    fn a_line_diff_marks_only_what_changed() {
        let old = "int f(void)\n{\n  return 1;\n}";
        let new = "int f(void)\n{\n  return 2;\n}";
        let lines = diff_lines(old, new);
        let removed: Vec<&str> = lines
            .iter()
            .filter(|l| l.tag == '-')
            .map(|l| l.text.as_str())
            .collect();
        let added: Vec<&str> = lines
            .iter()
            .filter(|l| l.tag == '+')
            .map(|l| l.text.as_str())
            .collect();
        assert_eq!(removed, vec!["  return 1;"]);
        assert_eq!(added, vec!["  return 2;"]);
        assert_eq!(lines.iter().filter(|l| l.tag == ' ').count(), 3);
    }

    #[test]
    fn identical_code_produces_no_condensed_output() {
        let same = "a\nb\nc";
        let lines = diff_lines(same, same);
        assert!(lines.iter().all(|l| l.tag == ' '));
        assert!(condense(&lines, 2).is_empty(), "nothing to show");
    }

    #[test]
    fn condensing_keeps_context_and_elides_the_rest() {
        let mut old = String::new();
        for i in 0..40 {
            use std::fmt::Write as _;
            let _ = writeln!(old, "line {i}");
        }
        let new = old.replace("line 20", "line twenty");
        let lines = diff_lines(&old, &new);
        let shown = condense(&lines, 2);
        assert!(shown.len() < lines.len(), "long unchanged runs are dropped");
        assert!(shown.iter().any(|l| l.text.contains("twenty")));
        assert!(shown.iter().any(|l| l.tag == '~'), "elision is marked");
    }

    #[test]
    fn identical_shapes_match_even_when_relocated() {
        let a = binary("old", vec![fp("0x1000", "sub_1000", 42, false)]);
        let b = binary("new", vec![fp("0x2000", "sub_2000", 42, false)]);
        let d = diff(&a, &b);
        assert_eq!(
            d.identical, 1,
            "same shape, different address, is not a change"
        );
        assert!(d.added.is_empty() && d.removed.is_empty() && d.changed.is_empty());
    }

    #[test]
    fn a_renamed_body_that_is_unchanged_reads_as_a_rename() {
        let a = binary("old", vec![fp("0x1000", "check_license", 42, true)]);
        let b = binary("new", vec![fp("0x1000", "validate", 42, true)]);
        let d = diff(&a, &b);
        assert_eq!(d.renamed.len(), 1);
        assert_eq!(d.identical, 0);
    }

    #[test]
    fn an_edited_body_under_the_same_name_is_a_change_not_add_plus_remove() {
        let a = binary("old", vec![fp("0x1000", "parse", 42, true)]);
        let b = binary("new", vec![fp("0x1000", "parse", 99, true)]);
        let d = diff(&a, &b);
        assert_eq!(d.changed.len(), 1, "same name, new shape");
        assert!(d.added.is_empty() && d.removed.is_empty());
    }

    #[test]
    fn genuinely_new_and_gone_functions_are_reported() {
        let a = binary("old", vec![fp("0x1000", "gone", 42, true)]);
        let b = binary("new", vec![fp("0x2000", "fresh", 99, true)]);
        let d = diff(&a, &b);
        assert_eq!(d.removed.len(), 1);
        assert_eq!(d.added.len(), 1);
    }

    #[test]
    fn bodiless_stubs_do_not_all_collapse_together() {
        // Two extentless functions per side must not cross-match on their shared zero hash.
        let a = binary(
            "old",
            vec![fp("0x10", "a", 0, false), fp("0x20", "b", 0, false)],
        );
        let b = binary(
            "new",
            vec![fp("0x30", "c", 0, false), fp("0x40", "d", 0, false)],
        );
        let d = diff(&a, &b);
        assert_eq!(d.identical, 0, "no shape means no shape match");
        assert_eq!(d.added.len(), 2);
        assert_eq!(d.removed.len(), 2);
    }
}
