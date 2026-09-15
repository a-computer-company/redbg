//! One query syntax, several very different searches behind it.
//!
//! "Search" in a reverse-engineering tool spans data shapes with nothing in common: symbol
//! names, extracted strings, raw bytes, and disassembly that does not exist as text until
//! something renders it. PLAN.md §9.6 is the design; this is the part of it that is built.
//!
//! Two rules from that design are load-bearing here. **Regex is opt-in via a prefix**,
//! never inferred from whether the input happens to look like a pattern — guessing turns a
//! literal search for `main(int)` into a parse error. And a scope that is not implemented
//! **says so** (Law 9) rather than quietly searching something else, which would be the
//! worst kind of wrong answer: a plausible one.

use redbg_model::{ErrorCode, RedbgError, Result, Va};

/// Which body of data a query is against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Whatever the caller is showing — the listing, or one panel tab.
    Here,
    /// Symbol and function names.
    Symbols,
    /// Extracted strings.
    Strings,
    /// Raw bytes of the mapped image.
    Bytes,
    /// Instruction mnemonics.
    Insn,
    /// Immediate operand values, compared numerically.
    Imm,
    /// Instructions that read or write a register.
    Reg,
    /// Decompiled C, from whatever is already cached.
    Pseudo,
    /// Call sites of a target.
    Call,
}

impl Scope {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Here => "",
            Self::Symbols => "sym:",
            Self::Strings => "str:",
            Self::Bytes => "bytes:",
            Self::Insn => "insn:",
            Self::Imm => "imm:",
            Self::Reg => "reg:",
            Self::Pseudo => "pseudo:",
            Self::Call => "call:",
        }
    }
}

/// How a candidate is tested.
#[derive(Clone, Debug)]
pub enum Matcher {
    /// Case-insensitive substring. Held lower-cased so the test does not re-fold it.
    Substring(String),
    Regex(Box<regex::Regex>),
    /// A byte pattern; `None` is a wildcard byte.
    Bytes(Vec<Option<u8>>),
    /// Characters in order but not adjacent: `gtsz` finds `get_size`.
    ///
    /// Written here rather than pulled in from a crate because every good fuzzy matcher on
    /// crates.io is copyleft, and `deny.toml` allows permissive licences only. The scoring
    /// below is the part that matters — a matcher that finds everything and ranks nothing is
    /// no better than a substring search.
    Fuzzy(String),
    /// An immediate value, compared numerically rather than as text, so `0x10`, `16` and
    /// `#16` are the same query.
    Number(i128),
}

impl Matcher {
    /// Does this text match?
    ///
    /// A byte pattern never matches text: asking it to would mean deciding on the user's
    /// behalf whether `de ad` meant those two bytes or those five characters.
    #[must_use]
    pub fn matches(&self, text: &str) -> bool {
        match self {
            Self::Substring(needle) => contains_folded(text, needle),
            Self::Regex(re) => re.is_match(text),
            Self::Fuzzy(needle) => fuzzy_score(needle, text).is_some(),
            Self::Number(want) => numbers_in(text).contains(want),
            Self::Bytes(_) => false,
        }
    }

    /// How well this matched, higher being better. `None` when it did not match.
    ///
    /// Only fuzzy queries rank; everything else either matched or did not, and inventing an
    /// order for them would shuffle results for no reason the user could predict.
    #[must_use]
    pub fn score(&self, text: &str) -> Option<i32> {
        match self {
            Self::Fuzzy(needle) => fuzzy_score(needle, text),
            other => other.matches(text).then_some(0),
        }
    }
}

/// Case-insensitive `contains`, without folding the haystack into a new string to do it.
///
/// The needle arrives already folded. Where both sides are ASCII — which is nearly every
/// row, symbol and string a query is ever tested against — the comparison folds a byte at a
/// time and allocates nothing, which is what lets a filter run over a Go binary's whole
/// string table per keystroke. Anything else falls back to the Unicode fold, where a
/// character's lower case can be more than one character and a byte-wise walk would be
/// wrong.
fn contains_folded(text: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if !text.is_ascii() || !needle.is_ascii() {
        return text.to_lowercase().contains(needle);
    }
    let (text, needle) = (text.as_bytes(), needle.as_bytes());
    text.len() >= needle.len()
        && text
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Score `text` against a fuzzy `needle`, or `None` if the characters are not all there in
/// order.
///
/// The scoring is the usual one for this kind of matcher, and each part of it earns its
/// place: a match at the start of the text or just after a separator is what the user was
/// most likely aiming at, consecutive matches beat scattered ones, and a long text with the
/// same characters in it is a worse answer than a short one. Without those, `mem` ranks a
/// hundred `__cxx_managed_epilogue_memoisation` symbols above `memcpy`.
#[must_use]
pub fn fuzzy_score(needle: &str, text: &str) -> Option<i32> {
    if needle.is_empty() {
        return Some(0);
    }
    let hay: Vec<char> = text.chars().flat_map(char::to_lowercase).collect();
    let mut score = 0i32;
    let mut at = 0usize;
    let mut last: Option<usize> = None;

    for want in needle.chars().flat_map(char::to_lowercase) {
        let found = hay.iter().skip(at).position(|c| *c == want)? + at;
        let boundary = found == 0
            || hay
                .get(found.wrapping_sub(1))
                .is_some_and(|c| matches!(*c, '_' | '.' | ':' | '$' | '-' | ' '));
        score += if last == Some(found.wrapping_sub(1)) {
            8
        } else if boundary {
            6
        } else {
            1
        };
        last = Some(found);
        at = found + 1;
    }
    // Prefer the tighter of two texts that both contain the query.
    Some(score - i32::try_from(hay.len() / 4).unwrap_or(0))
}

/// Every integer literal in a line of operands, in whatever base it was written.
///
/// Scanned rather than split on separators, because the two things that must not be lost are
/// exactly the ones a naive split destroys: the `-` in `[sp, #-8]` belongs to the number, and
/// the `15` in `r15` does not exist. A run therefore has to begin where no identifier could
/// be continuing, and carries any minus sign immediately before it.
fn numbers_in(text: &str) -> Vec<i128> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(c) = bytes.get(i).copied() else {
            break;
        };
        let starts_here = c.is_ascii_digit()
            && i.checked_sub(1)
                .and_then(|p| bytes.get(p))
                .is_none_or(|p| !p.is_ascii_alphanumeric() && *p != b'_');
        if !starts_here {
            i += 1;
            continue;
        }
        let mut j = i;
        while bytes
            .get(j)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'x' || *b == b'X')
        {
            j += 1;
        }
        // Walk back over `#` and spaces to find a sign the disassembler put in front.
        let mut k = i;
        while let Some(p) = k.checked_sub(1)
            && bytes.get(p).is_some_and(|b| *b == b'#' || *b == b' ')
        {
            k = p;
        }
        let negative = k
            .checked_sub(1)
            .and_then(|p| bytes.get(p))
            .is_some_and(|b| *b == b'-');
        if let Some(v) = text.get(i..j).and_then(parse_literal) {
            out.push(if negative { -v } else { v });
        }
        i = j.max(i + 1);
    }
    out
}

/// One operand token as a number: `0x1f`, `31`, `-8`. Registers and mnemonics are not.
fn parse_literal(token: &str) -> Option<i128> {
    let token = token.trim().trim_start_matches('#');
    let (token, sign) = token.strip_prefix('-').map_or((token, 1i128), |t| (t, -1));
    if let Some(hex) = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    {
        return i128::from_str_radix(hex, 16).ok().map(|v| v * sign);
    }
    // Bare decimal only. `x0` and `rax` are registers, and reading `0` out of them would
    // make `imm:0` match most of the binary.
    token
        .chars()
        .all(|c| c.is_ascii_digit())
        .then(|| token.parse::<i128>().ok())
        .flatten()
        .map(|v| v * sign)
}

/// A parsed query: what to look for, and where.
#[derive(Clone, Debug)]
pub struct Query {
    pub scope: Scope,
    pub matcher: Matcher,
    /// The query with its scope prefix removed, exactly as typed. `call:` resolves a name
    /// against the symbol table, which is case-sensitive, so the folded form the substring
    /// matcher holds will not do.
    pub text: String,
    /// What the user typed, for reporting.
    pub raw: String,
}

/// Scopes the syntax defines but redbg does not implement yet. Named here so the error can
/// say what is missing rather than "bad query".
const PLANNED: [(&str, &str); 1] = [("xref:", "use `call:` for call sites")];

impl Query {
    /// Parse the query syntax: an optional scope prefix, then an optional `re:` for regex.
    ///
    /// `sym:re:^_acl` is a regex over symbol names; `sym:acl` is a substring of them;
    /// `re:^sub_` is a regex over whatever the caller is showing.
    pub fn parse(text: &str) -> Result<Self> {
        let raw = text.trim();
        if raw.is_empty() {
            return Err(RedbgError::new(
                ErrorCode::InvalidArgument,
                "nothing to search for",
            ));
        }
        for (prefix, why) in PLANNED {
            if let Some(rest) = raw.strip_prefix(prefix) {
                return Err(RedbgError::new(
                    ErrorCode::Unsupported,
                    format!("{prefix}{rest}: {why}"),
                )
                .with_hint(
                    "supported: sym: str: bytes: insn: imm: reg: pseudo: call:, then re: or fuzzy:",
                ));
            }
        }

        let scopes = [
            Scope::Symbols,
            Scope::Strings,
            Scope::Bytes,
            Scope::Insn,
            Scope::Imm,
            Scope::Reg,
            Scope::Pseudo,
            Scope::Call,
        ];
        let (scope, rest) = scopes
            .iter()
            .find_map(|s| raw.strip_prefix(s.prefix()).map(|r| (*s, r)))
            .unwrap_or((Scope::Here, raw));
        let rest = rest.trim();
        if rest.is_empty() {
            return Err(RedbgError::new(
                ErrorCode::InvalidArgument,
                format!("{} needs something to look for", scope.prefix()),
            ));
        }

        // A byte scope is always a byte pattern; everywhere else `re:` selects regex and
        // anything else is a literal.
        let matcher = if scope == Scope::Bytes {
            Matcher::Bytes(parse_bytes(rest)?)
        } else if scope == Scope::Imm {
            Matcher::Number(parse_literal(rest).ok_or_else(|| {
                RedbgError::new(
                    ErrorCode::InvalidArgument,
                    format!("{rest:?} is not a number"),
                )
                .with_hint("imm: takes a value: `imm:0x1000`, `imm:42`, `imm:-8`")
            })?)
        } else if let Some(pattern) = rest.strip_prefix("fuzzy:") {
            Matcher::Fuzzy(pattern.trim().to_string())
        } else if let Some(pattern) = rest.strip_prefix("re:") {
            let re = regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                // A pathological pattern must not wedge the interface. The limit is
                // generous for anything a person types and fatal for anything that would
                // compile to a multi-megabyte automaton.
                .size_limit(1 << 22)
                .build()
                .map_err(|e| {
                    RedbgError::new(ErrorCode::InvalidArgument, format!("bad pattern: {e}"))
                        .with_hint("Rust regex syntax")
                })?;
            Matcher::Regex(Box::new(re))
        } else {
            Matcher::Substring(rest.to_lowercase())
        };

        Ok(Self {
            scope,
            matcher,
            text: rest.to_string(),
            raw: raw.to_string(),
        })
    }

    /// Test one line of a list — what the panel filter uses.
    #[must_use]
    pub fn matches(&self, text: &str) -> bool {
        self.matcher.matches(text)
    }
}

/// `de ad ?? ef`, `deadbeef`, `de,ad`. `??` or `?` is a wildcard byte.
fn parse_bytes(text: &str) -> Result<Vec<Option<u8>>> {
    let bad = |what: &str| {
        RedbgError::new(
            ErrorCode::InvalidArgument,
            format!("bad byte pattern: {what}"),
        )
        .with_hint("hex bytes, `??` for any byte: `de ad ?? ef`")
    };
    // Whitespace and commas are separators; without any, the run is read two digits at a
    // time, so `deadbeef` and `de ad be ef` mean the same thing.
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .collect();
    if !cleaned.len().is_multiple_of(2) {
        return Err(bad("an odd number of hex digits"));
    }
    let digits: Vec<char> = cleaned.chars().collect();
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.as_chunks::<2>().0 {
        let (hi, lo) = (pair.first().copied(), pair.get(1).copied());
        let (Some(hi), Some(lo)) = (hi, lo) else {
            return Err(bad("truncated"));
        };
        if hi == '?' && lo == '?' {
            out.push(None);
            continue;
        }
        let byte = hi
            .to_digit(16)
            .zip(lo.to_digit(16))
            .map(|(h, l)| u8::try_from(h * 16 + l).unwrap_or(0));
        match byte {
            Some(b) => out.push(Some(b)),
            None => return Err(bad(&format!("`{hi}{lo}` is not a hex byte"))),
        }
    }
    if out.is_empty() {
        return Err(bad("empty"));
    }
    Ok(out)
}

/// One thing found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub va: Va,
    /// What matched, ready to show in a list.
    pub text: String,
}

/// What a search produced, and whether it saw everything.
#[derive(Clone, Debug, Default)]
pub struct SearchResults {
    pub hits: Vec<Hit>,
    /// The scan stopped on its budget rather than at the end of the data. Reported rather
    /// than hidden: "no more matches" and "I stopped looking" are different answers.
    pub truncated: bool,
    /// The user stopped it. A third answer again, and the only one that is nobody's fault.
    pub cancelled: bool,
}

/// Find every position where `pattern` occurs in `haystack`.
///
/// Literal patterns go straight to `memmem`. A pattern with wildcards is prefiltered on its
/// longest literal run and then verified, which keeps the SIMD scan doing the work even
/// when the pattern cannot be handed to it whole.
pub(crate) fn find_bytes(
    haystack: &[u8],
    pattern: &[Option<u8>],
    out: &mut Vec<usize>,
    cap: usize,
) {
    let Some((anchor_at, anchor)) = longest_literal_run(pattern) else {
        return;
    };
    let finder = memchr::memmem::Finder::new(&anchor);
    for found in finder.find_iter(haystack) {
        let Some(start) = found.checked_sub(anchor_at) else {
            continue;
        };
        let Some(window) = haystack.get(start..start.saturating_add(pattern.len())) else {
            continue;
        };
        let matched = pattern
            .iter()
            .zip(window)
            .all(|(want, have)| want.is_none_or(|w| w == *have));
        if matched {
            out.push(start);
            if out.len() >= cap {
                return;
            }
        }
    }
}

/// The longest run of non-wildcard bytes, and where it starts.
fn longest_literal_run(pattern: &[Option<u8>]) -> Option<(usize, Vec<u8>)> {
    let mut best: Option<(usize, usize)> = None;
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for (i, byte) in pattern.iter().enumerate() {
        if byte.is_some() {
            if run_len == 0 {
                run_start = i;
            }
            run_len += 1;
            if best.is_none_or(|(_, len)| run_len > len) {
                best = Some((run_start, run_len));
            }
        } else {
            run_len = 0;
        }
    }
    let (at, len) = best?;
    let run = pattern
        .get(at..at.saturating_add(len))?
        .iter()
        .filter_map(|b| *b)
        .collect();
    Some((at, run))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    #[test]
    fn regex_is_opt_in_never_guessed() {
        // `main(int)` is a literal a person might well type. Inferring regex from the
        // parentheses would turn it into a pattern error instead of a search.
        let q = Query::parse("main(int)").unwrap();
        assert!(matches!(q.matcher, Matcher::Substring(_)));
        assert!(q.matches("int main(int) { }"));

        let q = Query::parse("re:^sub_[0-9a-f]+$").unwrap();
        assert!(matches!(q.matcher, Matcher::Regex(_)));
        assert!(q.matches("sub_100000960"));
        assert!(!q.matches("xsub_100000960"));
    }

    #[test]
    fn a_scope_prefix_selects_what_is_searched() {
        assert_eq!(Query::parse("sym:acl").unwrap().scope, Scope::Symbols);
        assert_eq!(Query::parse("str:license").unwrap().scope, Scope::Strings);
        assert_eq!(Query::parse("insn:bl").unwrap().scope, Scope::Insn);
        assert_eq!(Query::parse("call:malloc").unwrap().scope, Scope::Call);
        assert_eq!(Query::parse("plain").unwrap().scope, Scope::Here);
        // The two combine, rather than one excluding the other.
        let q = Query::parse("sym:re:^_acl").unwrap();
        assert_eq!(q.scope, Scope::Symbols);
        assert!(q.matches("_acl_free"));
    }

    #[test]
    fn substring_matching_ignores_case() {
        let q = Query::parse("ACL").unwrap();
        assert!(q.matches("_acl_free"));
    }

    #[test]
    fn planned_scopes_say_so_rather_than_searching_something_else() {
        // Law 9. Silently treating an unimplemented prefix as a substring search would
        // answer a question the user did not ask, and look like it worked.
        let err = Query::parse("xref:0xdeadbeef").unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported);
        assert!(err.hint().unwrap_or_default().contains("bytes:"));
    }

    #[test]
    fn byte_patterns_accept_the_spellings_people_use() {
        let spaced = Query::parse("bytes:de ad be ef").unwrap();
        let run = Query::parse("bytes:deadbeef").unwrap();
        let commas = Query::parse("bytes:de,ad,be,ef").unwrap();
        for q in [&spaced, &run, &commas] {
            match &q.matcher {
                Matcher::Bytes(p) => assert_eq!(
                    *p,
                    vec![Some(0xde), Some(0xad), Some(0xbe), Some(0xef)],
                    "{}",
                    q.raw
                ),
                other => panic!("{other:?}"),
            }
        }
        assert!(Query::parse("bytes:de ad ef").is_ok());
        assert!(Query::parse("bytes:de a").is_err(), "odd digit count");
        assert!(Query::parse("bytes:zz").is_err(), "not hex");
    }

    #[test]
    fn wildcards_match_any_byte_and_still_use_a_literal_prefilter() {
        let Matcher::Bytes(pattern) = Query::parse("bytes:de ?? be ef").unwrap().matcher else {
            panic!("expected a byte pattern");
        };
        assert_eq!(pattern.get(1), Some(&None));

        let hay = b"\x00\xde\x11\xbe\xef\x00\xde\x22\xbe\xef";
        let mut hits = Vec::new();
        find_bytes(hay, &pattern, &mut hits, 16);
        assert_eq!(hits, vec![1, 6]);

        // The prefilter must be the longest run, not the first byte, or a pattern that
        // starts with a common byte degenerates into a byte-by-byte scan.
        assert_eq!(
            longest_literal_run(&pattern).map(|(at, run)| (at, run.len())),
            Some((2, 2))
        );
    }

    #[test]
    fn a_search_can_report_that_it_stopped_early() {
        let hay = vec![0xaa; 64];
        let pattern = vec![Some(0xaa)];
        let mut hits = Vec::new();
        find_bytes(&hay, &pattern, &mut hits, 4);
        assert_eq!(hits.len(), 4, "the cap is honoured");
    }

    #[test]
    fn the_new_scopes_parse_and_the_planned_ones_still_explain_themselves() {
        for (text, scope) in [
            ("imm:0x1000", Scope::Imm),
            ("reg:rdi", Scope::Reg),
            ("pseudo:memcpy", Scope::Pseudo),
        ] {
            let q = Query::parse(text).unwrap_or_else(|e| panic!("{text}: {}", e.message()));
            assert_eq!(q.scope, scope, "{text}");
        }
        // `xref:` is still syntax redbg does not implement, and must say which one does.
        let err = Query::parse("xref:main").unwrap_err();
        assert!(err.message().contains("call:"), "{}", err.message());
    }

    /// `imm:` compares numbers, not text, so the base the user typed is irrelevant.
    #[test]
    fn immediates_match_across_bases() {
        let q = Query::parse("imm:4096").unwrap();
        assert!(q.matches("w1, #0x1000"));
        assert!(q.matches("esi, 0x1000"));
        assert!(q.matches("eax, 4096"));
        assert!(!q.matches("eax, 4097"));
        // A register that happens to contain digits is not an immediate.
        assert!(!Query::parse("imm:15").unwrap().matches("mov r15, r14"));
        assert!(Query::parse("imm:-8").unwrap().matches("[sp, #-8]"));
        assert!(
            Query::parse("imm:-8")
                .unwrap()
                .matches("qword ptr [rbp - 8]")
        );
        assert!(
            !Query::parse("imm:8")
                .unwrap()
                .matches("qword ptr [rbp - 8]")
        );
    }

    #[test]
    fn an_immediate_query_that_is_not_a_number_is_refused() {
        let err = Query::parse("imm:main").unwrap_err();
        assert!(err.message().contains("not a number"), "{}", err.message());
    }

    #[test]
    fn fuzzy_matching_finds_characters_in_order() {
        let q = Query::parse("sym:fuzzy:gtsz").unwrap();
        assert!(q.matches("get_size"));
        assert!(q.matches("GetSize"));
        assert!(!q.matches("size_get"), "order matters");
        assert!(!q.matches("gts"), "every character must be there");
    }

    /// Ranking is the whole point of a fuzzy match: a loose matcher that returns its hits in
    /// arbitrary order is worse than a substring search, not better.
    #[test]
    fn fuzzy_ranking_prefers_the_tight_match_over_the_sprawling_one() {
        let m = Matcher::Fuzzy("mem".into());
        let close = m.score("memcpy").unwrap();
        let far = m.score("__cxx_managed_epilogue_memoisation").unwrap();
        assert!(close > far, "memcpy {close} should beat the long one {far}");
        // A word boundary beats the same characters buried mid-token.
        let boundary = Matcher::Fuzzy("gs".into()).score("get_size").unwrap();
        let buried = Matcher::Fuzzy("gs".into()).score("agsxxxxx").unwrap();
        assert!(boundary > buried, "{boundary} vs {buried}");
    }
}
