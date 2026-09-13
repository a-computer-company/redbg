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
}

impl Matcher {
    /// Does this text match?
    ///
    /// A byte pattern never matches text: asking it to would mean deciding on the user's
    /// behalf whether `de ad` meant those two bytes or those five characters.
    #[must_use]
    pub fn matches(&self, text: &str) -> bool {
        match self {
            Self::Substring(needle) => text.to_lowercase().contains(needle),
            Self::Regex(re) => re.is_match(text),
            Self::Bytes(_) => false,
        }
    }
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
const PLANNED: [(&str, &str); 4] = [
    ("imm:", "immediate operands are not indexed yet"),
    ("reg:", "register use is not indexed yet"),
    ("pseudo:", "decompiled C is not searchable yet"),
    ("xref:", "use `call:` for call sites"),
];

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
                .with_hint("supported: sym: str: bytes: insn: call: re:"));
            }
        }

        let scopes = [
            Scope::Symbols,
            Scope::Strings,
            Scope::Bytes,
            Scope::Insn,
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
    if cleaned.len() % 2 != 0 {
        return Err(bad("an odd number of hex digits"));
    }
    let digits: Vec<char> = cleaned.chars().collect();
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks_exact(2) {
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
        // Law 9. Silently treating `imm:0xdead` as a substring search would answer a
        // question the user did not ask, and look like it worked.
        let err = Query::parse("imm:0xdeadbeef").unwrap_err();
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
}
