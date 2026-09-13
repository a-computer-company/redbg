//! Running a decompiler without freezing the interface.
//!
//! Ghidra takes seconds to tens of seconds: the JVM has to start and the whole program has
//! to be analysed before a single function can be decompiled. Doing that on the UI thread
//! would lock the interface for the duration, which Law 3 forbids — and which would feel
//! broken even if it were allowed.
//!
//! So it runs on its own thread and reports back through a channel the event loop polls.
//! The result is cached for the session, because the second request is the common one and
//! deserves to be instant.

use redbg_extern::{Decompiled, Decompiler};
use redbg_model::{RedbgError, Result};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Instant;

/// What the pseudocode pane should be showing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecompState {
    /// Nothing asked for yet.
    Idle,
    /// Running, with how long it has been going.
    Running {
        provider: &'static str,
        seconds: u64,
    },
    /// Finished; results are in the cache.
    Ready {
        provider: &'static str,
        functions: usize,
    },
    Failed {
        provider: &'static str,
        message: String,
        hint: Option<String>,
    },
}

/// A decompilation running in the background.
pub struct DecompJob {
    provider: &'static str,
    started: Instant,
    rx: Receiver<Result<Decompiled>>,
}

impl std::fmt::Debug for DecompJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecompJob")
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

/// Holds the running job and whatever it produced.
#[derive(Debug, Default)]
pub struct Decompilations {
    job: Option<DecompJob>,
    results: Decompiled,
    state: DecompStateStore,
}

#[derive(Debug, Default)]
enum DecompStateStore {
    #[default]
    Idle,
    Ready {
        provider: &'static str,
    },
    Failed {
        provider: &'static str,
        message: String,
        hint: Option<String>,
    },
}

impl Decompilations {
    /// Seed from the session cache, so a binary decompiled in an earlier session is ready
    /// immediately rather than after another Ghidra run.
    pub fn load_cached(&mut self, cached: Vec<redbg_session::CachedCode>, provider: &'static str) {
        if cached.is_empty() {
            return;
        }
        for entry in cached {
            self.results.insert(
                entry.va,
                redbg_extern::Decompilation {
                    va: entry.va,
                    size: entry.size,
                    name: entry.name,
                    code: entry.code,
                    lines: decode_line_map(&entry.linemap),
                },
            );
        }
        self.state = DecompStateStore::Ready { provider };
    }

    /// Take a finished run directly, for a caller that ran the provider itself.
    ///
    /// The TUI starts a background job and collects it in `poll`; a one-shot command has no
    /// reason to spawn a thread and wait for it.
    pub fn adopt(&mut self, results: Decompiled, provider: &'static str) {
        self.results = results;
        self.state = DecompStateStore::Ready { provider };
    }

    /// Every function that was decompiled, in address order.
    pub fn all(&self) -> impl Iterator<Item = &redbg_extern::Decompilation> {
        self.results.values()
    }

    /// Everything produced, for writing to the cache.
    pub fn entries(&self) -> Vec<redbg_session::CachedCode> {
        self.results
            .values()
            .map(|d| redbg_session::CachedCode {
                va: d.va,
                size: d.size,
                name: d.name.clone(),
                code: d.code.clone(),
                linemap: encode_line_map(&d.lines),
            })
            .collect()
    }

    /// Start a run, unless one is already going.
    ///
    /// Refusing to start a second run matters: two Ghidra instances on one binary would
    /// fight over the same project directory, and the user pressing the key twice should
    /// not be punished for it.
    pub fn start(
        &mut self,
        binary: PathBuf,
        work_dir: PathBuf,
        provider: Box<dyn Decompiler + Send>,
    ) {
        if self.job.is_some() {
            return;
        }
        let id = provider.id();
        if let Some(reason) = provider.unavailable() {
            self.state = DecompStateStore::Failed {
                provider: id,
                message: reason,
                hint: Some("choose another with Settings → Decompiler".into()),
            };
            return;
        }

        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let result = provider.decompile_all(&binary, &work_dir);
            // A send failure means the UI has gone away, which is not an error here.
            let _ = tx.send(result);
        });
        self.job = Some(DecompJob {
            provider: id,
            started: Instant::now(),
            rx,
        });
    }

    /// Collect a finished run. Called from the event loop; never blocks.
    ///
    /// Returns true when something changed and the screen needs redrawing.
    pub fn poll(&mut self) -> bool {
        let Some(job) = &self.job else { return false };
        match job.rx.try_recv() {
            Ok(Ok(results)) => {
                let provider = job.provider;
                self.results = results;
                self.state = DecompStateStore::Ready { provider };
                self.job = None;
                true
            }
            Ok(Err(e)) => {
                self.state = DecompStateStore::Failed {
                    provider: job.provider,
                    message: e.message().to_string(),
                    hint: e.hint().map(ToString::to_string),
                };
                self.job = None;
                true
            }
            Err(TryRecvError::Empty) => false,
            Err(TryRecvError::Disconnected) => {
                // The worker died without sending, which should not happen; say so rather
                // than leaving the pane spinning forever.
                self.state = DecompStateStore::Failed {
                    provider: job.provider,
                    message: "the decompiler worker stopped unexpectedly".into(),
                    hint: None,
                };
                self.job = None;
                true
            }
        }
    }

    pub fn state(&self) -> DecompState {
        if let Some(job) = &self.job {
            return DecompState::Running {
                provider: job.provider,
                seconds: job.started.elapsed().as_secs(),
            };
        }
        match &self.state {
            DecompStateStore::Idle => DecompState::Idle,
            DecompStateStore::Ready { provider } => DecompState::Ready {
                provider,
                functions: self.results.len(),
            },
            DecompStateStore::Failed {
                provider,
                message,
                hint,
            } => DecompState::Failed {
                provider,
                message: message.clone(),
                hint: hint.clone(),
            },
        }
    }

    pub const fn is_running(&self) -> bool {
        self.job.is_some()
    }

    /// The decompilation covering `va`.
    ///
    /// Range containment, using the extent the decompiler reported. Matching on the entry
    /// address alone fails for most addresses, because Ghidra's function boundaries do not
    /// always coincide with the ones redbg discovered — that is why the pane reported
    /// "not decompiled" for functions it had in fact decompiled.
    ///
    /// Where a size is unknown the entry must match exactly, rather than letting a
    /// zero-length entry claim everything after it.
    pub fn covering(&self, va: u64) -> Option<&redbg_extern::Decompilation> {
        let (_, candidate) = self.results.range(..=va).next_back()?;
        let within = if candidate.size > 0 {
            va < candidate.va.saturating_add(candidate.size)
        } else {
            va == candidate.va
        };
        within.then_some(candidate)
    }

    pub fn get(&self, va: u64) -> Option<&redbg_extern::Decompilation> {
        self.results.get(&va)
    }

    pub fn len(&self) -> usize {
        self.results.len()
    }

    pub fn is_empty(&self) -> bool {
        self.results.is_empty()
    }
}

/// What each decompiler-invented prefix is called in redbg, so a name read in one pane can
/// be searched for in the other.
///
/// `PTR_` and `UNK_` are Ghidra's too. `_DAT_` is not listed: it ends in `DAT_`, so the
/// search below finds the `DAT_` inside it and the leading underscore is simply kept.
const GENERATED_PREFIXES: [(&str, &str); 5] = [
    ("FUN_", "sub_"),
    ("LAB_", "loc_"),
    ("DAT_", "data_"),
    ("PTR_", "ptr_"),
    ("UNK_", "unk_"),
];

/// Rewrite a decompiler's generated names into redbg's.
///
/// Ghidra invents `FUN_00101234`, `LAB_00101234` and `DAT_00101234`; redbg calls the same
/// things `sub_101234` and `loc_101234`. Two names for one address is a tax paid on every
/// glance between the panes, and it defeats searching for a name you just read. The
/// decompiler's name is the one that changes, because the listing's is the one the user
/// renames.
///
/// `name_of` supplies redbg's name for an address, including any rename the user has made.
/// Where there is no name the prefix is still translated, so no pane ever shows Ghidra's
/// spelling of an address.
pub fn rewrite_names(code: &str, name_of: &dyn Fn(u64) -> Option<String>) -> String {
    let mut out = String::with_capacity(code.len());
    let mut rest = code;

    'outer: while !rest.is_empty() {
        // Find the earliest prefix occurrence, so all of them are handled in one pass.
        let Some((at, prefix, ours)) = GENERATED_PREFIXES
            .iter()
            .filter_map(|(p, ours)| rest.find(p).map(|i| (i, *p, *ours)))
            .min_by_key(|(i, _, _)| *i)
        else {
            break;
        };

        let after = at + prefix.len();
        let tail = rest.get(after..).unwrap_or("");
        let hex: String = tail.chars().take_while(char::is_ascii_hexdigit).collect();
        // The address must be the whole rest of the identifier. `FUN_counter` begins with a
        // run of hex digits — `c` is one — and treating that as an address rewrites the
        // variable into nonsense. Ghidra pads to eight digits, so a short run is not one of
        // its generated names either.
        let ends_cleanly = tail
            .get(hex.len()..)
            .and_then(|r| r.chars().next())
            .is_none_or(|c| !c.is_alphanumeric() && c != '_');
        if hex.len() < 4 || !ends_cleanly {
            let upto = after.min(rest.len());
            out.push_str(rest.get(..upto).unwrap_or(""));
            rest = rest.get(upto..).unwrap_or("");
            continue 'outer;
        }

        out.push_str(rest.get(..at).unwrap_or(""));
        let address = u64::from_str_radix(&hex, 16).ok();
        let replacement = address.and_then(name_of).unwrap_or_else(|| {
            // No name for it anywhere, so at least spell the address redbg's way: leading
            // zeroes dropped, and redbg's prefix rather than Ghidra's.
            let digits = address.map_or_else(|| hex.clone(), |a| format!("{a:x}"));
            format!("{ours}{digits}")
        });
        out.push_str(&replacement);
        rest = rest.get(after + hex.len()..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// Build a provider by name, rejecting anything not implemented rather than substituting.
pub fn provider_by_name(name: &str) -> std::result::Result<Box<dyn Decompiler + Send>, RedbgError> {
    match name {
        "ghidra" => Ok(Box::new(redbg_extern::Ghidra::discover())),
        other => Err(RedbgError::new(
            redbg_model::ErrorCode::Unsupported,
            format!("no decompiler provider named {other:?} yet"),
        )
        .with_hint("ghidra is implemented; binaryninja, ida and radare2 are planned")),
    }
}

/// The line map, as one string for the session store.
///
/// `4:100000960,100000964;5:100000968` — lines separated by `;`, the line number then its
/// addresses in hex. A format of its own rather than JSON because this is written once per
/// function for a whole binary, and the braces and quotes would be most of the bytes.
fn encode_line_map(lines: &[redbg_extern::CodeLine]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for line in lines {
        if !out.is_empty() {
            out.push(';');
        }
        let _ = write!(out, "{}", line.number);
        for (i, addr) in line.addrs.iter().enumerate() {
            out.push(if i == 0 { ':' } else { ',' });
            let _ = write!(out, "{addr:x}");
        }
    }
    out
}

/// Read back [`encode_line_map`]. A malformed entry is dropped rather than failing the
/// whole cache: a broken map costs the panes their highlight, not the user their code.
fn decode_line_map(text: &str) -> Vec<redbg_extern::CodeLine> {
    let mut out = Vec::new();
    for part in text.split(';').filter(|p| !p.is_empty()) {
        let Some((number, addrs)) = part.split_once(':') else {
            continue;
        };
        let Ok(number) = number.parse::<u32>() else {
            continue;
        };
        let addrs: Vec<u64> = addrs
            .split(',')
            .filter_map(|a| u64::from_str_radix(a, 16).ok())
            .collect();
        if !addrs.is_empty() {
            out.push(redbg_extern::CodeLine { number, addrs });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_idle() {
        let mut d = Decompilations::default();
        assert_eq!(d.state(), DecompState::Idle);
        assert!(!d.is_running());
        assert!(d.is_empty());
        assert!(!d.poll(), "polling with no job must not report a change");
    }

    #[test]
    fn an_unavailable_provider_fails_immediately_without_a_thread() {
        struct Missing;
        impl Decompiler for Missing {
            fn id(&self) -> &'static str {
                "missing"
            }
            fn unavailable(&self) -> Option<String> {
                Some("not installed".into())
            }
            fn decompile_all(
                &self,
                _: &std::path::Path,
                _: &std::path::Path,
            ) -> Result<Decompiled> {
                unreachable!("must not run when unavailable")
            }
        }
        let mut d = Decompilations::default();
        d.start(
            PathBuf::from("/bin/ls"),
            PathBuf::from("/tmp"),
            Box::new(Missing),
        );
        assert!(!d.is_running());
        match d.state() {
            DecompState::Failed { message, .. } => assert_eq!(message, "not installed"),
            other => unreachable!("expected failure, got {other:?}"),
        }
    }

    #[test]
    fn only_one_run_at_a_time() {
        struct Slow;
        impl Decompiler for Slow {
            fn id(&self) -> &'static str {
                "slow"
            }
            fn unavailable(&self) -> Option<String> {
                None
            }
            fn decompile_all(
                &self,
                _: &std::path::Path,
                _: &std::path::Path,
            ) -> Result<Decompiled> {
                std::thread::sleep(std::time::Duration::from_millis(200));
                Ok(Decompiled::new())
            }
        }
        let mut d = Decompilations::default();
        d.start(
            PathBuf::from("/bin/ls"),
            PathBuf::from("/tmp"),
            Box::new(Slow),
        );
        assert!(d.is_running());
        // A second request while one is in flight is ignored, not queued: two Ghidra
        // instances would fight over the same project directory.
        d.start(
            PathBuf::from("/bin/ls"),
            PathBuf::from("/tmp"),
            Box::new(Slow),
        );
        assert!(d.is_running());
    }

    #[test]
    fn generated_names_are_rewritten_to_match_the_listing() {
        let names = |addr: u64| match addr {
            0x0010_1234 => Some("sub_101234".to_string()),
            0x0010_5678 => Some("check_license".to_string()),
            _ => None,
        };
        let code = "void FUN_00101234(void) { FUN_00105678(); }";
        let out = rewrite_names(code, &names);
        assert_eq!(out, "void sub_101234(void) { check_license(); }");
    }

    #[test]
    fn addresses_with_no_name_still_lose_the_decompilers_spelling() {
        // The address is kept — better a name redbg does not know than a silent deletion —
        // but in redbg's convention, because the user asked for Ghidra's to go away and
        // because `sub_999999` is a name they can search for in the listing.
        assert_eq!(rewrite_names("FUN_00999999();", &|_| None), "sub_999999();");
        assert_eq!(
            rewrite_names("goto LAB_00002000;", &|_| None),
            "goto loc_2000;"
        );
        assert_eq!(
            rewrite_names("x = DAT_00002000;", &|_| None),
            "x = data_2000;"
        );
        assert_eq!(
            rewrite_names("x = PTR_00002000;", &|_| None),
            "x = ptr_2000;"
        );
        assert_eq!(
            rewrite_names("x = UNK_00002000;", &|_| None),
            "x = unk_2000;"
        );
        // `_DAT_` is Ghidra's too; the `DAT_` inside it is what gets translated.
        assert_eq!(
            rewrite_names("x = _DAT_00002000;", &|_| None),
            "x = _data_2000;"
        );
    }

    #[test]
    fn labels_and_data_are_rewritten_too() {
        let names = |addr: u64| (addr == 0x2000).then(|| "loc_2000".to_string());
        assert_eq!(
            rewrite_names("goto LAB_00002000;", &names),
            "goto loc_2000;"
        );
        assert_eq!(rewrite_names("x = DAT_00002000;", &names), "x = loc_2000;");
    }

    #[test]
    fn identifiers_that_merely_start_the_same_way_are_left_alone() {
        // Not every FUN_ is a generated name; one with no address after it is somebody's
        // variable and deleting part of it would corrupt the code.
        let out = rewrite_names("int FUN_counter = FUN_;", &|_| Some("x".into()));
        assert_eq!(out, "int FUN_counter = FUN_;");
        // `c` is a hex digit, so a naive scan reads `FUN_c` as an address and leaves
        // `ounter` behind.
        assert_eq!(
            rewrite_names("FUN_cab_value", &|_| Some("x".into())),
            "FUN_cab_value"
        );
        // A real one, which ends at a non-identifier character.
        assert_eq!(
            rewrite_names("FUN_0000cab0()", &|_| Some("x".into())),
            "x()"
        );
    }

    #[test]
    fn rewriting_is_a_single_pass_over_mixed_content() {
        let names = |addr: u64| Some(format!("n{addr:x}"));
        let out = rewrite_names("a FUN_00000001 b DAT_00000002 c LAB_00000003 d", &names);
        assert_eq!(out, "a n1 b n2 c n3 d");
    }

    #[test]
    fn empty_input_is_harmless() {
        assert_eq!(rewrite_names("", &|_| None), "");
        assert_eq!(rewrite_names("plain code", &|_| None), "plain code");
    }

    #[test]
    fn unknown_providers_are_refused_not_substituted() {
        match provider_by_name("nonesuch") {
            Err(e) => assert!(e.message().contains("nonesuch")),
            Ok(_) => unreachable!("an unknown provider must not resolve to something else"),
        }
        assert!(provider_by_name("ghidra").is_ok());
    }

    #[test]
    fn the_line_map_survives_the_cache() {
        let lines = vec![
            redbg_extern::CodeLine {
                number: 4,
                addrs: vec![0x1_0000_0960, 0x1_0000_0964],
            },
            redbg_extern::CodeLine {
                number: 7,
                addrs: vec![0x1_0000_0968],
            },
        ];
        let encoded = encode_line_map(&lines);
        assert_eq!(encoded, "4:100000960,100000964;7:100000968");
        assert_eq!(decode_line_map(&encoded), lines);

        // An entry that has been mangled costs its own line, not the whole map.
        assert_eq!(
            decode_line_map("4:100000960;nonsense;7:100000968"),
            vec![
                redbg_extern::CodeLine {
                    number: 4,
                    addrs: vec![0x1_0000_0960]
                },
                redbg_extern::CodeLine {
                    number: 7,
                    addrs: vec![0x1_0000_0968]
                },
            ]
        );
        // Nothing cached before the map existed reads as no map, not as an error.
        assert!(decode_line_map("").is_empty());
    }

    #[test]
    fn lookup_uses_the_extent_the_decompiler_reported() {
        // Matching on the entry address alone is why the pane said "not decompiled" for
        // functions it had decompiled: Ghidra's boundaries are not redbg's, so an address
        // in the middle of a function matched nothing.
        let mut d = Decompilations::default();
        d.results.insert(
            0x1000,
            redbg_extern::Decompilation {
                va: 0x1000,
                size: 0x40,
                name: "f".into(),
                code: "int f();".into(),
                lines: Vec::new(),
            },
        );
        assert_eq!(
            d.covering(0x1000).map(|x| x.name.as_str()),
            Some("f"),
            "the entry"
        );
        assert_eq!(
            d.covering(0x1020).map(|x| x.name.as_str()),
            Some("f"),
            "inside it"
        );
        assert_eq!(d.covering(0x1040), None, "one past the end");
        assert_eq!(d.covering(0x0fff), None, "before it");
    }

    #[test]
    fn an_entry_with_no_known_extent_claims_only_its_own_address() {
        // Otherwise a zero-length entry would answer for every address after it, which is
        // the stale-unrelated-function problem in a different disguise.
        let mut d = Decompilations::default();
        d.results.insert(
            0x2000,
            redbg_extern::Decompilation {
                va: 0x2000,
                size: 0,
                name: "g".into(),
                code: "void g();".into(),
                lines: Vec::new(),
            },
        );
        assert!(d.covering(0x2000).is_some());
        assert!(d.covering(0x2004).is_none());
    }
}
