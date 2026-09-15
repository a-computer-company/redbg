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
    /// Running, with how long it has been going and how many functions have arrived.
    ///
    /// The count matters: a run reports as it goes, so "still working" and "nothing to show
    /// yet" are different states and the pane should not conflate them.
    Running {
        provider: &'static str,
        seconds: u64,
        done: usize,
        /// How many functions the run will attempt, once it has said so. `None` for the
        /// first seconds, while the tool is still analysing and has not counted them.
        total: Option<usize>,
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

/// What a poll of the running job found.
///
/// Three states rather than a bool because a streaming run has two different kinds of news:
/// functions arrived and the screen should show them, or the run ended and the results are
/// final. Only the second is worth writing to the session cache — doing that on every batch
/// would rewrite the whole cache dozens of times per run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Polled {
    /// Nothing new since last time.
    Nothing,
    /// Functions arrived; the run is still going.
    More,
    /// The run ended, for better or worse.
    Ended,
}

impl Polled {
    /// Whether the screen needs redrawing.
    #[must_use]
    pub const fn changed(self) -> bool {
        !matches!(self, Self::Nothing)
    }

    /// Whether the results are final, and so worth caching.
    #[must_use]
    pub const fn ended(self) -> bool {
        matches!(self, Self::Ended)
    }
}

/// What a running job reports back, function by function.
enum Progress {
    /// How many functions the run will attempt.
    Total(usize),
    /// One function, ready to read.
    One(Box<redbg_extern::Decompilation>),
    /// The run ended. `Err` is a failure; `Ok` means everything was delivered.
    Ended(Result<()>),
}

/// A decompilation running in the background.
pub struct DecompJob {
    provider: &'static str,
    started: Instant,
    rx: Receiver<Progress>,
    /// Functions delivered so far, and how many there will be once the run has said.
    done: usize,
    total: Option<usize>,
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
    /// `first` is what to decompile before anything else — the function on screen, then the
    /// entry point. Everything is still decompiled; this only decides the order, which is
    /// what decides how long the reader waits for the one function they are looking at.
    pub fn start(
        &mut self,
        binary: PathBuf,
        work_dir: PathBuf,
        provider: Box<dyn Decompiler + Send>,
        first: Vec<u64>,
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
            let plan = redbg_extern::Plan { first: &first };
            let sender = tx.clone();
            let result = provider.decompile_streaming(&binary, &work_dir, &plan, &mut |made| {
                // A send failure means the UI has gone away; the run may as well finish,
                // and there is nothing useful to do about it here.
                let _ = sender.send(match made {
                    redbg_extern::Produced::Total(n) => Progress::Total(n),
                    redbg_extern::Produced::Function(one) => Progress::One(one),
                });
            });
            let _ = tx.send(Progress::Ended(result));
        });
        self.job = Some(DecompJob {
            provider: id,
            started: Instant::now(),
            rx,
            done: 0,
            total: None,
        });
    }

    /// Collect a finished run. Called from the event loop; never blocks.
    ///
    /// Returns true when something changed and the screen needs redrawing.
    /// Collect whatever the running job has produced. Called from the event loop; never
    /// blocks.
    ///
    /// Drains rather than taking one: a decompiler mid-run delivers faster than the screen
    /// redraws, and leaving the rest queued would show the results arriving one frame at a
    /// time long after they were ready.
    ///
    /// Says whether anything arrived, and whether the run is over.
    pub fn poll(&mut self) -> Polled {
        let Some(job) = &mut self.job else {
            return Polled::Nothing;
        };
        let mut changed = false;
        loop {
            match job.rx.try_recv() {
                Ok(Progress::Total(n)) => {
                    job.total = Some(n);
                    changed = true;
                }
                Ok(Progress::One(one)) => {
                    job.done += 1;
                    self.results.insert(one.va, *one);
                    changed = true;
                }
                Ok(Progress::Ended(Ok(()))) => {
                    self.state = DecompStateStore::Ready {
                        provider: job.provider,
                    };
                    self.job = None;
                    return Polled::Ended;
                }
                Ok(Progress::Ended(Err(e))) => {
                    // Whatever arrived before the failure is kept: a run that died partway
                    // has still decompiled the functions it reported, and throwing them
                    // away would be a second failure on top of the first.
                    self.state = DecompStateStore::Failed {
                        provider: job.provider,
                        message: e.message().to_string(),
                        hint: e.hint().map(ToString::to_string),
                    };
                    self.job = None;
                    return Polled::Ended;
                }
                Err(TryRecvError::Empty) => {
                    return if changed {
                        Polled::More
                    } else {
                        Polled::Nothing
                    };
                }
                Err(TryRecvError::Disconnected) => {
                    // The worker died without saying so, which should not happen; say it
                    // rather than leaving the pane spinning forever.
                    self.state = DecompStateStore::Failed {
                        provider: job.provider,
                        message: "the decompiler worker stopped unexpectedly".into(),
                        hint: None,
                    };
                    self.job = None;
                    return Polled::Ended;
                }
            }
        }
    }

    pub fn state(&self) -> DecompState {
        if let Some(job) = &self.job {
            return DecompState::Running {
                provider: job.provider,
                seconds: job.started.elapsed().as_secs(),
                done: job.done,
                total: job.total,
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
///
/// IDA's spellings need translating even where they agree with redbg's, because the address
/// does not: IDA writes `sub_10000073F` and redbg writes `sub_10000073f`, which is enough to
/// defeat searching for a name just read. Each width IDA distinguishes is listed, and the
/// scan below takes the earliest match in the text, so `dword_` is never read as the
/// `word_` inside it.
const GENERATED_PREFIXES: [(&str, &str); 13] = [
    ("FUN_", "sub_"),
    ("LAB_", "loc_"),
    ("DAT_", "data_"),
    ("PTR_", "ptr_"),
    ("UNK_", "unk_"),
    ("sub_", "sub_"),
    ("loc_", "loc_"),
    ("unk_", "unk_"),
    ("off_", "ptr_"),
    ("qword_", "data_"),
    ("dword_", "data_"),
    ("word_", "data_"),
    ("byte_", "data_"),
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

/// The decompilers redbg can drive, best pseudocode first.
///
/// This is the order the setup wizard and the settings dialog list them in, not a ladder to
/// fall down: redbg uses the one that was chosen, or says it cannot (Law 9).
///
/// Only tools with a working provider appear. Binary Ninja and radare2 were listed here
/// while their providers were planned, which meant both pickers offered a choice that could
/// only fail at the point of use — an offer redbg cannot honour is worse than no offer. They
/// come back when there is something behind them; `provider_by_name` still names them as
/// planned, so a config that already says `binaryninja` gets an explanation rather than a
/// shrug.
pub const DECOMPILERS: [&str; 2] = ["ida", "ghidra"];

/// Which provider the `external.decompiler` setting names.
///
/// Unset is its own answer, not a licence to guess: on a machine that has never run the
/// setup wizard there is no chosen provider, and inventing one would be the silent
/// substitution Law 9 exists to prevent.
pub fn resolve_decompiler(setting: &str) -> std::result::Result<&'static str, RedbgError> {
    // `none` is a decision, and the empty string is the absence of one. Both mean no
    // pseudocode, and neither is a licence to pick a tool on the user's behalf.
    if setting.is_empty() || setting == "none" {
        return Err(RedbgError::new(
            redbg_model::ErrorCode::ExternalUnavailable,
            "no decompiler is configured".to_string(),
        )
        .with_hint("run `redbg setup` to choose one, or pass --provider"));
    }
    provider_by_name(setting).map(|p| p.id())
}

/// One decompiler's situation on this machine: whether redbg can drive it, and where it is.
#[derive(Clone, Debug)]
pub struct DecompilerStatus {
    pub name: &'static str,
    /// redbg has a provider for it.
    pub supported: bool,
    pub install: Option<PathBuf>,
    pub version: Option<String>,
}

impl DecompilerStatus {
    /// Whether choosing this one would actually produce pseudocode.
    #[must_use]
    pub const fn is_usable(&self) -> bool {
        self.supported && self.install.is_some()
    }
}

/// What each decompiler's situation is, in the order they are offered.
///
/// This is what the setup wizard shows and what it records: the user picks a tool that was
/// found rather than typing a path, and the path is written into the config so later runs
/// use that installation rather than searching again and possibly finding another.
pub fn decompiler_survey() -> Vec<DecompilerStatus> {
    DECOMPILERS
        .into_iter()
        .map(|name| {
            let found = match name {
                "ida" => redbg_extern::find_ida(),
                "ghidra" => redbg_extern::find_ghidra(),
                _ => None,
            };
            DecompilerStatus {
                name,
                supported: provider_by_name(name).is_ok(),
                install: found.as_ref().map(|(p, _)| p.clone()),
                version: found.map(|(_, v)| v).filter(|v| !v.is_empty()),
            }
        })
        .collect()
}

/// Build the configured provider, using the installation the setup wizard recorded.
///
/// A recorded path that has since moved is reported as such rather than quietly replaced by
/// whatever discovery can still find: the setting would then not be doing what it says.
pub fn provider_for(
    name: &str,
    external: &redbg_session::External,
) -> std::result::Result<Box<dyn Decompiler + Send>, RedbgError> {
    match (name, external.ida_dir.clone(), external.ghidra_dir.clone()) {
        ("ida", Some(dir), _) => Ok(Box::new(redbg_extern::Ida::at(dir))),
        ("ghidra", _, Some(dir)) => Ok(Box::new(redbg_extern::Ghidra::at(dir))),
        _ => provider_by_name(name),
    }
}

/// Build a provider by name, rejecting anything not implemented rather than substituting.
pub fn provider_by_name(name: &str) -> std::result::Result<Box<dyn Decompiler + Send>, RedbgError> {
    match name {
        "ghidra" => Ok(Box::new(redbg_extern::Ghidra::discover())),
        "ida" => Ok(Box::new(redbg_extern::Ida::discover())),
        other => Err(RedbgError::new(
            redbg_model::ErrorCode::Unsupported,
            format!("no decompiler provider named {other:?} yet"),
        )
        .with_hint("ghidra and ida are implemented; binaryninja and radare2 are planned")),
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
        assert!(
            !d.poll().changed(),
            "polling with no job must not report a change"
        );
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
            fn decompile_streaming(
                &self,
                _: &std::path::Path,
                _: &std::path::Path,
                _: &redbg_extern::Plan<'_>,
                _: &mut dyn FnMut(redbg_extern::Produced),
            ) -> Result<()> {
                unreachable!("must not run when unavailable")
            }
        }
        let mut d = Decompilations::default();
        d.start(
            PathBuf::from("/bin/ls"),
            PathBuf::from("/tmp"),
            Box::new(Missing),
            Vec::new(),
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
            fn decompile_streaming(
                &self,
                _: &std::path::Path,
                _: &std::path::Path,
                _: &redbg_extern::Plan<'_>,
                _: &mut dyn FnMut(redbg_extern::Produced),
            ) -> Result<()> {
                std::thread::sleep(std::time::Duration::from_millis(200));
                Ok(())
            }
        }
        let mut d = Decompilations::default();
        d.start(
            PathBuf::from("/bin/ls"),
            PathBuf::from("/tmp"),
            Box::new(Slow),
            Vec::new(),
        );
        assert!(d.is_running());
        // A second request while one is in flight is ignored, not queued: two Ghidra
        // instances would fight over the same project directory.
        d.start(
            PathBuf::from("/bin/ls"),
            PathBuf::from("/tmp"),
            Box::new(Slow),
            Vec::new(),
        );
        assert!(d.is_running());
    }

    /// The point of the whole arrangement: a function is readable as soon as the decompiler
    /// has finished it, rather than when it has finished the binary.
    #[test]
    fn functions_are_readable_before_the_run_ends() {
        struct Trickle;
        impl Decompiler for Trickle {
            fn id(&self) -> &'static str {
                "trickle"
            }
            fn unavailable(&self) -> Option<String> {
                None
            }
            fn decompile_streaming(
                &self,
                _: &std::path::Path,
                _: &std::path::Path,
                plan: &redbg_extern::Plan<'_>,
                out: &mut dyn FnMut(redbg_extern::Produced),
            ) -> Result<()> {
                out(redbg_extern::Produced::Total(plan.first.len()));
                // What the plan asked for first, exactly as a provider would honour it.
                for va in plan.first {
                    out(redbg_extern::Produced::Function(Box::new(
                        redbg_extern::Decompilation {
                            va: *va,
                            size: 4,
                            name: format!("fn_{va:x}"),
                            code: "void wanted(void) {}".into(),
                            lines: Vec::new(),
                        },
                    )));
                }
                std::thread::sleep(std::time::Duration::from_millis(400));
                Ok(())
            }
        }
        let mut d = Decompilations::default();
        d.start(
            PathBuf::from("/bin/ls"),
            PathBuf::from("/tmp"),
            Box::new(Trickle),
            vec![0x1000],
        );

        // The prioritised function arrives while the run is still going.
        let mut saw = None;
        for _ in 0..100 {
            if d.poll().changed() {
                saw = d.covering(0x1000).map(|r| r.name.clone());
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(saw.as_deref(), Some("fn_1000"), "not delivered mid-run");
        assert!(d.is_running(), "and the run is still going");
        match d.state() {
            DecompState::Running { done, total, .. } => {
                assert_eq!(done, 1);
                assert_eq!(total, Some(1), "the run says how many it will do");
            }
            other => unreachable!("expected a running state, got {other:?}"),
        }

        // And the end is reported once, as the end.
        let mut ended = false;
        for _ in 0..200 {
            if d.poll().ended() {
                ended = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(ended, "the run never reported finishing");
        assert!(!d.is_running());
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
    fn idas_names_are_rewritten_too() {
        // IDA already spells code names redbg's way, but in upper-case hex, which is
        // enough that a name read in the pseudocode pane cannot be searched for in the
        // listing.
        let names = |addr: u64| match addr {
            0x1_0000_073f => Some("sub_10000073f".to_string()),
            0x1_0000_1620 => Some("parse_args".to_string()),
            _ => None,
        };
        assert_eq!(
            rewrite_names("sub_10000073F(); sub_100001620();", &names),
            "sub_10000073f(); parse_args();"
        );
        // Data gets one name in redbg whatever width IDA gave it, and `dword_` is not
        // read as the `word_` inside it.
        assert_eq!(
            rewrite_names("x = dword_10000558C;", &|_| None),
            "x = data_10000558c;"
        );
        assert_eq!(
            rewrite_names("x = qword_100005638;", &|_| None),
            "x = data_100005638;"
        );
        assert_eq!(
            rewrite_names("x = byte_100005650;", &|_| None),
            "x = data_100005650;"
        );
        assert_eq!(
            rewrite_names("x = off_100005660;", &|_| None),
            "x = ptr_100005660;"
        );
        assert_eq!(
            rewrite_names("goto loc_1000009B0;", &|_| None),
            "goto loc_1000009b0;"
        );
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
        assert!(provider_by_name("ida").is_ok());
    }

    #[test]
    fn the_survey_covers_every_decompiler_offered() {
        let survey = decompiler_survey();
        assert_eq!(survey.len(), DECOMPILERS.len());
        for row in &survey {
            // Supported means redbg has a provider, which is a different question from
            // whether the tool is installed; the wizard shows both because a user with
            // Binary Ninja needs to know which of the two is missing.
            assert_eq!(row.supported, provider_by_name(row.name).is_ok());
            assert!(row.supported || !row.is_usable());
        }
        let names: Vec<&str> = survey.iter().map(|r| r.name).collect();
        assert_eq!(names, DECOMPILERS, "the order is what the wizard presents");
    }

    #[test]
    fn a_recorded_install_is_used_in_place_of_discovery() {
        let external = redbg_session::External {
            ida_dir: Some(PathBuf::from("/nowhere/ida.app")),
            ..redbg_session::External::default()
        };
        // The recorded path is wrong, and that is reported as such rather than papered over
        // by the IDA discovery would otherwise find.
        let provider = provider_for("ida", &external).unwrap_or_else(|_| unreachable!());
        let why = provider.unavailable().unwrap_or_default();
        assert!(
            why.contains("/nowhere/ida.app"),
            "must name the path: {why}"
        );
    }

    #[test]
    fn a_named_provider_is_never_substituted() {
        // Law 9. Naming one is the whole point: a missing IDA must not become Ghidra.
        assert_eq!(resolve_decompiler("ghidra").unwrap_or("?"), "ghidra");
        assert_eq!(resolve_decompiler("ida").unwrap_or("?"), "ida");
        // Not implemented is an error too, not a step down a ladder.
        assert!(resolve_decompiler("binaryninja").is_err());
        assert!(resolve_decompiler("radare2").is_err());
        assert!(resolve_decompiler("nonesuch").is_err());
    }

    #[test]
    fn an_unconfigured_decompiler_says_so_rather_than_guessing() {
        let Err(err) = resolve_decompiler("") else {
            unreachable!("an unset decompiler is not a provider")
        };
        assert_eq!(err.code(), redbg_model::ErrorCode::ExternalUnavailable);
        assert!(
            err.hint().unwrap_or_default().contains("redbg setup"),
            "the fix is the wizard, and the message has to say so"
        );
        // `none` is the same answer arrived at deliberately.
        assert!(resolve_decompiler("none").is_err());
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
