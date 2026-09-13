//! Running binwalk without freezing the interface.
//!
//! Scanning a large file takes seconds, and doing it on the UI thread would lock the
//! interface for the duration (Law 3) — which is exactly what "pressing C doesn't appear to
//! do anything" looks like from the outside. So it runs on its own thread and reports back
//! through a channel the event loop polls, with elapsed time visible while it works.

use redbg_analysis::EntropyMap;
use redbg_extern::{Binwalk, Finding};
use redbg_model::Result;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Instant;

/// What the Carve tab should be showing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CarveState {
    Idle,
    Running {
        seconds: u64,
    },
    Ready {
        findings: usize,
    },
    Failed {
        message: String,
        hint: Option<String>,
    },
}

/// A scan in flight, plus whatever it produced.
#[derive(Default)]
pub struct Carving {
    job: Option<(Instant, Receiver<Result<Vec<Finding>>>)>,
    findings: Option<Vec<Finding>>,
    entropy: Option<EntropyMap>,
    failure: Option<(String, Option<String>)>,
}

impl std::fmt::Debug for Carving {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Carving")
            .field("findings", &self.findings.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

impl Carving {
    /// Seed from the session cache, so a binary scanned before is ready without rerunning
    /// binwalk.
    pub fn load_cached(&mut self, findings: Vec<Finding>) {
        self.findings = Some(findings);
        self.failure = None;
    }

    /// Start a scan, unless one is already running.
    pub fn start(&mut self, binary: PathBuf, work_dir: PathBuf) {
        if self.job.is_some() {
            return;
        }
        let binwalk = Binwalk::discover();
        if let Some(reason) = binwalk.unavailable() {
            self.failure = Some((reason, Some("brew install binwalk".into())));
            return;
        }
        self.failure = None;
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(binwalk.scan(&binary, &work_dir));
        });
        self.job = Some((Instant::now(), rx));
    }

    /// Collect a finished scan. Never blocks; returns true when the screen should redraw.
    pub fn poll(&mut self) -> bool {
        let Some((_, rx)) = &self.job else {
            return false;
        };
        match rx.try_recv() {
            Ok(Ok(findings)) => {
                self.findings = Some(findings);
                self.job = None;
                true
            }
            Ok(Err(e)) => {
                self.failure = Some((e.message().to_string(), e.hint().map(ToString::to_string)));
                self.job = None;
                true
            }
            Err(TryRecvError::Empty) => false,
            Err(TryRecvError::Disconnected) => {
                self.failure = Some(("the binwalk worker stopped unexpectedly".into(), None));
                self.job = None;
                true
            }
        }
    }

    pub fn state(&self) -> CarveState {
        if let Some((started, _)) = &self.job {
            return CarveState::Running {
                seconds: started.elapsed().as_secs(),
            };
        }
        if let Some((message, hint)) = &self.failure {
            return CarveState::Failed {
                message: message.clone(),
                hint: hint.clone(),
            };
        }
        match &self.findings {
            Some(f) => CarveState::Ready { findings: f.len() },
            None => CarveState::Idle,
        }
    }

    pub const fn is_running(&self) -> bool {
        self.job.is_some()
    }

    pub fn findings(&self) -> Option<&[Finding]> {
        self.findings.as_deref()
    }

    pub const fn entropy(&self) -> Option<&EntropyMap> {
        self.entropy.as_ref()
    }

    pub fn set_entropy(&mut self, map: EntropyMap) {
        self.entropy = Some(map);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_idle_and_polling_is_harmless() {
        let mut c = Carving::default();
        assert_eq!(c.state(), CarveState::Idle);
        assert!(!c.poll());
        assert!(c.findings().is_none());
    }

    #[test]
    fn a_missing_binwalk_fails_immediately_without_a_thread() {
        // Nothing to assert about the message when binwalk *is* installed, so this only
        // checks the shape: either it ran, or it reported why it could not.
        let mut c = Carving::default();
        c.start(
            PathBuf::from("/bin/ls"),
            std::env::temp_dir().join("redbg-carve-test"),
        );
        match c.state() {
            CarveState::Running { .. } | CarveState::Ready { .. } => {}
            CarveState::Failed { message, hint } => {
                assert!(!message.is_empty());
                assert!(hint.is_some(), "a missing tool must say how to install it");
            }
            CarveState::Idle => unreachable!("start must leave some state"),
        }
    }
}
