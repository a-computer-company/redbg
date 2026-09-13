//! Configuration: defaults, then `~/.config/redbg/config.toml`, then `REDBG_*` environment
//! variables, then CLI flags (PLAN.md Phase 0, in that precedence order).
//!
//! Every field has a working default. redbg must run correctly with no config file at all,
//! and a malformed config must produce a clear error rather than a panic or silent
//! fallback — a silently ignored setting is a bug report you never receive.

use redbg_model::{ErrorCode, RedbgError, Result};
use std::path::PathBuf;

use crate::paths::Location;

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub ui: Ui,
    pub storage: Storage,
    pub analysis: Analysis,
    pub external: External,
    pub llm: Llm,
    pub keys: Keys,
}

// A configuration struct is exactly the place where several independent booleans are the
// clearest representation; collapsing them into an enum or bitflags would obscure the TOML.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ui {
    pub theme: String,
    /// Box drawing off, for terminals that cannot render it.
    pub ascii: bool,
    /// Mouse capture steals native text selection, so it is toggleable at runtime (F12).
    pub mouse: bool,
    /// Side panel width as a fraction of the terminal.
    pub side_panel_ratio: f32,
    pub show_branch_arrows: bool,
    pub bytes: BytesColumn,
}

/// The raw instruction bytes shown to the left of each instruction, IDA-style.
///
/// Rendered in the dimmest slot in the theme so it reads like marginalia rather than
/// content, and the cursor never enters it: it is reference material you glance at, not
/// something you navigate through (PLAN.md §9.2).
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BytesColumn {
    pub show: bool,
    /// Bytes per line. x86 instructions reach 15 bytes, so the default of 8 keeps the
    /// column narrow enough to leave room for the disassembly.
    pub width: u8,
    pub overflow: BytesOverflow,
}

impl Default for BytesColumn {
    fn default() -> Self {
        Self {
            show: true,
            width: 8,
            overflow: BytesOverflow::Truncate,
        }
    }
}

/// What to do when an instruction has more bytes than the column is wide.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BytesOverflow {
    /// Show what fits and mark the rest with a single glyph.
    ///
    /// The default, because it keeps one instruction on one line. Wrapping breaks that
    /// invariant, and every navigation action in redbg — scrolling, jumping, xref
    /// following — is expressed in lines.
    #[default]
    Truncate,
    /// Continue on further lines, like IDA. Costs the one-line-per-instruction property.
    Wrap,
}

impl Default for Ui {
    fn default() -> Self {
        Self {
            theme: "redbg-dark".into(),
            ascii: false,
            mouse: true,
            side_panel_ratio: 0.38,
            show_branch_arrows: true,
            bytes: BytesColumn::default(),
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Storage {
    pub location: Location,
    /// Overrides `$REDBG_HOME` and `~/.redbg` when set.
    pub home: Option<PathBuf>,
    /// Cache eviction ceiling, in megabytes. User data is never counted or evicted.
    pub cache_cap_mb: u64,
    pub pseudocode_cap_mb: u64,
}

impl Default for Storage {
    fn default() -> Self {
        Self {
            location: Location::Home,
            home: None,
            cache_cap_mb: 2048,
            pseudocode_cap_mb: 512,
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Analysis {
    pub min_string_len: u32,
    pub entropy_window: u32,
    /// 0 means "one per core".
    pub workers: usize,
    /// Run the Ghidra batch export automatically when a binary is opened.
    pub ghidra_on_open: bool,
}

impl Default for Analysis {
    fn default() -> Self {
        Self {
            min_string_len: 4,
            entropy_window: 256,
            workers: 0,
            ghidra_on_open: false,
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct External {
    pub ghidra_dir: Option<PathBuf>,
    pub decompiler: String,
    pub timeout_secs: u64,
    /// Start decompiling as soon as a binary is opened, rather than waiting for `p`.
    ///
    /// Off by default because it spends tens of seconds and a JVM on a question the user
    /// may not be asking. On, for someone who always is: the result is cached, so the cost
    /// is paid once per binary and the pane is populated before they get to it.
    pub decompile_on_open: bool,
}

impl Default for External {
    fn default() -> Self {
        Self {
            ghidra_dir: None,
            decompiler: "ghidra".into(),
            timeout_secs: 600,
            decompile_on_open: false,
        }
    }
}

/// Offline by default. Reverse engineers work on malware, NDA'd code, and leaked firmware;
/// sending any of it to a third party must be a deliberate act (PLAN.md Phase 7).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Llm {
    pub enabled: bool,
    pub provider: String,
    pub model: String,
    /// Strip string literals before sending anything off-machine.
    pub redact_strings: bool,
}

impl Default for Llm {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: "none".into(),
            model: String::new(),
            redact_strings: false,
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Keys {
    /// `default` (vim-flavoured), `ida`, or `binja`.
    pub preset: String,
}

impl Default for Keys {
    fn default() -> Self {
        Self {
            preset: "default".into(),
        }
    }
}

impl Config {
    /// `~/.config/redbg/config.toml`, or `$REDBG_CONFIG`.
    pub fn default_path() -> Option<PathBuf> {
        if let Some(p) = std::env::var_os("REDBG_CONFIG") {
            return Some(PathBuf::from(p));
        }
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".config/redbg/config.toml"))
    }

    /// Load defaults, overlay the config file if present, then environment overrides.
    ///
    /// A missing file is not an error. A malformed one is: the alternative is running with
    /// settings the user believes are in effect but are not.
    pub fn load() -> Result<Self> {
        let mut cfg = match Self::default_path() {
            Some(path) if path.exists() => Self::from_file(&path)?,
            _ => Self::default(),
        };
        cfg.apply_env();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).map_err(|e| RedbgError::from(e).with_path(path))?;
        Self::from_toml(&text).map_err(|e| e.with_path(path))
    }

    pub fn from_toml(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|e| {
            RedbgError::new(ErrorCode::Session, format!("invalid config: {e}"))
                .with_hint("run `redbg config print` to see the effective defaults")
        })
    }

    fn apply_env(&mut self) {
        if let Some(v) = std::env::var_os("REDBG_HOME") {
            self.storage.home = Some(PathBuf::from(v));
        }
        if let Some(v) =
            std::env::var_os("REDBG_GHIDRA_DIR").or_else(|| std::env::var_os("GHIDRA_INSTALL_DIR"))
        {
            self.external.ghidra_dir = Some(PathBuf::from(v));
        }
        if let Ok(v) = std::env::var("REDBG_THEME") {
            self.ui.theme = v;
        }
        // Respected by convention, and by the accessibility requirements in PLAN.md §9.1.
        if std::env::var_os("NO_COLOR").is_some() {
            self.ui.theme = "mono".into();
        }
    }

    /// Reject settings that would produce a broken UI or a runaway analysis rather than
    /// silently clamping them: a config that does not do what it says is worse than one
    /// that refuses to load.
    pub fn validate(&self) -> Result<()> {
        let bad = |msg: String| RedbgError::new(ErrorCode::InvalidArgument, msg);
        if !(0.15..=0.75).contains(&self.ui.side_panel_ratio) {
            return Err(bad(format!(
                "ui.side_panel_ratio must be between 0.15 and 0.75, got {}",
                self.ui.side_panel_ratio
            )));
        }
        if self.analysis.min_string_len < 1 {
            return Err(bad("analysis.min_string_len must be at least 1".into()));
        }
        if !self.analysis.entropy_window.is_power_of_two() {
            return Err(bad(format!(
                "analysis.entropy_window must be a power of two, got {}",
                self.analysis.entropy_window
            )));
        }
        if self.ui.bytes.show && !(1..=24).contains(&self.ui.bytes.width) {
            return Err(bad(format!(
                "ui.bytes.width must be between 1 and 24, got {}",
                self.ui.bytes.width
            )));
        }
        if self.external.timeout_secs == 0 {
            return Err(bad("external.timeout_secs must be greater than zero".into()));
        }
        Ok(())
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| {
            RedbgError::new(ErrorCode::Session, format!("cannot serialise config: {e}"))
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn defaults_are_valid_and_offline() {
        let c = Config::default();
        assert!(c.validate().is_ok());
        assert!(
            !c.llm.enabled,
            "redbg must be offline until the user opts in"
        );
        assert_eq!(c.llm.provider, "none");
        assert_eq!(c.storage.location, Location::Home);
    }

    #[test]
    fn partial_config_keeps_defaults_for_everything_else() {
        let c = Config::from_toml("[ui]\ntheme = \"mono\"\n").unwrap();
        assert_eq!(c.ui.theme, "mono");
        assert!((c.ui.side_panel_ratio - Ui::default().side_panel_ratio).abs() < f32::EPSILON);
        assert_eq!(c.analysis.min_string_len, 4);
    }

    #[test]
    fn unknown_keys_are_rejected_not_ignored() {
        // A typo'd key that is silently dropped is a setting the user thinks is applied.
        let err = Config::from_toml("[ui]\nthemee = \"mono\"\n");
        assert!(err.is_err());
    }

    #[test]
    fn invalid_values_are_refused() {
        let c = Config::from_toml("[ui]\nside_panel_ratio = 0.95\n").unwrap();
        assert!(c.validate().is_err());
        let c = Config::from_toml("[analysis]\nentropy_window = 100\n").unwrap();
        assert!(c.validate().is_err());
        let c = Config::from_toml("[external]\ntimeout_secs = 0\n").unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn bytes_column_defaults_match_the_documented_behaviour() {
        let c = Config::default();
        assert!(c.ui.bytes.show);
        assert_eq!(c.ui.bytes.width, 8);
        assert_eq!(c.ui.bytes.overflow, BytesOverflow::Truncate);
    }

    #[test]
    fn bytes_column_can_be_turned_off_or_widened() {
        let c = Config::from_toml("[ui.bytes]\nshow = false\n").unwrap();
        assert!(!c.ui.bytes.show);
        let c = Config::from_toml("[ui.bytes]\nwidth = 16\noverflow = \"wrap\"\n").unwrap();
        assert_eq!(c.ui.bytes.width, 16);
        assert_eq!(c.ui.bytes.overflow, BytesOverflow::Wrap);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn round_trips_through_toml() {
        let c = Config::default();
        let text = c.to_toml().unwrap();
        let back = Config::from_toml(&text).unwrap();
        assert_eq!(back.ui.theme, c.ui.theme);
        assert_eq!(back.analysis.entropy_window, c.analysis.entropy_window);
    }
}
