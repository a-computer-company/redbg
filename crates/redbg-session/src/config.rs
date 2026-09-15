//! Configuration: defaults, then `~/.config/redbg/config.toml`, then the nearest
//! `.redbg.toml` above the working directory, then `REDBG_*` environment variables, then CLI
//! flags (PLAN.md Phase 0, in that precedence order).
//!
//! The two files layer rather than replace: a project that only wants a different decompiler
//! says so in three lines and inherits everything else from the user's own settings.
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
    /// Side panel width as a fraction of the terminal.
    pub side_panel_ratio: f32,
    /// Whether choosing a row in the side panel hands focus to the listing.
    ///
    /// Off by default. Choosing a string still takes the listing to it either way; this is
    /// only about where the keyboard ends up. Walking a list of twenty thousand strings and
    /// looking at each in the listing is one gesture, and having to press Tab back into the
    /// panel after every one of them makes it twenty thousand.
    pub panel_selection_focuses_listing: bool,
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
            side_panel_ratio: 0.38,
            panel_selection_focuses_listing: false,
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
    pub ida_dir: Option<PathBuf>,
    pub binaryninja_dir: Option<PathBuf>,
    /// Which decompiler produces pseudocode. Empty until `redbg setup` has been run.
    ///
    /// Never inferred from what happens to be installed: the tool named here is the tool
    /// used, or redbg says it cannot (Law 9).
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
            ida_dir: None,
            binaryninja_dir: None,
            decompiler: String::new(),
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

/// Settings earlier versions had and this one does not.
///
/// Dropped rather than refused. Every other unknown key is an error, because it is almost
/// always a typo in a setting the user meant to change — but a key redbg itself used to
/// write is a config file that has outlived the feature it describes, and refusing to start
/// over one would be a poor way to deliver an upgrade. The next save leaves it out.
const RETIRED: [(&str, &str); 1] = [("ui", "mouse")];

fn drop_retired(table: &mut toml::Table) {
    for (section, key) in RETIRED {
        if let Some(section) = table.get_mut(section).and_then(toml::Value::as_table_mut) {
            section.remove(key);
        }
    }
}

impl Config {
    /// The name a project drops beside its work to override the user's settings.
    pub const PROJECT_FILE: &'static str = ".redbg.toml";

    /// `~/.config/redbg/config.toml`, or `$REDBG_CONFIG`.
    pub fn default_path() -> Option<PathBuf> {
        if let Some(p) = std::env::var_os("REDBG_CONFIG") {
            return Some(PathBuf::from(p));
        }
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".config/redbg/config.toml"))
    }

    /// Whether the user has ever chosen their settings.
    ///
    /// The absence of the file is what makes a run the first one, which is what the setup
    /// wizard keys off. A file that exists but is empty counts as configured: the user has
    /// been asked, and answering "the defaults are fine" is an answer.
    pub fn is_configured() -> bool {
        Self::default_path().is_some_and(|p| p.exists())
    }

    /// The nearest `.redbg.toml` at or above the working directory.
    ///
    /// Walking up rather than looking only in the working directory is what lets one file at
    /// the root of a project apply to every directory inside it.
    pub fn project_path() -> Option<PathBuf> {
        let mut dir = std::env::current_dir().ok()?;
        loop {
            let candidate = dir.join(Self::PROJECT_FILE);
            if candidate.is_file() {
                return Some(candidate);
            }
            if !dir.pop() {
                return None;
            }
        }
    }

    /// Load defaults, overlay the user's file, then the project's, then the environment.
    ///
    /// A missing file is not an error. A malformed one is: the alternative is running with
    /// settings the user believes are in effect but are not.
    pub fn load() -> Result<Self> {
        let mut merged = toml::Table::new();
        for path in [Self::default_path(), Self::project_path()]
            .into_iter()
            .flatten()
        {
            if !path.exists() {
                continue;
            }
            merge(&mut merged, read_table(&path)?);
        }
        let mut cfg = Self::from_table(merged)?;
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
        let table: toml::Table = toml::from_str(text).map_err(|e| {
            RedbgError::new(ErrorCode::Session, format!("invalid config: {e}"))
                .with_hint("run `redbg config print` to see the effective defaults")
        })?;
        Self::from_table(table)
    }

    fn from_table(mut table: toml::Table) -> Result<Self> {
        drop_retired(&mut table);
        toml::Table::try_into(table).map_err(|e| {
            RedbgError::new(ErrorCode::Session, format!("invalid config: {e}"))
                .with_hint("run `redbg config print` to see the effective defaults")
        })
    }

    /// Write the configuration, creating the directory if it is not there yet.
    ///
    /// Written to a temporary file and renamed, so an interrupted save leaves the previous
    /// settings intact rather than a half-written file that will not parse (Law 8).
    pub fn save(&self, path: &std::path::Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| RedbgError::from(e).with_path(parent))?;
        }
        let temp = path.with_extension("toml.new");
        std::fs::write(&temp, self.to_toml()?).map_err(|e| RedbgError::from(e).with_path(&temp))?;
        std::fs::rename(&temp, path).map_err(|e| RedbgError::from(e).with_path(path))
    }

    /// Set one `[section] key = "value"` in the user's own config file.
    ///
    /// Surgical rather than writing the loaded configuration back. The config in memory has
    /// the project `.redbg.toml` and every `REDBG_*` override already folded into it, so
    /// saving *that* would bake one project's choice into the global file for good. Editing
    /// the file's own
    /// table instead changes the one key, leaves every other line as the user wrote it, and
    /// leaves keys they never set absent so later changes to the defaults still reach them.
    ///
    /// The result is parsed before it is written: a settings file that will not load is worse
    /// than one that never changed.
    ///
    /// # Errors
    /// When the home directory cannot be determined, the existing file will not parse, or the
    /// write fails.
    pub fn set_user_value(section: &str, key: &str, value: &str) -> Result<PathBuf> {
        let path = Self::default_path().ok_or_else(|| {
            RedbgError::new(
                ErrorCode::Session,
                "cannot determine where the configuration lives",
            )
            .with_hint("set $REDBG_CONFIG, or $HOME")
        })?;
        Self::set_value_in(&path, section, key, value)?;
        Ok(path)
    }

    /// [`Self::set_user_value`] against a named file.
    ///
    /// # Errors
    /// When the existing file will not parse, the result would not load, or the write fails.
    pub fn set_value_in(
        path: &std::path::Path,
        section: &str,
        key: &str,
        value: &str,
    ) -> Result<()> {
        let mut table = if path.exists() {
            read_table(path)?
        } else {
            toml::Table::new()
        };
        let entry = table
            .entry(section.to_string())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        let Some(section_table) = entry.as_table_mut() else {
            return Err(RedbgError::new(
                ErrorCode::Session,
                format!("[{section}] in the config file is not a section"),
            )
            .with_path(path));
        };
        section_table.insert(key.to_string(), toml::Value::String(value.to_string()));

        // Refuse to write something that would not load next time.
        Self::from_table(table.clone())?.validate()?;

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| RedbgError::from(e).with_path(parent))?;
        }
        let temp = path.with_extension("toml.new");
        std::fs::write(
            &temp,
            toml::to_string_pretty(&table).map_err(|e| {
                RedbgError::new(ErrorCode::Session, format!("cannot serialise config: {e}"))
            })?,
        )
        .map_err(|e| RedbgError::from(e).with_path(&temp))?;
        std::fs::rename(&temp, path).map_err(|e| RedbgError::from(e).with_path(path))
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
        if let Some(v) = std::env::var_os("REDBG_IDA_DIR").or_else(|| std::env::var_os("IDADIR")) {
            self.external.ida_dir = Some(PathBuf::from(v));
        }
        if let Some(v) = std::env::var_os("REDBG_BINARYNINJA_DIR") {
            self.external.binaryninja_dir = Some(PathBuf::from(v));
        }
        // The theme is deliberately not settable from the environment. It is a preference
        // that belongs in the config file, where changing it once makes it stick; an env var
        // would silently outrank what the settings dialog just saved. `NO_COLOR` is still
        // honoured (PLAN.md §9.1), but as a render-time override rather than by rewriting the
        // preference — see `Theme::resolve`.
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

fn read_table(path: &std::path::Path) -> Result<toml::Table> {
    let text = std::fs::read_to_string(path).map_err(|e| RedbgError::from(e).with_path(path))?;
    text.parse::<toml::Table>().map_err(|e| {
        RedbgError::new(ErrorCode::Session, format!("invalid config: {e}")).with_path(path)
    })
}

/// Overlay `overlay` onto `base`, section by section.
///
/// Recursive rather than a whole-table replace: a project file that sets one key under
/// `[external]` must keep the user's other `[external]` keys, not blank them.
fn merge(base: &mut toml::Table, overlay: toml::Table) {
    for (key, value) in overlay {
        match (base.get_mut(&key), value) {
            (Some(toml::Value::Table(existing)), toml::Value::Table(new)) => {
                merge(existing, new);
            }
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// A config written by an older redbg still loads. Refusing to start over a setting
    /// redbg itself wrote, and has since retired, would be a poor way to deliver an
    /// upgrade — and it is the user's whole configuration that stops working, not just the
    /// retired line.
    #[test]
    fn a_setting_that_no_longer_exists_is_dropped_rather_than_fatal() {
        let c = Config::from_toml("[ui]\nmouse = true\ntheme = \"nord\"\n")
            .expect("a retired key must not stop the file loading");
        assert_eq!(c.ui.theme, "nord", "the rest of the section still applies");

        // A real typo is still an error: that is a setting the user meant to change and
        // silently ignoring it would leave them wondering why nothing happened.
        assert!(Config::from_toml("[ui]\nthme = \"nord\"\n").is_err());
    }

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
    fn a_project_file_overrides_one_key_without_blanking_its_neighbours() {
        // The whole point of layering: three lines in a project say "use Ghidra here" and
        // everything else still comes from the user's own settings.
        let mut user: toml::Table = r#"
            [external]
            decompiler = "ida"
            ida_dir = "/Applications/IDA.app"
            timeout_secs = 900
        "#
        .parse()
        .unwrap();
        let project: toml::Table = "[external]\ndecompiler = \"ghidra\"\n".parse().unwrap();
        merge(&mut user, project);

        let cfg = Config::from_table(user).unwrap();
        assert_eq!(cfg.external.decompiler, "ghidra", "the project wins");
        assert_eq!(
            cfg.external.ida_dir.as_deref(),
            Some(std::path::Path::new("/Applications/IDA.app")),
            "a sibling key in the same section must survive"
        );
        assert_eq!(cfg.external.timeout_secs, 900);
    }

    #[test]
    fn merging_reaches_nested_sections() {
        let mut base: toml::Table = "[ui.bytes]\nshow = true\nwidth = 8\n".parse().unwrap();
        merge(&mut base, "[ui.bytes]\nwidth = 4\n".parse().unwrap());
        let cfg = Config::from_table(base).unwrap();
        assert!(cfg.ui.bytes.show, "untouched keys survive at any depth");
        assert_eq!(cfg.ui.bytes.width, 4);
    }

    #[test]
    fn no_decompiler_is_chosen_until_someone_chooses_one() {
        // Law 9 starts here: with no config there is no provider, and redbg must not read
        // that as permission to pick whichever tool is installed.
        assert!(Config::default().external.decompiler.is_empty());
    }

    #[test]
    fn saving_creates_the_directory_and_reads_back_identically() {
        let dir = std::env::temp_dir().join(format!("redbg-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested/config.toml");

        let mut cfg = Config::default();
        cfg.external.decompiler = "ida".into();
        cfg.external.ida_dir = Some(PathBuf::from("/Applications/IDA Professional 9.1.app"));
        cfg.save(&path).unwrap();

        let read = Config::from_file(&path).unwrap();
        assert_eq!(read.external.decompiler, "ida");
        assert_eq!(read.external.ida_dir, cfg.external.ida_dir);
        // The temporary file the atomic write used must not be left behind.
        assert!(!path.with_extension("toml.new").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A scratch config path, isolated per test by name.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("redbg-cfg-{}-{name}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir.join("config.toml")
    }

    #[test]
    fn setting_one_value_leaves_every_other_line_alone() {
        let path = scratch("surgical");
        std::fs::write(
            &path,
            "[ui]\ntheme = \"dark\"\nascii = true\n\n[external]\ndecompiler = \"ida\"\n",
        )
        .unwrap();

        Config::set_value_in(&path, "ui", "theme", "monokai").unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        let back = Config::from_file(&path).unwrap();
        assert_eq!(back.ui.theme, "monokai", "the key changed");
        assert!(back.ui.ascii, "a sibling key survived");
        assert_eq!(back.external.decompiler, "ida", "another section survived");
        // Keys the user never set stay absent, so later changes to the defaults still reach
        // them — a whole-config rewrite would have frozen every default into the file.
        assert!(
            !text.contains("side_panel_ratio"),
            "untouched defaults must not be written out:\n{text}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn setting_a_value_creates_the_file_when_there_is_none() {
        let path = scratch("create");
        let _ = std::fs::remove_file(&path);
        Config::set_value_in(&path, "ui", "theme", "nord").unwrap();
        assert_eq!(Config::from_file(&path).unwrap().ui.theme, "nord");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_write_that_would_not_load_is_refused() {
        // Better to leave the settings as they were than to leave a file redbg cannot read.
        let path = scratch("invalid");
        let _ = std::fs::remove_file(&path);
        assert!(Config::set_value_in(&path, "ui", "side_panel_ratio", "0.99").is_err());
        assert!(!path.exists(), "nothing was written");
    }

    #[test]
    fn the_theme_survives_a_round_trip_through_the_file() {
        let path = scratch("roundtrip");
        let _ = std::fs::remove_file(&path);
        for theme in ["monokai-black", "zenburn", "matrix"] {
            Config::set_value_in(&path, "ui", "theme", theme).unwrap();
            assert_eq!(Config::from_file(&path).unwrap().ui.theme, theme);
        }
        let _ = std::fs::remove_file(&path);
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
