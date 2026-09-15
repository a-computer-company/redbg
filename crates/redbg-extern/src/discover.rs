//! Finding the tools redbg can drive, and saying plainly what is lost without each.
//!
//! Both `redbg doctor` and `cargo xtask doctor` render this survey. They share the code so
//! that the report a user sees and the report a developer sees cannot drift apart.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A tool redbg knows how to use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tool {
    Ghidra,
    Ida,
    Java,
    Binwalk,
    Radare2,
    Upx,
    Lldb,
    Objdump,
    /// The system assembler, for turning a typed instruction back into bytes.
    Assembler,
}

impl Tool {
    pub const ALL: [Self; 9] = [
        Self::Ghidra,
        Self::Ida,
        Self::Java,
        Self::Binwalk,
        Self::Radare2,
        Self::Upx,
        Self::Lldb,
        Self::Objdump,
        Self::Assembler,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Ghidra => "ghidra",
            Self::Ida => "ida",
            Self::Java => "java",
            Self::Binwalk => "binwalk",
            Self::Radare2 => "radare2",
            Self::Upx => "upx",
            Self::Lldb => "lldb",
            Self::Objdump => "objdump",
            Self::Assembler => "as",
        }
    }

    /// What stops working without it. Specific, because "not found" on its own tells a user
    /// nothing about whether they should care.
    pub const fn degrades(self) -> &'static str {
        match self {
            Self::Ghidra => "pseudocode, and Ghidra's function/symbol/xref analysis",
            Self::Ida => "pseudocode from Hex-Rays, as a selectable alternative to Ghidra",
            Self::Java => "Ghidra itself, which needs a JRE 17 or newer",
            Self::Binwalk => "carving, embedded-file detection, and extraction",
            Self::Radare2 => "radare2 as a selectable disassembly and pseudocode provider",
            Self::Upx => "automatic unpacking of UPX-packed binaries",
            Self::Lldb => "the interactive debugger (not built yet)",
            Self::Objdump => "differential disassembly tests (development only)",
            Self::Assembler => "assembling a typed instruction; patching by raw bytes still works",
        }
    }

    pub const fn install_hint(self) -> &'static str {
        match self {
            Self::Ghidra => "download from ghidra-sre.org, or set REDBG_GHIDRA_DIR",
            Self::Ida => "install IDA Pro with Hex-Rays, or set REDBG_IDA_DIR",
            Self::Java => "brew install openjdk@21",
            Self::Binwalk => "brew install binwalk",
            Self::Radare2 => "brew install radare2",
            Self::Upx => "brew install upx",
            Self::Lldb => "install the Xcode command line tools",
            Self::Objdump => "brew install binutils",
            Self::Assembler => "install the Xcode command line tools, or binutils",
        }
    }

    /// Nothing here is required: redbg's core — load, disassemble, navigate, strings,
    /// functions, xrefs, data flow — is entirely self-contained. External tools only add
    /// capabilities on top.
    pub const fn is_required(self) -> bool {
        false
    }

    const fn version_args(self) -> &'static [&'static str] {
        match self {
            Self::Java => &["-version"],
            Self::Radare2 => &["-v"],
            // `as --version` assembles from stdin on some toolchains; `-v` only prints.
            Self::Assembler => &["-v", "--version"],
            _ => &["--version"],
        }
    }
}

#[derive(Clone, Debug)]
pub struct ToolStatus {
    pub tool: Tool,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
}

impl ToolStatus {
    pub const fn is_available(&self) -> bool {
        self.path.is_some()
    }
}

/// Probe every tool. Each probe is bounded by running the binary once with a version flag;
/// no tool is trusted to be fast, but none of these ever hang in practice.
pub fn survey() -> Vec<ToolStatus> {
    Tool::ALL.iter().map(|t| probe(*t)).collect()
}

pub fn probe(tool: Tool) -> ToolStatus {
    // Neither of these is on `PATH`: both are unpacked directories located by their own
    // rules, and the path reported is the installation rather than an executable.
    let located = match tool {
        Tool::Ghidra => Some(find_ghidra()),
        Tool::Ida => Some(find_ida()),
        _ => None,
    };
    if let Some(found) = located {
        return ToolStatus {
            tool,
            path: found.as_ref().map(|(p, _)| p.clone()),
            version: found.map(|(_, v)| v),
        };
    }
    let Some(path) = which(tool.name()) else {
        return ToolStatus {
            tool,
            path: None,
            version: None,
        };
    };
    let version = Command::new(&path)
        .args(tool.version_args())
        .output()
        .ok()
        .and_then(|out| {
            // Several of these print their banner on stderr.
            let text = if out.stdout.is_empty() {
                out.stderr
            } else {
                out.stdout
            };
            String::from_utf8_lossy(&text)
                .lines()
                .next()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
        });
    ToolStatus {
        tool,
        path: Some(path),
        version,
    }
}

/// Locate a Ghidra installation.
///
/// Ghidra is not on `PATH`; it is an unpacked directory, and several versions commonly sit
/// side by side. The newest wins, and the choice is deterministic — two installs must never
/// produce two different answers between runs, or cached decompilation silently mixes
/// output from different versions.
pub fn find_ghidra() -> Option<(PathBuf, String)> {
    for var in ["REDBG_GHIDRA_DIR", "GHIDRA_INSTALL_DIR"] {
        if let Some(dir) = std::env::var_os(var) {
            let path = PathBuf::from(dir);
            if is_ghidra_dir(&path) {
                let v = ghidra_version(&path).unwrap_or_else(|| "unknown".into());
                return Some((path, v));
            }
        }
    }

    let mut candidates: Vec<(Vec<u32>, PathBuf, String)> = Vec::new();
    for root in search_roots() {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !entry.file_name().to_string_lossy().starts_with("ghidra") || !is_ghidra_dir(&path) {
                continue;
            }
            let version = ghidra_version(&path).unwrap_or_else(|| "unknown".into());
            candidates.push((version_key(&version), path, version));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    candidates.pop().map(|(_, path, version)| (path, version))
}

/// Where an unpacked tool is looked for, in the absence of anything on `PATH`.
fn search_roots() -> [PathBuf; 4] {
    [
        PathBuf::from("/Applications"),
        PathBuf::from("/opt"),
        PathBuf::from("/usr/local"),
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default(),
    ]
}

/// The headless entry point, which is what redbg actually drives.
pub fn analyze_headless(ghidra_dir: &Path) -> PathBuf {
    ghidra_dir.join("support/analyzeHeadless")
}

fn is_ghidra_dir(p: &Path) -> bool {
    analyze_headless(p).is_file()
}

fn ghidra_version(p: &Path) -> Option<String> {
    // application.properties is authoritative; the directory name is a fallback for
    // installs that have been renamed.
    if let Ok(text) = std::fs::read_to_string(p.join("Ghidra/application.properties")) {
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("application.version=") {
                return Some(v.trim().to_string());
            }
        }
    }
    let name = p.file_name()?.to_string_lossy();
    let v = name
        .trim_start_matches("ghidra_")
        .trim_end_matches("_PUBLIC")
        .to_string();
    (!v.is_empty()).then_some(v)
}

/// Locate an IDA installation.
///
/// Like Ghidra, IDA is an unpacked directory rather than something on `PATH`, several
/// versions commonly sit side by side, and the newest wins deterministically — two installs
/// must never produce two different answers between runs, or cached decompilation silently
/// mixes output from different versions.
///
/// On macOS the installation is an application bundle, so the path returned is the `.app`
/// and the executables live inside it.
pub fn find_ida() -> Option<(PathBuf, String)> {
    for var in ["REDBG_IDA_DIR", "IDADIR"] {
        if let Some(dir) = std::env::var_os(var) {
            let path = PathBuf::from(dir);
            if is_ida_dir(&path) {
                let v = bundle_version(&path).unwrap_or_else(|| "unknown".into());
                return Some((path, v));
            }
        }
    }

    let mut candidates: Vec<(Vec<u32>, PathBuf, String)> = Vec::new();
    for root in search_roots() {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            // `IDA Professional 9.1.app`, `idapro-9.1`, `ida-8.4`: the case varies with the
            // platform, the prefix does not.
            if !entry
                .file_name()
                .to_string_lossy()
                .to_lowercase()
                .starts_with("ida")
                || !is_ida_dir(&path)
            {
                continue;
            }
            let version = bundle_version(&path).unwrap_or_else(|| "unknown".into());
            candidates.push((version_key(&version), path, version));
        }
    }
    if candidates.is_empty() {
        // Somebody who put `idat` on `PATH` meant it to be found.
        let on_path = ["idat64", "idat"].iter().find_map(|n| which(n))?;
        let dir = bundle_root(on_path.parent()?);
        let version = bundle_version(&dir).unwrap_or_else(|| "unknown".into());
        return Some((dir, version));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    candidates.pop().map(|(_, path, version)| (path, version))
}

/// The headless entry point, which is what redbg actually drives.
///
/// IDA 9 dropped the 32/64 split and ships one `idat`; before it, `idat` addresses 32-bit
/// databases only and `idat64` handles both, so `idat64` is preferred where both exist.
/// The GUI `ida` is no use here and IDA Free ships neither of these nor `IDAPython`.
pub fn idat(ida_dir: &Path) -> Option<PathBuf> {
    for dir in [ida_dir.to_path_buf(), ida_dir.join("Contents/MacOS")] {
        for name in ["idat64", "idat"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn is_ida_dir(p: &Path) -> bool {
    idat(p).is_some()
}

/// An application bundle's root, given the directory its executables sit in.
fn bundle_root(dir: &Path) -> PathBuf {
    let inside_bundle = dir.file_name().is_some_and(|n| n == "MacOS")
        && dir
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|n| n == "Contents");
    if inside_bundle && let Some(root) = dir.parent().and_then(Path::parent) {
        return root.to_path_buf();
    }
    dir.to_path_buf()
}

/// An installed tool's version, for an unpacked directory or a macOS application bundle.
fn bundle_version(p: &Path) -> Option<String> {
    // `Info.plist` is authoritative, and more precise than the bundle name: 9.1 and
    // 9.1.250226 are one install to a human and two caches to redbg.
    if let Ok(text) = std::fs::read_to_string(p.join("Contents/Info.plist"))
        && let Some(v) = plist_string(&text, "CFBundleShortVersionString")
    {
        return Some(v);
    }
    let name = p.file_name()?.to_string_lossy().to_string();
    trailing_version(name.strip_suffix(".app").unwrap_or(&name))
}

/// The `<string>` that follows a `<key>` in an XML plist. IDA ships a plain-text one, so
/// this reads it directly rather than taking on a plist parser for one field.
fn plist_string(text: &str, key: &str) -> Option<String> {
    let after = text.split_once(&format!("<key>{key}</key>"))?.1;
    let rest = after.get(after.find("<string>")? + "<string>".len()..)?;
    Some(rest.get(..rest.find("</string>")?)?.trim().to_string())
}

/// The version at the end of a directory name: `IDA Professional 9.1` is `9.1`.
fn trailing_version(name: &str) -> Option<String> {
    let tail: String = name
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let version = tail
        .chars()
        .rev()
        .collect::<String>()
        .trim_matches('.')
        .to_string();
    version
        .chars()
        .any(|c| c.is_ascii_digit())
        .then_some(version)
}

/// Locate a Binary Ninja installation.
///
/// redbg has no Binary Ninja provider yet; this exists so the setup wizard can tell a user
/// who has it that redbg found it and still cannot drive it, which is a more useful answer
/// than silence.
pub fn find_binaryninja() -> Option<(PathBuf, String)> {
    for var in ["REDBG_BINARYNINJA_DIR", "BN_INSTALL_DIR"] {
        if let Some(dir) = std::env::var_os(var) {
            let path = PathBuf::from(dir);
            if binaryninja_core(&path).is_some() {
                let v = bundle_version(&path).unwrap_or_else(|| "unknown".into());
                return Some((path, v));
            }
        }
    }

    let mut candidates: Vec<(Vec<u32>, PathBuf, String)> = Vec::new();
    for root in search_roots() {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            // `Binary Ninja.app` on macOS, `binaryninja` on Linux.
            let name = entry.file_name().to_string_lossy().to_lowercase();
            let looks_right = name.starts_with("binaryninja") || name.starts_with("binary ninja");
            if !looks_right || binaryninja_core(&path).is_none() {
                continue;
            }
            let version = bundle_version(&path).unwrap_or_else(|| "unknown".into());
            candidates.push((version_key(&version), path, version));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    candidates.pop().map(|(_, path, version)| (path, version))
}

/// The Binary Ninja executable inside an installation, if there is one.
pub fn binaryninja_core(install: &Path) -> Option<PathBuf> {
    for dir in [install.to_path_buf(), install.join("Contents/MacOS")] {
        for name in ["binaryninja", "binaryninja.exe"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Split a version into comparable components. Unparseable parts sort as 0 rather than
/// failing, so an oddly named install still ranks below a well-formed newer one.
fn version_key(v: &str) -> Vec<u32> {
    v.split(['.', '-', '_'])
        .map(|p| p.parse::<u32>().unwrap_or(0))
        .collect()
}

/// Find an executable on `PATH`.
pub fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        let candidate = dir.join(name);
        candidate.is_file().then_some(candidate)
    })
}

/// Render the survey as plain text. `color` emits ANSI; pass `false` when piped.
pub fn render(statuses: &[ToolStatus], color: bool) -> String {
    use std::fmt::Write as _;

    let style = Style::new(color);
    let width = statuses
        .iter()
        .map(|s| s.tool.name().len())
        .max()
        .unwrap_or(8);
    let mut out = String::new();
    let _ = writeln!(out, "\n{}redbg environment{}\n", style.bold, style.reset);

    let mut sorted: Vec<&ToolStatus> = statuses.iter().collect();
    sorted.sort_by_key(|s| !s.is_available());

    for status in sorted {
        let name = status.tool.name();
        if let Some(path) = &status.path {
            let version = status.version.as_deref().unwrap_or("(version unknown)");
            let _ = writeln!(
                out,
                "  {}✓{} {name:<width$}  {version}  {}{}{}",
                style.green,
                style.reset,
                style.dim,
                path.display(),
                style.reset
            );
        } else {
            let (mark, glyph) = if status.tool.is_required() {
                (style.red, "✗")
            } else {
                (style.yellow, "○")
            };
            let _ = writeln!(
                out,
                "  {mark}{glyph}{} {name:<width$}  not found",
                style.reset
            );
            let _ = writeln!(
                out,
                "      {}without it: {}{}",
                style.dim,
                status.tool.degrades(),
                style.reset
            );
            let _ = writeln!(
                out,
                "      {}install:    {}{}",
                style.dim,
                status.tool.install_hint(),
                style.reset
            );
        }
    }
    out
}

/// ANSI escapes, or empty strings when colour is off. Keeping them in one place is what
/// makes `render` readable enough to check by eye.
struct Style {
    dim: &'static str,
    reset: &'static str,
    green: &'static str,
    yellow: &'static str,
    red: &'static str,
    bold: &'static str,
}

impl Style {
    const fn new(color: bool) -> Self {
        if color {
            Self {
                dim: "\x1b[2m",
                reset: "\x1b[0m",
                green: "\x1b[32m",
                yellow: "\x1b[33m",
                red: "\x1b[31m",
                bold: "\x1b[1m",
            }
        } else {
            Self {
                dim: "",
                reset: "",
                green: "",
                yellow: "",
                red: "",
                bold: "",
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_keys_order_numerically_not_lexically() {
        // "11.0.3" must sort below "12.0"; a string compare gets this backwards, which
        // would silently select the older Ghidra.
        assert!(version_key("11.0.3") < version_key("12.0"));
        assert!(version_key("9.2") < version_key("10.1"));
        assert!(version_key("12.0") < version_key("12.0.1"));
    }

    #[test]
    fn unparseable_version_parts_do_not_panic() {
        assert_eq!(version_key("nightly-beta"), vec![0, 0]);
        assert_eq!(version_key(""), vec![0]);
    }

    #[test]
    fn which_finds_a_tool_that_certainly_exists() {
        assert!(which("sh").is_some());
        assert!(which("definitely-not-a-real-tool-xyzzy").is_none());
    }

    #[test]
    fn render_is_plain_without_color() {
        let statuses = vec![ToolStatus {
            tool: Tool::Upx,
            path: None,
            version: None,
        }];
        let text = render(&statuses, false);
        assert!(!text.contains('\x1b'), "no escapes when color is off");
        assert!(text.contains("without it:"));
        assert!(text.contains("brew install upx"));
    }

    #[test]
    fn an_ida_version_comes_from_the_bundle_before_its_name() {
        // 9.1 and 9.1.250226 are one install to a human and two caches to redbg, so the
        // more precise answer wins where there is one.
        let plist = concat!(
            "<key>CFBundleName</key>\n  <string>IDA Pro</string>\n",
            "  <key>CFBundleShortVersionString</key>\n  <string>9.1.250226</string>\n",
        );
        assert_eq!(
            plist_string(plist, "CFBundleShortVersionString").unwrap_or_default(),
            "9.1.250226"
        );
        assert!(plist_string(plist, "CFBundleVersion").is_none());
        assert!(plist_string("", "CFBundleShortVersionString").is_none());
    }

    #[test]
    fn ida_directory_names_give_up_their_version() {
        assert_eq!(
            trailing_version("IDA Professional 9.1").as_deref(),
            Some("9.1")
        );
        assert_eq!(trailing_version("idapro-9.1").as_deref(), Some("9.1"));
        assert_eq!(trailing_version("ida-8.4").as_deref(), Some("8.4"));
        // Nothing version-shaped is better reported as unknown than as a wrong key.
        assert_eq!(trailing_version("ida"), None);
        assert_eq!(trailing_version(""), None);
        // Ordering still has to be numeric, or an upgrade silently keeps the old cache.
        assert!(version_key("9.1") < version_key("9.1.250226"));
        assert!(version_key("8.4") < version_key("9.1"));
    }

    #[test]
    fn an_app_bundles_root_is_found_from_its_executables() {
        assert_eq!(
            bundle_root(Path::new(
                "/Applications/IDA Professional 9.1.app/Contents/MacOS"
            )),
            PathBuf::from("/Applications/IDA Professional 9.1.app")
        );
        // A plain Unix install is already its own root.
        assert_eq!(
            bundle_root(Path::new("/opt/idapro-9.1")),
            PathBuf::from("/opt/idapro-9.1")
        );
    }

    #[test]
    fn an_installed_ida_offers_a_headless_binary() {
        // The GUI `ida` is no use to redbg, so discovery only accepts an installation that
        // has `idat` — which is what makes "found" mean "drivable".
        if let Some((install, version)) = find_ida() {
            assert!(idat(&install).is_some_and(|p| p.is_file()));
            assert!(!version.is_empty());
        }
    }

    #[test]
    fn survey_covers_every_known_tool() {
        assert_eq!(survey().len(), Tool::ALL.len());
    }
}
