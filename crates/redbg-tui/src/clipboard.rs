//! Putting text on the system clipboard.
//!
//! By shelling out rather than by linking a clipboard crate. The platform tools are
//! everywhere a desktop is, the data leaving redbg is a short string the user asked for,
//! and the alternative is an X11/Wayland/AppKit dependency in a program whose entire point
//! is to be a fast terminal binary.
//!
//! When there is no tool to shell out to, it says which ones it looked for. A clipboard
//! that silently does nothing is worse than one that is missing: the user walks away
//! believing they have the value.

use std::io::Write;
use std::process::{Command, Stdio};

/// The candidates, in the order they are tried, with the arguments each needs.
const TOOLS: [(&str, &[&str]); 5] = [
    ("pbcopy", &[]),
    ("wl-copy", &[]),
    ("xclip", &["-selection", "clipboard"]),
    ("xsel", &["--clipboard", "--input"]),
    ("clip.exe", &[]),
];

/// The same platforms, reading rather than writing.
///
/// A separate list because the tools are not symmetric: `pbcopy` reads with `pbpaste`, and
/// the X11 pair need a flag to output rather than a different name.
const READERS: [(&str, &[&str]); 5] = [
    ("pbpaste", &[]),
    ("wl-paste", &["--no-newline"]),
    ("xclip", &["-selection", "clipboard", "-o"]),
    ("xsel", &["--clipboard", "--output"]),
    (
        "powershell.exe",
        &["-NoProfile", "-Command", "Get-Clipboard"],
    ),
];

/// Copy `text`, returning the tool that took it.
pub fn copy(text: &str) -> Result<&'static str, String> {
    for (tool, args) in TOOLS {
        let spawned = Command::new(tool)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = spawned else {
            continue; // not installed; try the next one
        };
        let written = child
            .stdin
            .take()
            .map(|mut pipe| pipe.write_all(text.as_bytes()));
        // A tool that started and then failed is a real failure, not a reason to try the
        // next one: reporting the second tool's absence would hide the first tool's error.
        let finished = child.wait();
        return match (written, finished) {
            (Some(Ok(())), Ok(status)) if status.success() => Ok(tool),
            (Some(Err(e)), _) | (_, Err(e)) => Err(format!("{tool}: {e}")),
            (_, Ok(status)) => Err(format!("{tool} exited with {status}")),
        };
    }
    Err(missing(&TOOLS))
}

/// Read the clipboard, for pasting into a box that is being typed into.
///
/// The terminal's own paste — Cmd-V, Ctrl-Shift-V — never reaches this: it arrives as a
/// bracketed-paste event and is handled there. This is for `Ctrl-V` typed inside redbg,
/// where the terminal passes the key through rather than acting on it.
pub fn paste() -> Result<String, String> {
    for (tool, args) in READERS {
        let out = Command::new(tool)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        let Ok(out) = out else {
            continue; // not installed; try the next one
        };
        if !out.status.success() {
            return Err(format!("{tool} exited with {}", out.status));
        }
        return String::from_utf8(out.stdout)
            .map_err(|_| format!("{tool} returned text that is not UTF-8"));
    }
    Err(missing(&READERS))
}

fn missing(tools: &[(&str, &[&str])]) -> String {
    let names: Vec<&str> = tools.iter().map(|(name, _)| *name).collect();
    format!("no clipboard tool found (tried {})", names.join(", "))
}
