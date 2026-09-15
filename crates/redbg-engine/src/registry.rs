//! The command registry: one catalogue of everything redbg can do.
//!
//! Until now "what commands exist" was answered twice over — by clap's subcommand tree and
//! by whatever the TUI happened to bind — and nothing kept the two honest. This is the single
//! source of truth they answer to. A new capability is added here once; a parity test then
//! fails until the CLI exposes it and (as the palette grows) the TUI lists it.
//!
//! It is metadata, not dispatch: the handlers still live with their surfaces. What the
//! registry guarantees is that the *set* of commands cannot silently diverge between the ways
//! a person or an agent reaches redbg — which is the property that makes every later feature
//! reachable everywhere by construction rather than by remembering to wire it three times.

use serde::Serialize;

/// What kind of work a command does, for grouping in help and the palette.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    /// Read the binary: format, code, data, symbols.
    Inspect,
    /// Write annotations back to the session: names, comments, bookmarks.
    Annotate,
    /// Deeper analysis: decompilation, cross-references, carving, search.
    Analysis,
    /// Research over one or more binaries: runtime metadata, diffing, types, provenance.
    Research,
    /// The environment and the session store itself.
    Environment,
}

impl Category {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Annotate => "annotate",
            Self::Analysis => "analysis",
            Self::Research => "research",
            Self::Environment => "environment",
        }
    }
}

/// What kind of value an argument takes, so a surface knows how to ask for it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ArgKind {
    /// An address, symbol, or expression such as `main+0x10`.
    Address,
    /// Free text: a comment body, a name, a search query, a type declaration.
    Text,
    /// The name of a defined type.
    TypeName,
    /// A whole number.
    Number,
    /// A register, spelled as the disassembly spells it.
    Register,
    /// A filesystem path.
    Path,
}

/// One argument a command takes.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct ArgSpec {
    pub name: &'static str,
    pub kind: ArgKind,
    pub required: bool,
}

/// A required argument.
const fn arg(name: &'static str, kind: ArgKind) -> ArgSpec {
    ArgSpec {
        name,
        kind,
        required: true,
    }
}

/// An optional argument.
const fn opt(name: &'static str, kind: ArgKind) -> ArgSpec {
    ArgSpec {
        name,
        kind,
        required: false,
    }
}

/// One command redbg offers, described once for every surface that exposes it.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct CommandSpec {
    /// Stable identifier: the CLI path joined by `_` (`bookmark_set`, `type_apply`). This is
    /// the key the parity test matches on.
    pub id: &'static str,
    /// Short human label for a palette or a menu.
    pub title: &'static str,
    /// One line: what it does.
    pub summary: &'static str,
    pub category: Category,
    /// Safe to hand an agent. False for commands that block on a terminal nobody is sitting
    /// at, which is what `--agents-read-this` leaves out of the catalogue it prints.
    pub agent: bool,
    /// Operates on a binary (as opposed to the environment or the session store).
    pub needs_binary: bool,
    /// The arguments it takes. A surface that can prompt — the TUI palette — walks these to
    /// collect what it needs, which is what lets any command be run without bespoke wiring.
    pub args: &'static [ArgSpec],
}

/// Every command redbg offers. The order is the order help and the palette present them.
pub const COMMANDS: &[CommandSpec] = &[
    spec(
        "info",
        "Info",
        "Format, architecture, entry point and sections",
        Category::Inspect,
        true,
        true,
    ),
    with_args(
        "disasm",
        "Disassemble",
        "Disassemble instructions at an address",
        Category::Inspect,
        true,
        true,
        &[opt("at", ArgKind::Address), opt("count", ArgKind::Number)],
    ),
    with_args(
        "functions",
        "Functions",
        "List discovered functions with xref counts",
        Category::Inspect,
        true,
        true,
        &[opt("filter", ArgKind::Text)],
    ),
    with_args(
        "strings",
        "Strings",
        "List extracted strings",
        Category::Inspect,
        true,
        true,
        &[opt("filter", ArgKind::Text), opt("min", ArgKind::Number)],
    ),
    with_args(
        "xrefs",
        "Cross-references",
        "List cross-references, in either direction",
        Category::Inspect,
        true,
        true,
        &[arg("to", ArgKind::Address)],
    ),
    with_args(
        "symbols",
        "Symbols",
        "List imported and exported symbols",
        Category::Inspect,
        true,
        true,
        &[opt("filter", ArgKind::Text)],
    ),
    with_args(
        "bytes",
        "Bytes",
        "Dump bytes at an address",
        Category::Inspect,
        true,
        true,
        &[arg("at", ArgKind::Address), opt("len", ArgKind::Number)],
    ),
    spec(
        "bookmark_list",
        "List bookmarks",
        "List bookmarks in address order",
        Category::Annotate,
        true,
        true,
    ),
    with_args(
        "bookmark_set",
        "Add bookmark",
        "Create or replace a bookmark",
        Category::Annotate,
        true,
        true,
        &[arg("at", ArgKind::Address), arg("text", ArgKind::Text)],
    ),
    with_args(
        "bookmark_rm",
        "Remove bookmark",
        "Remove a bookmark",
        Category::Annotate,
        true,
        true,
        &[arg("at", ArgKind::Address)],
    ),
    spec(
        "comment_list",
        "List comments",
        "List comments in address order",
        Category::Annotate,
        true,
        true,
    ),
    with_args(
        "comment_set",
        "Set comment",
        "Create or replace a comment",
        Category::Annotate,
        true,
        true,
        &[arg("at", ArgKind::Address), arg("text", ArgKind::Text)],
    ),
    with_args(
        "comment_rm",
        "Remove comment",
        "Remove a comment",
        Category::Annotate,
        true,
        true,
        &[arg("at", ArgKind::Address)],
    ),
    spec(
        "name_list",
        "List names",
        "List the names you have given addresses",
        Category::Annotate,
        true,
        true,
    ),
    with_args(
        "name_set",
        "Set name",
        "Name an address; it shows everywhere",
        Category::Annotate,
        true,
        true,
        &[arg("at", ArgKind::Address), arg("text", ArgKind::Text)],
    ),
    with_args(
        "name_rm",
        "Remove name",
        "Remove a name, restoring the previous one",
        Category::Annotate,
        true,
        true,
        &[arg("at", ArgKind::Address)],
    ),
    with_args(
        "decompile",
        "Decompile",
        "Pseudocode from the configured decompiler",
        Category::Analysis,
        true,
        true,
        &[arg("func", ArgKind::Address)],
    ),
    with_args(
        "extract",
        "Extract",
        "Extract embedded files binwalk found",
        Category::Analysis,
        true,
        true,
        &[opt("out", ArgKind::Path)],
    ),
    with_args(
        "search",
        "Search",
        "Search names, strings, bytes or disassembly",
        Category::Analysis,
        true,
        true,
        &[arg("query", ArgKind::Text)],
    ),
    spec(
        "carve",
        "Carve",
        "Scan for embedded files and report entropy",
        Category::Analysis,
        true,
        true,
    ),
    spec(
        "runtime",
        "Runtime metadata",
        "Objective-C, Swift, Go and Rust metadata",
        Category::Research,
        true,
        true,
    ),
    with_args(
        "diff",
        "Diff binaries",
        "Compare two binaries by function shape",
        Category::Research,
        true,
        true,
        &[arg("old", ArgKind::Path), arg("new", ArgKind::Path)],
    ),
    spec(
        "manifest",
        "Analysis manifest",
        "The reproducibility record for this analysis",
        Category::Research,
        true,
        true,
    ),
    with_args(
        "type_add",
        "Define type",
        "Define a struct, typedef, or prototype",
        Category::Research,
        true,
        true,
        &[arg("def", ArgKind::Text)],
    ),
    spec(
        "type_list",
        "List types",
        "List defined types and where they are applied",
        Category::Research,
        true,
        true,
    ),
    with_args(
        "type_show",
        "Show type",
        "Show a type's field layout",
        Category::Research,
        true,
        true,
        &[arg("name", ArgKind::TypeName)],
    ),
    with_args(
        "type_rm",
        "Remove type",
        "Remove a defined type",
        Category::Research,
        true,
        true,
        &[arg("name", ArgKind::TypeName)],
    ),
    with_args(
        "type_apply",
        "Apply type",
        "Apply a type at an address",
        Category::Research,
        true,
        true,
        &[arg("name", ArgKind::TypeName), arg("at", ArgKind::Address)],
    ),
    with_args(
        "type_sig",
        "Set signature",
        "Bind a function prototype to a function",
        Category::Research,
        true,
        true,
        &[arg("name", ArgKind::TypeName), arg("at", ArgKind::Address)],
    ),
    with_args(
        "type_trace",
        "Trace type",
        "Follow a register and name the struct fields it touches",
        Category::Research,
        true,
        true,
        &[
            arg("name", ArgKind::TypeName),
            arg("at", ArgKind::Address),
            arg("reg", ArgKind::Register),
        ],
    ),
    with_args(
        "type_at",
        "Overlay type",
        "Overlay a type on memory, reading its fields",
        Category::Research,
        true,
        true,
        &[arg("at", ArgKind::Address), opt("as", ArgKind::TypeName)],
    ),
    spec(
        "doctor",
        "Doctor",
        "Report which external tools are present",
        Category::Environment,
        true,
        false,
    ),
    spec(
        "commands",
        "Commands",
        "List every command redbg offers",
        Category::Environment,
        true,
        false,
    ),
    spec(
        "config_print",
        "Print config",
        "Show the effective configuration",
        Category::Environment,
        true,
        false,
    ),
    spec(
        "config_path",
        "Config path",
        "Where the configuration file lives",
        Category::Environment,
        true,
        false,
    ),
    spec(
        "session_ls",
        "List sessions",
        "List the session store",
        Category::Environment,
        true,
        false,
    ),
    spec(
        "session_path",
        "Session path",
        "Where the session store lives",
        Category::Environment,
        true,
        false,
    ),
    // Interactive: a real command, but never one to hand an agent.
    spec(
        "setup",
        "Setup",
        "Choose the tools redbg uses",
        Category::Environment,
        false,
        false,
    ),
];

/// A `const` constructor so the table above reads as data rather than as struct literals.
const fn spec(
    id: &'static str,
    title: &'static str,
    summary: &'static str,
    category: Category,
    agent: bool,
    needs_binary: bool,
) -> CommandSpec {
    with_args(id, title, summary, category, agent, needs_binary, &[])
}

/// A command that takes arguments.
const fn with_args(
    id: &'static str,
    title: &'static str,
    summary: &'static str,
    category: Category,
    agent: bool,
    needs_binary: bool,
    args: &'static [ArgSpec],
) -> CommandSpec {
    CommandSpec {
        id,
        title,
        summary,
        category,
        agent,
        needs_binary,
        args,
    }
}

/// The registered commands.
#[must_use]
pub fn commands() -> Vec<&'static CommandSpec> {
    COMMANDS.iter().collect()
}

/// Look one up by id.
#[must_use]
pub fn get(id: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|c| c.id == id)
}

/// The ids of commands an agent can be handed.
#[must_use]
pub fn agent_ids() -> Vec<&'static str> {
    commands()
        .into_iter()
        .filter(|c| c.agent)
        .map(|c| c.id)
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn ids_are_unique_and_present() {
        let mut seen = std::collections::BTreeSet::new();
        for c in commands() {
            assert!(!c.id.is_empty(), "a command has no id");
            assert!(!c.title.is_empty(), "{} has no title", c.id);
            assert!(!c.summary.is_empty(), "{} has no summary", c.id);
            assert!(seen.insert(c.id), "duplicate command id: {}", c.id);
        }
    }

    #[test]
    fn interactive_commands_are_not_offered_to_agents() {
        // setup blocks on a terminal nobody is sitting at.
        assert!(!get("setup").unwrap().agent);
        assert!(get("info").unwrap().agent, "but ordinary read commands are");
    }
}
