//! `redbg --agents-read-this` — what redbg is and how to drive it, for a model that has
//! never seen it.
//!
//! `--help` lists the commands; this says which ones to reach for first, what the shared
//! address grammar is, and what survives between calls. A catalogue with no sense of where
//! to start is a worse starting point than no catalogue at all.
//!
//! The command list is printed from the same registry the TUI's palette reads, so it
//! cannot describe commands that are not there.

const ORIENTATION: &str = "\
redbg is a reverse-engineering workbench. It loads a binary, disassembles it, finds its
functions, strings and cross-references, drives a decompiler, and remembers what you write
down about it. Everything it can do from its interface it can do from this command line.

A FIRST PASS ON AN UNKNOWN BINARY

  redbg info <file>        what it is: format, architecture, entry point, sections
  redbg symbols <file>     what it imports — often the fastest read on what it does
  redbg strings <file>     what it says
  redbg functions <file>   what it is made of, with cross-reference counts
  redbg disasm <file>      read the entry point, then follow the calls

Then follow the evidence: `xrefs --to` on an interesting string or import says who uses it,
and `decompile --func` reads that caller as C.

ADDRESSES ARE AN EXPRESSION GRAMMAR

Anywhere an argument takes an address you may write a number (`0x100000960`, `1000h`,
`4096`), a symbol or function name (`main`, `_printf`), a section (`__TEXT,__text`),
`entry`, or a sum of those (`main+0x10`, `entry-0x40`). You do not have to look an address
up before using it.

WHAT SURVIVES BETWEEN CALLS

Opening a binary creates a session under `~/.redbg` keyed to the file's contents. Analysis
caches and everything you write down — bookmarks, comments, names — live there and outlast
the process, so a name set by one command is used by every later one, including inside
decompiled pseudocode. Nothing you do here modifies the binary on disk unless you ask for a
patch to be written.

Decompiling is slow the first time (seconds to minutes) and cached afterwards. Run
`decompile --list` once to see what is available, then ask about functions individually
with `--func`. It needs an external decompiler; `redbg doctor` says whether one was found.

OUTPUT

Pass `--json` to anything that returns data. The answer carries a `schema` field, and it
saves you parsing aligned text columns. Errors carry a machine-readable code and, where
there is one, a hint.

WHAT NOT TO RUN

`redbg setup` is an interactive wizard and `redbg` with no subcommand opens a full-screen
terminal interface. Both block on a terminal nobody is sitting at. Every other command
returns and exits.";

const CLOSING: &str = "\
Each command explains its own arguments: `redbg <command> --help`. `redbg commands --json`
is the same catalogue as above in machine-readable form.";

pub(crate) fn orientation() {
    println!("{ORIENTATION}\n");
    println!("EVERY COMMAND");
    let mut last = "";
    for spec in redbg_engine::registry::commands() {
        if !spec.agent {
            continue;
        }
        let category = spec.category.as_str();
        if category != last {
            println!("\n  {category}");
            last = category;
        }
        // `_` is how the registry spells a subcommand path; the command line spells it with
        // a space, and a model that copies what it reads here should get a command that runs.
        let name = spec.id.replace('_', " ");
        println!("    {name:<20} {}", spec.summary);
    }
    println!("\n{CLOSING}");
}
