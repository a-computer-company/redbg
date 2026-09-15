# `redbg` — Build Plan

> A fast, keyboard-first terminal UI for reverse engineering: static disassembly and
> analysis first, interactive debugging later. Written in Rust.

---

**Contents** — §0 how to use this · §1 vision · §2 environment · §3 **architectural laws
(read before coding)** · §4 workspace · §5 data model · §6 command registry (TUI/CLI parity)
· §7 **session storage, index & caching** · §8 performance budgets · §9 UX & visual design · §10 keymap ·
§11 **phases 0–9** · §12 testing · §13 security · §14 risks · §15–18 appendices · §19 handoff

| Stage | Phases | Outcome |
|---|---|---|
| **Stage 1 — v0.1** | 0 · 1 · 2 · 3 · 4 · 5 · 6 | Static workbench: load, index, navigate, strings/functions/bytes/bookmarks, **xrefs & register data flow**, pseudocode via Ghidra, full CLI parity, carving & entropy. **No debugger.** |
| **Stage 2 — v0.2** | 7 · 8 | LLM readability layer + agent tab, performance pass, packaging. |
| **Stage 3 — v0.3+** | 9 | Interactive debugger. Seams built in Stage 1; code written last. |

---

## 0. How to use this document (read this first, every time)

You are an agent picking up work on this project. This file is the contract.

1. **Find the first phase in §11 whose checklist is not fully ticked.** That is your work.
   Do not skip ahead, do not "quickly add" features from later phases. Later phases assume
   earlier invariants hold.
2. **Read §3 (Architectural Laws) before writing any code.** Every one of them exists because
   violating it forces a rewrite two phases later. Law 1 and Law 4 in particular are the
   difference between this project shipping and this project becoming an unmaintainable
   TUI with business logic smeared through the render loop.
3. **Work on a branch** named `phase-<N>-<slug>`. One phase per branch.
4. **Exit criteria are binding.** A phase is done when every box is ticked, `xtask ci` is
   green, and the performance budgets in §8 that the phase touches are met and recorded.
5. **Tick the boxes in this file as you go** and append the commit SHA to the phase's
   "Completed" line. This file is the progress tracker; there is no other one.
6. **If you must deviate**, write an ADR in `docs/adr/NNNN-title.md` (context / decision /
   consequences), link it from the phase, and update this plan in the same commit. A silent
   deviation is a bug.
7. **Do not guess dependency versions.** Use `cargo add <crate>` so Cargo resolves current
   versions, then record what resolved in the phase notes. The version numbers a model
   remembers are stale by construction.
8. **When you finish a phase**, leave the tree green, `README.md` accurate, and write a short
   handoff note at the bottom of the phase section: what you built, what surprised you, what
   the next agent should watch out for.

---

## 1. Product vision and non-goals

### What this is

A terminal-native reverse engineering workbench. You point it at a binary and it is
immediately useful: analysed, sitting at the entry point, showing disassembly, with strings,
functions, hex, xrefs, pseudocode and your bookmarks one key away. It is fast enough that you
never wait on it, and it never loses your work.

The design targets three users, in priority order:

1. **A reverse engineer at a terminal.** Keyboard-first, muscle-memory friendly, zero mouse
   required, works over SSH, works in tmux, starts in milliseconds.
2. **An agent driving the tool from a shell.** Every capability the human has is reachable
   via `redbg <subcommand> --json` with a stable schema (§6). Agents assisting an RE are a
   first-class use case, not an afterthought.
3. **A human and an agent collaborating on the same binary**, sharing the same on-disk
   project state (§7) so both see the same names, comments, and bookmarks.

### What this is not

- Not a Ghidra/IDA/Binary Ninja replacement. It *drives* them for decompilation (§ Phase 4)
  and adds a fast, pleasant navigation and triage layer on top.
- Not a GUI. No web frontend, no Electron, no browser dependency, ever.
- Not an emulator or a sandbox. It never executes the target binary in Stage 1. (Phase 9's
  debugger executes it deliberately, under user control, with loud warnings.)
- Not a general hex editor — but **patching is now in scope** (NEXT_PASS.md §4), reversing
  the original position here. When it lands it must never modify a file in place, must make
  the patched state visible in the listing rather than silently altering what is shown, and
  must keep the original bytes recoverable.

### Stage boundaries

- **Stage 1 (v0.1)** = Phases 0–6. Static analysis workbench, CLI parity, carving/entropy.
  **No debugger.**
- **Stage 2 (v0.2)** = Phases 7–8. LLM assistance layer, agent tab, polish and release.
- **Stage 3 (v0.3+)** = Phase 9. Interactive debugger. The architecture must already
  accommodate it (§3 Law 6, §11 Phase 9 forward-compat contract) but no debugger code is
  written before Stage 3.

---

## 2. Verified development environment

Checked on the development machine on 2026-09-12. Re-verify with `xtask doctor` (Phase 0).

| Thing | Status | Path / version |
|---|---|---|
| Platform | macOS 26.6, `arm64` (Apple Silicon) | Darwin 25.6.0 |
| Rust | ✅ | rustc 1.88.0, cargo 1.88.0 — edition 2024 OK |
| Ghidra | ✅ two installs, prefer newest | `/Applications/ghidra_12.0_PUBLIC`, `/Applications/ghidra_11.0.3_PUBLIC` |
| `analyzeHeadless` | ✅ | `<ghidra>/support/analyzeHeadless` |
| PyGhidra | ✅ present in 12.0 | `<ghidra>/Ghidra/Features/PyGhidra` |
| Java | ✅ | OpenJDK 21.0.8 LTS (Ghidra 11+ needs 17+) |
| binwalk | ✅ **v3 = the Rust rewrite** | `/opt/homebrew/bin/binwalk` 3.1.0, clap CLI, `--log <f>` emits JSON |
| radare2 | ✅ | 6.1.4 — useful as a test oracle and an optional provider |
| capstone | ✅ (system lib; the crate vendors its own too) | homebrew |
| lldb | ✅ | `/usr/bin/lldb` — relevant to Phase 9 only |
| objdump / otool | ✅ | binutils objdump, system otool — test oracles |
| upx | ❌ not installed | optional; `brew install upx` for the unpack feature |
| yara | ❌ not installed | optional; signature scanning is a Phase 6 stretch |
| SQLite | ✅ bundled by `rusqlite` (no system dep needed) | system `sqlite3` also present for inspection |
| Terminal | truecolor | `TERM=xterm-256color`, `COLORTERM=truecolor` |

Notes that matter:

- **binwalk 3.x is Rust.** Prefer the `binwalk` library crate over shelling out; fall back to
  the CLI with `--log` JSON if the crate's API is awkward. Either way, put it behind the
  `Carver` trait so the choice is reversible.
- **Two Ghidra versions exist.** The locator must pick deterministically (highest version,
  overridable by config/env) and record which one produced cached output, so a version bump
  invalidates the decompilation cache.
- **Test on both Mach-O `arm64` and ELF `x86_64`.** Developing only against local Mach-O
  binaries produces an architecture-blind design. Cross-build ELF and PE fixtures in Phase 0.

---

## 3. Architectural Laws

These are not style preferences. Each one is load-bearing.

### Law 1 — The frontends are thin. All behaviour lives in the engine.

`redbg-tui` and `redbg-cli` contain **no analysis, no parsing, no file IO, no formatting
decisions about content**. They contain layout, input mapping, and rendering. If you find
yourself writing `if instruction.mnemonic.starts_with("j")` inside a widget, stop: that
classification belongs in the engine and must be exposed as data.

Litmus test: *could a third frontend (a web UI, a long-lived stdio server, a Python binding)
be written against the engine without reimplementing anything?* If no, the law is being
violated.

### Law 2 — Every user-visible capability is a registered Command.

There is one command registry (§6). The TUI binds keys to command IDs. The CLI dispatches
subcommands to command IDs. The command palette lists the registry. The agent tab calls the
registry. `xtask docs` generates the keymap and CLI reference *from* the registry.

A feature that exists only as a key handler in the TUI is a bug, and CI will catch it: the
parity test asserts that every command is reachable from both frontends or explicitly
annotated `#[frontend_only(reason = "...")]`.

### Law 3 — Nothing blocks the render loop. Ever.

The UI thread does three things: poll input, apply already-computed state deltas, render.
Analysis, disassembly of large ranges, string scanning, entropy, external tool invocation,
and network calls all happen on workers and deliver results as messages. The UI is always
interactive, even five seconds into analysing a 400 MB firmware image, and always shows what
it is waiting on.

Corollary: no `.await`-less blocking IO, no `Mutex` held across a render, no unbounded
channel drain in the frame path.

### Law 4 — Addresses are typed, and file offsets are not virtual addresses.

Introduce distinct newtypes on day one:

- `FileOffset(u64)` — position in the file/blob as loaded.
- `Va(u64)` — virtual address in the image's address space (after image base).
- `Rva(u32/u64)` — relative to image base where the format uses it.

Conversions go through the address map, which knows sections/segments and gaps. When Phase 9
adds a live process with ASLR slide, the only thing that changes is the address map
implementation. If you use bare `u64` everywhere, that phase becomes a full-project refactor.
This is the single most common fatal shortcut in tools of this kind.

### Law 5 — All content is read through `MemorySource`.

```rust
pub trait MemorySource: Send + Sync {
    fn regions(&self) -> &[Region];              // va range, perms, name, backing
    fn read(&self, va: Va, buf: &mut [u8]) -> Result<usize>;
    fn read_slice(&self, va: Va, len: usize) -> Result<Cow<'_, [u8]>>; // zero-copy when mmapped
    fn is_live(&self) -> bool { false }
}
```

Static images implement it over an mmap. Phase 9's debugger implements it over the inferior
process. Every view — listing, hex, strings, entropy — reads through this and therefore works
unchanged against a live target later.

### Law 6 — Build the debugger's seams now; build the debugger later.

Stage 1 must not contain debugger code, but must contain these seams (validated by the
Phase 9 forward-compat checklist in §11):

- `MemorySource` (Law 5) and a `RegisterProvider` trait stub in the model.
- A `Workspace` holding **multiple documents** from Phase 1, even when only one is open.
- Listing lines carry an optional annotation/gutter slot (for PC marker, breakpoints).
- The engine event bus can accept asynchronous, unsolicited events (target stopped, output).
- The command namespace `debug.*` is reserved and unused.
- `.redbg/` schema reserves `breakpoints.json` and `watchpoints.json`.

### Law 7 — Untrusted input is the normal case.

Every binary this tool opens is potentially hostile and definitely malformed. Therefore:

- No `unwrap`/`expect`/`panic!`/indexing-that-can-panic on any path that touches file data.
  Enforced by `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]`
  in parsing crates.
- Never trust a length or count field: cap allocations, validate against actual file size.
- Extraction (binwalk, archives) is path-traversal guarded, size-capped, and depth-capped.
- The target binary is never executed, its libraries are never loaded, and nothing it
  contains is ever passed to a shell.
- External tools run with timeouts, are killed on cancel, and their stderr is captured to
  `.redbg/logs/`, never rendered raw into the UI.

### Law 9 — No silent fallbacks. Ever.

When a configured tool, provider, or path is unavailable, redbg **says so and stops**. It
does not quietly substitute a different one.

This rules out the whole family of "helpful" behaviours that make a tool untrustworthy:
showing radare2's disassembly while Ghidra warms up, switching decompiler when one is
missing, relocating the session directory when the configured one is not writable, lowering
`min_string_len` because a scan found nothing, or degrading to a different architecture
decoder on a parse failure. Each looks friendly in isolation, and together they mean two runs
of the same command on the same binary can disagree, and the user cannot tell which tool
produced what they are looking at.

The rules:

- A provider is **selected**, never inferred by availability. `external.decompiler = "ghidra"`
  means Ghidra or an error — never radare2 because Ghidra was slow to start. Unset is not a
  licence to guess either: until `redbg setup` has run there is no decompiler, and the
  pseudocode pane says so and names the wizard.
- Unavailability is reported as `ExternalUnavailable` with the exact configuration key and
  install hint, exit code 4. That is a complete, actionable answer.
- Different providers are all legitimate choices, selectable per call (`--provider`) and per
  config. They are peers, not a ladder.
- Anything that *does* substitute — now or later — requires an explicit, discussed decision,
  an ADR, and a visible marker in the UI whenever the substitute is in use.
- Mode selection *within* one provider (Ghidra batch vs. resident, §Phase 4) is not a
  fallback: same tool, same version, byte-identical output. Those may be chosen
  automatically, and the active mode is still shown.

The single legitimate exception is `Provenance` merging (§5), where facts from several
sources coexist — and there the UI labels every one of them with where it came from.

### Law 8 — User work is never lost.

Bookmarks, comments, renames and session state are written atomically (temp file + `rename`)
within 250 ms of the change, are schema-versioned, and survive a `SIGKILL` mid-session. Cache
can be thrown away and rebuilt; user data cannot. They live in separate files so a cache
invalidation never risks user data.

---

## 4. Workspace layout

```
redbg/                         # repo root (the working dir may still be named `dbg/`;
│                              #  renaming it is cosmetic and optional)
├── Cargo.toml                 # workspace root, resolver = "3", shared lints & deps
├── PLAN.md                    # this file
├── README.md
├── CHANGELOG.md
├── docs/
│   ├── adr/                   # architecture decision records
│   ├── KEYMAP.md              # GENERATED by `xtask docs` — do not hand-edit
│   ├── CLI.md                 # GENERATED by `xtask docs` — do not hand-edit
│   ├── SCHEMA.md              # GENERATED — JSON output schema
│   └── THEMING.md
├── crates/
│   ├── redbg-model/             # pure types. serde only. no IO, no deps on siblings.
│   ├── redbg-binfmt/            # goblin-based loaders: ELF / PE / Mach-O / fat / raw
│   ├── redbg-disasm/            # arch abstraction, decoders, listing line model
│   ├── redbg-index/             # THE HOT INDEX (§7.3): rank/select bitmap, CSR xrefs,
│   │                            #   arenas, zero-copy snapshot load/store
│   ├── redbg-analysis/          # tiered analysis: functions, xrefs, strings, entropy,
│   │                            #   data flow, packing heuristics — fills redbg-index
│   ├── redbg-session/           # session store (§7): ~/.redbg layout, SQLite, migrations
│   ├── redbg-extern/            # external providers: ghidra, binja, ida, r2, binwalk, upx
│   ├── redbg-engine/            # Engine, Workspace, job scheduler, event bus, COMMAND REGISTRY
│   ├── redbg-tui/               # ratatui frontend
│   └── redbg-cli/               # bin `redbg` — arg parsing, JSON output, launches TUI
├── xtask/                     # cargo xtask: fixtures, ci, bench, docs, doctor, release
└── tests/
    ├── fixtures/              # generated, gitignored; built by `cargo xtask fixtures`
    └── golden/                # committed expected outputs
```

Dependency direction is strictly downward; `cargo xtask ci` runs a check that asserts it:

```
redbg-cli ─┐
redbg-tui ─┴─> redbg-engine ─> {redbg-analysis, redbg-index, redbg-disasm,
                                redbg-binfmt, redbg-extern, redbg-session} ─> redbg-model
```

`redbg-model` depends on nothing in the workspace. `redbg-tui` never depends on `redbg-binfmt` etc.
directly — only on `redbg-engine`'s re-exports. This is mechanically enforced, not a convention.

---

## 5. Core data model (`redbg-model`)

Sketch, not gospel — but keep the shape. All types are `serde`-serializable because the JSON
output (§6) and the project files (§7) both derive from them.

```rust
// ---- addresses (Law 4) ----
pub struct Va(pub u64);
pub struct FileOffset(pub u64);
pub struct AddrRange { pub start: Va, pub len: u64 }

// ---- what's loaded ----
pub struct DocumentId(pub u32);
pub struct Document {
    pub id: DocumentId,
    pub path: PathBuf,           // on-disk source (may be an extracted artifact)
    pub origin: Origin,          // File | ExtractedFrom { parent, offset, extractor }
    pub hash: Blake3Hash,        // identity for the project dir & caches
    pub format: BinFormat,       // Elf | Pe | MachO | FatMachO(slice) | Raw
    pub arch: Arch,              // X86_64 | X86 | Aarch64 | Arm { thumb } | Mips | Riscv | ...
    pub endian: Endian,
    pub bits: u8,
    pub image_base: Va,
    pub entry: Option<Va>,
    pub sections: Vec<Section>,
    pub segments: Vec<Segment>,
}

pub struct Section { pub name: String, pub va: Va, pub size: u64,
                     pub file_off: FileOffset, pub file_size: u64,
                     pub perms: Perms, pub kind: SectionKind, pub entropy: Option<f32> }

pub struct Symbol { pub name: String, pub demangled: Option<String>, pub va: Va,
                    pub size: Option<u64>, pub kind: SymbolKind, pub source: Provenance }

/// Where a fact came from. Shown in the UI. Critical for trust in an RE tool.
pub enum Provenance { Symbol, Export, Import, DebugInfo, Heuristic, Ghidra,
                      BinaryNinja, Ida, User, Llm }

pub struct Function { pub va: Va, pub name: String, pub size: Option<u64>,
                      pub blocks: Vec<AddrRange>, pub source: Provenance,
                      pub signature: Option<String>, pub is_thunk: bool,
                      pub calls_out: Vec<Va>, pub noreturn: bool }

pub struct Instruction<'a> {
    pub va: Va, pub len: u8, pub bytes: &'a [u8],
    pub mnemonic: &'a str, pub operands: SmallVec<[Operand; 4]>,
    pub class: InsnClass,           // Call|Jump{cond}|Ret|Arith|Mov|Cmp|Sys|Nop|Priv|Invalid
    pub flow: Flow,                 // Fallthrough | Branch(Va) | CondBranch(Va) | Call(Va) | Ret | Indirect
    pub refs: SmallVec<[Ref; 2]>,   // resolved code/data refs incl. rip-relative
}

pub struct Xref { pub from: Va, pub to: Va, pub kind: XrefKind } // Call|Jump|Read|Write|Ptr

pub struct StringItem { pub va: Option<Va>, pub off: FileOffset, pub len: u32,
                        pub encoding: StrEnc /*Ascii|Utf8|Utf16Le|Utf16Be*/, pub text: String,
                        pub section: Option<u16>, pub xrefs: u32 }

// ---- user data (persisted, never regenerated) ----
/// A bookmark and a comment are the same thing wearing different hats: text the user
/// attached to an address. Keeping them one type means one persistence path, one panel,
/// one import/export format — and the Bookmarks panel can show both.
pub enum MarkKind {
    /// A navigation target. Shows in the gutter, listed for jumping to.
    Bookmark,
    /// An annotation. Renders inline on the instruction line as well as in the list.
    Comment,
}
pub struct Mark { pub doc: DocumentId, pub va: Va, pub kind: MarkKind,
                  pub text: String, pub color: Option<u8>,
                  pub created: Timestamp, pub updated: Timestamp }
pub struct UserName { pub va: Va, pub name: String }

// ---- the hot index (see §7.3) ----
pub struct CodeIndex {             // instruction starts: one bit per executable byte
    bits: Vec<u64>, rank: RankIndex,   // prev/next instruction in O(1)
    base: Va, len: u64,
}
pub struct XrefIndex {             // CSR, both directions; counts O(1) and precomputed
    fwd_edges: Vec<u32>, fwd_off: Vec<u32>,
    rev_edges: Vec<u32>, rev_off: Vec<u32>,
    kinds: Vec<XrefKind>,
}
pub struct XrefCounts { pub calls_in: u32, pub calls_out: u32,
                        pub data_in: u32, pub jumps_in: u32 }   // §9.5.1 columns, free

// ---- data flow (see §9.5.3) ----
pub struct RegId(u16);                       // canonical, sub-register aliases collapsed
pub struct Def { pub va: Va, pub reg: RegId, pub value: KnownValue, pub partial: bool }
pub enum KnownValue { Imm(i128), Ptr(Va), StringPtr(Va, String), Unknown }
pub struct ReachingDefs { pub use_site: Va, pub reg: RegId,
                          pub defs: SmallVec<[Def; 4]>, pub complete: bool }

// ---- the listing (see §9.4) ----
pub enum LineKind { SectionHeader, FunctionHeader, Label, Instruction, Data,
                    Comment, Blank, Error }
pub struct Line { pub va: Va, pub kind: LineKind, pub spans: Vec<Span>,
                  pub gutter: Gutter,        // Law 6: breakpoint/PC slot, reserved
                  pub arrows: ArrowCell }    // branch-arrow lane rendering
```

Deliberate choices worth preserving:

- **`Provenance` on every derived fact.** An RE tool that cannot tell you *why* it thinks a
  function starts at `0x1400` is untrustworthy. The UI dims heuristic results and marks
  LLM-derived content distinctly (§ Phase 7). This is also what makes the eventual LLM layer
  safe to ship: it can never masquerade as ground truth.
- **`Instruction` borrows its bytes.** Decoding is allocation-free on the hot path.
- **User data types are separate from analysis types** so persistence (Law 8) is trivially
  separable from cache invalidation.

---

## 6. The Command Registry — the TUI/CLI parity mechanism

This is how requirement "everything in the TUI is callable from the CLI" is satisfied *by
construction* rather than by discipline.

### 6.1 Shape

```rust
pub struct CommandSpec {
    pub id: &'static str,                 // "goto.address", "strings.list", "func.rename"
    pub title: &'static str,              // "Go to address"  (palette + help text)
    pub category: Category,               // Navigate | View | Analyze | Edit | Project | Debug
    pub args: &'static [ArgSpec],         // name, type, required, default, help
    pub returns: ReturnShape,             // Unit | Value(schema_id) | Stream(schema_id)
    pub side_effects: Effects,            // ReadOnly | MutatesProject | SpawnsExternal
    pub default_keys: &'static [&'static str], // ["g"], ["ctrl-k"]
}

pub trait Command {
    fn spec(&self) -> &'static CommandSpec;
    fn run(&self, engine: &mut Engine, args: Args, out: &mut dyn Sink) -> Result<()>;
}
```

Registration happens once, in `redbg-engine::commands::register_all()`. Both frontends consume
the same registry.

### 6.2 Consequences (all of these are free once the registry exists)

- **Command palette** (`:` or `Ctrl-K`): fuzzy search over the registry, shows the bound key.
- **Help overlay** (`?`): generated, grouped by category, always accurate.
- **CLI**: ergonomic subcommands for the common ~20 (`redbg disasm`, `redbg strings`, …) plus a
  universal escape hatch `redbg run <command.id> --arg k=v` that reaches everything else.
- **Docs**: `xtask docs` regenerates `docs/KEYMAP.md`, `docs/CLI.md`, `docs/SCHEMA.md`.
  CI fails if they are stale.
- **Agent tab** (Phase 7) calls commands, so the agent can do exactly what the human can —
  no more, no less, and it is auditable.
- **Parity test**: CI asserts every `CommandSpec` is reachable from the CLI and either bound
  to a key or listed in the palette.

### 6.3 CLI surface (Phase 5 target)

```
redbg <binary>                                  # launch the TUI
redbg info      <binary> [--json]               # format, arch, entry, sections, packing verdict
redbg disasm    <binary> --at <addr|sym> [--count N|--to <addr>] [--json]
redbg functions <binary> [--filter <re>] [--sort name|addr|size] [--json]
redbg strings   <binary> [--min 4] [--enc ascii,utf16] [--in <section>] [--json]
redbg bytes     <binary> --at <addr> --len N [--format hex|raw|c]
redbg xrefs     <binary> (--to <addr> | --from <addr>) [--kind call,jump,data] [--json]
redbg callers   <binary> --func <addr|name> [--json]
redbg callees   <binary> --func <addr|name> [--json]
redbg calltree  <binary> --func <addr|name> [--depth 3] [--up|--down] [--json]
redbg dataflow  <binary> --at <addr> --reg <name> [--direction back|fwd] [--json]
redbg search    <binary> (--bytes "de ad be ef" | --string <s> | --regex <re>) [--json]
redbg decompile <binary> --func <addr|name> [--provider ghidra|binja|ida] [--refine-llm]
redbg entropy   <binary> [--window 256] [--json]
redbg carve     <binary> [--extract] [--out <dir>] [--json]
redbg unpack    <binary> [--out <path>]
redbg bookmark  <binary> (list|add --at <addr> --label <s>|rm --at <addr>) [--json]
redbg session   (ls|info|path|gc|rm|export|import) [<binary>|--session <id>]
redbg run       <binary> <command.id> [--arg k=v]...      # universal
redbg serve     <binary> [--stdio|--port N]               # long-lived session for agents
redbg doctor                                              # environment check
```

Conventions (hard requirements, tested):

- `--json` emits a single object; `--jsonl` streams one object per line for large results.
- Every JSON payload carries `{"schema": "redbg.v1", ...}`. Breaking a field = bump to `v2`.
- Errors: `{"error": {"code": "…", "message": "…", "hint": "…"}}` on stderr, non-zero exit.
- Addresses accept `0x1000`, `1000h`, `main`, `sub_401000`, `entry`, `+0x40` (relative to
  cursor in TUI / to `--at` in CLI), and section names like `.text`.
- **CLI runs reuse the `.redbg/` cache the TUI wrote.** This is what makes agent-driven use
  viable: the second `redbg` invocation on a binary must be near-instant (§8).

---

## 7. Session storage, the index, and caching

This section answers three questions at once: where session state lives, what the "session
database" is, and how navigation stays instant. They are one design, not three.

### 7.1 Where sessions live

Sessions live under a single home directory, **not** next to the binary. The binary's own
directory is frequently read-only (`/bin`, DMGs, `/nix/store`), often shared, and polluting it
with tool state is rude.

```
~/.redbg/                                        # $REDBG_HOME, or config storage.home
├── index.db                                   # SQLite: registry of all sessions
└── sessions/
    └── 20260912T084133Z_target.bin_9f2a1c4e/  # <utc-stamp>_<safe-name>_<hash8>
        ├── session.db                         # SQLite: user data + cold caches (§7.4)
        ├── index/                             # mmap'd zero-copy analysis snapshot (§7.3)
        │   ├── manifest.bin                   # versions, hashes, tier completion flags
        │   ├── code.idx                       # instruction boundary bitmap + rank/select
        │   ├── funcs.idx                      # function table
        │   ├── xrefs.idx                      # CSR forward + reverse edge lists
        │   ├── strings.idx                    # record table + string arena
        │   ├── symbols.idx                    # symbol table + name arena
        │   └── entropy.idx                    # quantised per-window entropy
        ├── ghidra/                            # headless project + raw exports
        ├── extracted/                         # carved artifacts (Phase 6)
        └── logs/
```

Naming and lifecycle rules:

- The datestamp is when the session directory was **first created for that binary**, not
  "now". Reopening the same binary **reuses its directory** — `index.db` maps content hash →
  session dir. The datestamp is a human-readable "when I started working on this", and it
  makes `ls ~/.redbg/sessions` a useful work log. Bookmarks made today are still there in March.
- The `_<hash8>` suffix disambiguates two different binaries with the same filename (extremely
  common: a dozen `firmware.bin`s).
- Name sanitisation: `[^A-Za-z0-9._-]` → `_`, leading dots stripped, truncated to 64 chars.
- `redbg --new-session <bin>` forks a fresh directory (recording `parent_session` in
  `session.db`) for when you want a clean analysis or to compare two runs.
  `redbg --session <id|path> <bin>` opens a specific one.
- `redbg session ls|info|rm|gc [--older-than 90d] [--keep-user-data]` manages the store.
- `storage.location = "home" | "alongside"` — project-local state remains available for people
  who want it, but `home` is the default. If `alongside` is configured and the binary's
  directory is not writable, redbg **reports that and stops** rather than quietly relocating
  the session (Law 9).
- Identity is the **content hash** (`blake3`), so moving or renaming a binary keeps its
  session. For files >1 GB, hash `first 64 MB || size || last 64 MB` and record the scheme.

### 7.2 The three storage tiers

Choosing one store for everything is the mistake here. Instruction data is huge, uniform, and
read on every keystroke; user data is tiny, relational, and must survive a power cut. They get
different treatment.

| Tier | What lives there | Form | Access latency |
|---|---|---|---|
| **1. Hot index** | instruction boundaries, function table, xref graph, string records, symbol table, entropy | columnar arrays, in RAM, **identical layout on disk** | 10 ns – 1 µs |
| **2. Snapshot** | tier-1 arrays persisted | `mmap`'d zero-copy files in `index/` | warm open = `mmap` + header check ≈ **5 ms** |
| **3. Session DB** | bookmarks, comments, renames, notes, session state, pseudocode blobs, LLM output, carve results, chat transcript | SQLite (WAL) | 0.1 – 2 ms |

**The rule: never put per-instruction data in SQLite.** A 200 MB binary has ~15 M
instructions and ~5 M xrefs. As rows that is a multi-gigabyte database and a millisecond per
query — fatally slow for a 60 fps listing. As columnar arrays it is ~110 MB of RAM and
nanoseconds per lookup. Conversely, never put bookmarks in a custom binary format: they are
tiny, they need transactions, and losing them is unforgivable (Law 8).

**Why SQLite for tier 3** (rather than JSON files as originally drafted):

- Atomic, durable transactions — Law 8 for free, no temp-file-and-rename dance.
- **Multi-process access.** This is the one that matters: with WAL, `redbg functions --json`
  run by an agent can read the session while the TUI has it open. Requirement 9 (CLI parity)
  effectively demands concurrent access, and ad-hoc JSON files cannot give it safely.
- Queryable and inspectable with the `sqlite3` CLI when debugging.
- Schema migrations are a solved problem (`refinery` or hand-rolled `user_version` steps).

Use `rusqlite` with the `bundled` feature so there is no system dependency. The alternative is
`redb` (pure Rust, faster KV, no C); it loses inspectability and maturity. If you switch,
write an ADR.

### 7.3 The hot index — why navigation is instant

The expensive thing in a disassembly listing is **not** decoding an instruction (≈50–100 ns
with Capstone; a 60-line viewport is ~6 µs — free). The expensive thing is knowing **where
instructions start**, especially when scrolling *backwards* on a variable-length ISA, and
knowing **what is code versus data**. So that is what the index stores — and it stores it in
the cheapest possible form.

#### 7.3.1 Instruction boundary bitmap + rank/select

One bit per byte of executable address space, set at every byte that begins an instruction.

```
code.idx:  [ bitmap: ceil(exec_bytes/8) bytes ][ rank superblocks ][ select samples ]
```

With a succinct rank/select structure over that bitmap (the standard superblock + block +
in-word `popcnt` design, ~25 % overhead):

| Query | Implementation | Cost |
|---|---|---|
| "is `va` an instruction start?" | `bit(va)` | O(1), 1 cache line |
| "next instruction after `va`" | `select(rank(va) + 1)` | O(1) |
| **"previous instruction before `va`"** | `select(rank(va) − 1)` | **O(1)** |
| "the instruction 500 lines back" | `select(rank(va) − 500)` | **O(1)** |
| "how many instructions in `[a,b)`" | `rank(b) − rank(a)` | O(1) |

**This replaces the anchor-and-resync heuristic in the original §9.4 outright.** Backward
scrolling becomes exact, O(1), and heuristic-free — the single hardest correctness problem in
the tool, solved by a data structure rather than by cleverness at render time. Anchoring
survives only as the fallback for regions the sweep has not covered yet (see tier T1 below).

Cost for a 200 MB binary with 50 MB of executable sections: **6.25 MB bitmap + ~1.6 MB rank
index**. That is the whole trick.

#### 7.3.2 The rest of the hot index

| Structure | Layout | Notes |
|---|---|---|
| **Line deltas** | sorted `(rva, extra_lines)` array | Lines ≠ instructions: function headers, labels, blank separators and comments add lines. Sparse, so a binary search plus a running prefix sum converts instruction counts ↔ line counts. Keep a prefix-sum array so "N lines back" stays O(log n). |
| **Functions** | `Vec<FuncRec>` sorted by RVA + name arena + `name → idx` map | `FuncRec` is fixed-size (rva, size, name_off, flags, provenance, xref counts). ~80 B each; 100 k functions = 8 MB. |
| **Xrefs** | **CSR** (compressed sparse row), forward and reverse | `edges: Vec<u32 rva>` + `offsets: Vec<u32>` per direction. Count = `offsets[i+1] − offsets[i]` → **xref counts are free, precomputed, O(1)** (this is what makes §9.5's columns cost nothing). 5 M edges ≈ 41 MB using u32 RVAs. Never `HashMap<Va, Vec<Va>>` — it fragments and triples the memory. |
| **Strings** | record table + one contiguous byte arena | `StrRec {off, len, va, enc, section, xref_count}`; text lives in the arena. 500 k strings ≈ 32 MB with **zero per-string allocations**. Secondary sorted index arrays for sort-by-length / sort-by-xrefs. |
| **Symbols** | sorted records + name arena + demangled arena | |
| **Entropy** | one `u8` per window (quantised 0–255) | 200 MB at 256 B windows = 800 KB. Drives the hex tint and the minimap. |
| **Decoded-line LRU** | bounded cache of rendered `Line` windows | Keyed by (anchor, width, epoch). The only allocating cache in the render path; capped (default 8 MB). |

Working-set total for a 200 MB binary: **≈110 MB** of index, plus the file itself as `mmap`
(page cache, not RSS pressure). Within the §8 budget of 300 MB.

#### 7.3.3 Zero-copy persistence

**The on-disk snapshot format is the in-memory format.** Serialise with `rkyv` (or a
hand-rolled flat layout — the arrays are already flat) so that a warm open is `mmap` + verify
a header, with **no deserialisation pass at all**. This is precisely why warm start can hit
the <150 ms budget on a 200 MB binary where cold analysis takes seconds.

Snapshot header carries: format version, binary blake3, binary size, analyser version,
per-tier completion flags, and an `AnalysisEpoch`. Any mismatch → discard and re-analyse.
Corrupt or truncated snapshot → discard and re-analyse, never trust it (Law 7 applies to our
own cache files too; they live in a user-writable directory).

### 7.4 Session DB schema (tier 3)

```sql
-- user data: NEVER auto-deleted, migrated across versions
--
-- Bookmarks and comments are one table, because they are one idea: a thing the user wrote
-- at an address. The Bookmarks panel lists both, filterable by kind. An address may carry
-- one of each — a comment explaining it and a bookmark marking it are not in conflict.
marks    (doc_id, va, kind, text, color, created_at, updated_at)  -- PK (doc_id, va, kind)
                                                             -- kind: bookmark | comment
names    (doc_id, va, name, kind, created_at)                -- user renames; always win
notes    (id, title, body_md, created_at)                    -- freeform scratchpad
tags     (doc_id, va, tag)
session  (key, value)                                        -- cursor, scroll, layout, open tab, history
documents(id, path, hash, origin_parent, origin_offset, arch, base, created_at)
breakpoints / watchpoints                                    -- RESERVED, unused until Phase 9

-- caches: disposable, size-capped, LRU-evicted
pseudocode(doc_id, func_va, provider, provider_ver, exporter_ver, lang, code, linemap_json,
           produced_at, bytes)  -- PK (doc_id, func_va, provider, provider_ver, exporter_ver)
llm_output(input_hash, model, prompt_ver, kind, content, tokens_in, tokens_out, produced_at)
carve     (doc_id, offset, sig, size, confidence, extracted_path)
chat      (session_id, seq, role, content, tool_calls_json, created_at)
analysis_meta(key, value)                                    -- tier flags, versions, timings
```

Two separate concerns, and the boundary is deliberate: anything a human typed is user data and
is sacred; anything a machine derived is cache and can be thrown away at any moment.
`redbg session gc` and cache-size eviction touch only the latter.

### 7.5 Analysis tiers — what runs when

"Run analysis up front so navigation is instant" is right, but a 500 MB firmware image cannot
finish before the first frame. So analysis is tiered, each tier publishes incrementally, and
the UI is usable from T0 with an honest indicator of what is still landing.

| Tier | Work | Target | Blocks first frame? |
|---|---|---|---|
| **T0** | mmap, headers, sections, segments, symbols, entry resolution | **< 50 ms** | yes — this is all the first frame needs |
| **T1** | parallel linear sweep of executable sections → instruction boundary bitmap | ~1 s per 50 MB of text on 8 cores | no — streams in; navigation gets exact backward scroll as chunks land |
| **T2** | recursive descent from entry/exports/symbols → functions, basic blocks, xrefs, code/data split; reconciles with T1 | 1–5 s typical | no |
| **T3** | strings + entropy (independent of T1/T2, start immediately) | first strings < 100 ms, full < 2 s | no |
| **T4** | Ghidra headless batch export (functions, symbols, xrefs, all pseudocode) | 10 s – minutes | no — optional, background, cached forever |

Details that make this work:

- **T1 parallelises by chunking.** Split each executable section into N chunks, sweep each
  independently, and discard the first few instructions of each chunk (x86 self-resynchronises
  within a handful of bytes; fixed-width ISAs like aarch64 are exact). Overlap chunks by
  `2 × max_insn_len` so boundaries are covered. This is what turns a 15-second single-threaded
  sweep into ~1 second.
- **T2 corrects T1.** Linear sweep over-approximates (it decodes jump tables and padding as
  code); recursive descent is authoritative. When T2 marks a range as data, clear those bits
  and bump the `AnalysisEpoch` so dependent caches invalidate. Show the reconciliation as a
  subtle "re-analysed" flash in the affected lines rather than a jarring re-layout.
- **Before T1 covers the cursor's region**, fall back to on-demand decode from the nearest
  anchor (function start / symbol / section start). Correct, just marginally slower, and
  invisible to the user for anything but a cold jump into the middle of a huge binary.
- **Every tier is cancellable and resumable**, and its progress is a segmented bar in the
  status line: `T1 ▓▓▓▓▓▓░░ 74%  T2 ▓░░░ 12%  T3 ✓`. Users tolerate waiting; they do not
  tolerate not knowing.
- On warm open, T0–T3 are replaced by a snapshot `mmap`. T4's output is already in
  `session.db`. **Warm open does no analysis at all.**

### 7.6 Caching policy per data type

| Data | Cached? | Where | Invalidated by | Eviction |
|---|---|---|---|---|
| Instruction bitmap, functions, xrefs, symbols | yes | `index/` snapshot | binary hash, analyser version, epoch | whole-snapshot only |
| Strings | yes | `index/strings.idx` | binary hash, scanner version, `min_len` setting | whole-file |
| Entropy | yes | `index/entropy.idx` | binary hash, window size | whole-file |
| **Bytes / hex** | **no** | — | — | it is an `mmap` read; caching it would be slower than not |
| Rendered listing lines | yes, in RAM only | LRU | `AnalysisEpoch`, theme, width, column toggles | size-capped (8 MB) |
| **Pseudocode** | yes, **permanently** | `session.db` | binary hash · provider · provider version · exporter version · **user renames affecting that function** | LRU on a size cap (default 512 MB), never on time |
| LLM output | yes | `session.db` | input hash · model · prompt version | LRU on size cap |
| Carve results | yes | `session.db` | binary hash · binwalk version | with session |

**On "should pseudocode expire after some time?" — no, and a TTL would be a bug.** Decompiling
an immutable binary with a fixed tool version is deterministic; a cached result is as good in
six months as it was on the day it was produced. What makes it stale is a *version or input
change*, and those are captured exactly by the cache key. Time-based expiry would throw away
valid work and force a 20-second JVM round-trip for no reason. Bound the cache by **size**
(LRU), not by age.

**Make pseudocode feel instant by prefetching, not by expiring.** When the cursor settles on a
function for >150 ms, queue background decompilation of: (1) that function, (2) its direct
callees, (3) its direct callers. By the time the user presses `p`, the answer is usually
already in `session.db`. Combined with the T4 batch export — which decompiles *everything* in
one JVM run — steady-state pseudocode latency is a SQLite read (~1 ms), not a Ghidra call.

Priority queue for the decompiler worker: explicit user request > prefetch of cursor function
> callees/callers > T4 batch. A user keypress always jumps the queue.

## 8. Performance budgets

These are acceptance criteria, not aspirations. Measured by `cargo xtask bench` on the dev
machine; recorded per phase; CI fails on >15% regression.

| Scenario | Budget | Notes |
|---|---|---|
| Cold open 10 MB binary → listing rendered at entry point | **< 250 ms** | headers + section table + entry only |
| Cold open 200 MB binary → interactive | **< 1.5 s** | analysis streams in afterwards |
| Warm open (valid cache) any size | **< 150 ms** | this is what makes the tool feel instant |
| Keypress → next frame (line scroll) | **< 8 ms p99** | including backward scroll on x86 |
| Page scroll / jump to arbitrary address | **< 16 ms p99** | |
| First strings visible | **< 100 ms** | stream, never batch |
| Full strings scan, 200 MB | **< 2 s** | background, `memchr`-based, parallel chunks |
| Entropy map, 200 MB | **< 1 s** | parallel, 256-byte windows |
| Function list from symbols | **< 100 ms** | heuristic discovery continues in background |
| CLI warm `redbg disasm --count 50` (total process time) | **< 150 ms** | agents call this in loops |
| Resident memory, 200 MB input | **< 300 MB** | mmap, don't copy; never exceed 2× input |
| Startup of the binary itself (`redbg --version`) | **< 20 ms** | no lazy-static JVM nonsense at startup |
| `prev_insn` / `next_insn` / "N lines back" | **O(1), < 100 ns** | rank/select on the bitmap (§7.3.1) |
| Xref count for a function (Functions tab column) | **O(1), precomputed** | CSR offsets (§7.3.2) |
| Xref list for an address | **< 1 µs** | CSR slice, no allocation |
| Reaching-definition query ("what set `rsi`?") | **< 1 ms** | intra-procedural, on demand, cached |
| Snapshot load (warm open, 200 MB binary) | **< 10 ms** | `mmap` + header validation, zero deserialisation |
| T1 sweep throughput | **> 40 MB of text/s** | parallel chunked linear sweep, 8 cores |
| Pseudocode, cache hit | **< 5 ms** | SQLite blob read |
| Index memory, 200 MB binary | **≈ 110 MB** | §7.3.2 breakdown |

Techniques that make these achievable (apply them from Phase 1, not as a later "optimisation
phase"):

1. **`mmap` the file** (`memmap2`), never `read_to_end`. All slices borrow.
2. **Disassemble the viewport, not the binary.** Decode `visible_lines + 2×overscan` and
   cache decoded windows in an LRU keyed by anchor address.
3. **Anchor-based backward scrolling** (§9.4) — the one genuinely hard problem in a
   variable-length-ISA listing view. Solve it once, properly, in Phase 1.
4. **Streaming analysis with progress**, never a modal "Analysing…" wall.
5. **Render only when dirty.** `event::poll(timeout)` + a `needs_redraw` flag; an idle `redbg`
   uses ~0% CPU. Never a busy loop, never an unconditional 60 fps redraw.
6. **Diff-based rendering** — ratatui already diffs cells; do not defeat it by rebuilding
   `String`s per cell per frame. Reuse buffers, use `Cow`, and pre-size `Vec`s.
7. **`rayon` for data-parallel passes** (strings, entropy, prologue scan). Dedicated threads
   for external processes.
8. **Profile before optimising anything else**: `cargo xtask bench` + `samply`/`cargo flamegraph`.
   Record results in the phase notes.

---

## 9. UX and visual design

The stated goal is "beautiful and easy to understand". Concretely:

### 9.1 Principles

1. **Always show where you are.** Address, section, function, and offset-in-function are
   visible at all times. A reverse engineer who is lost is not working.
2. **Never block.** Any operation >100 ms shows progress in the status bar and is cancellable
   with `Esc`.
3. **Navigation has history.** `Enter` follows a reference; `Esc`/`Backspace` goes back;
   `Ctrl-I`/`Ctrl-]` goes forward. A stack, like every RE tool since 1998. Non-negotiable.
4. **Everything is discoverable.** `?` shows contextual help for the focused pane; `:` opens
   the palette. No hidden verbs.
5. **`Esc` always means "back/cancel"** and never quits the app.
6. **No surprising modality.** Dialogs are small, centred, dismissible, and never steal focus
   from a running background job.
7. **Degrade gracefully.** <100 cols auto-collapses the side panel; <60 cols shows a
   "terminal too small" hint rather than garbage. Truecolor → 256 → 16 → no-color, detected
   and overridable. ASCII fallback for box drawing (`--ascii`).
8. **Errors are toasts, not crashes.** Any error surfaces as a dismissible toast plus a log
   line. A panic in a worker must not kill the UI; install a catch and report.
9. **Consistent colour semantics** across every pane (§9.3) — the same colour never means two
   things.
10. **Provenance is visible.** Heuristic names dimmed, LLM content clearly badged, user edits
    accented. The tool never lies about how confident it is.
11. **No emoji in chrome**, no animated spinners that redraw at 60 fps, no ASCII art banners.
    Restraint reads as quality in a terminal.
12. **Copy is easy.** `y` yanks the current address/line/selection to the system clipboard
    (`arboard`), and mouse capture is toggleable (`F12`) because capture breaks native
    terminal text selection — document the shift-drag bypass too.

### 9.2 Layout

```
┌ redbg ─ target.bin ── macho/arm64 ── base 0x100000000 ── entry 0x100003f9c ── UPX? no ─────────┐
│ 0x100003f9c  ┌─╮ fd 7b bf a9   stp   x29, x30, [sp, #-0x10]!    ; prologue                   │ ┌─ Pseudocode ─┐
│ 0x100003fa0  │ │ fd 03 00 91   mov   x29, sp                                                 │ │ Strings      │
│ 0x100003fa4  │ │ 08 00 80 52   mov   w8, #0                                                  │ │ Functions    │
│ 0x100003fa8  │ ╰─> 1f 20 03 d5 nop                                                           │ │ Bytes        │
│ 0x100003fac      c0 03 5f d6   ret                                                           │ │ Bookmarks    │
│                                                                                              │ │ Agent        │
│ ;── sub_100003fb0 ──────────────────────────────────  xrefs: 3 ── heuristic ─────────────────│ │              │
│ 0x100003fb0      ff 83 00 d1   sub   sp, sp, #0x20                                           │ │  (content)   │
└──────────────────────────────────────────────────────────────────────────────────────────────┘ └──────────────┘
 NORMAL  .text+0x1f4c  sub_100003f9c+0x10   ◐ analysing 62%  ·  3 strings hits  ·  ? help  : cmds
```

- **Header**: file, format/arch, image base, entry, packing verdict, project-dir mode.
- **Main pane (≈62%)**: the listing. Columns, left to right: gutter (breakpoint/PC —
  reserved; bookmark markers), address, **raw instruction bytes**, branch arrows, mnemonic,
  operands, inline comment (auto: string contents, symbol names, computed targets; and user
  comments). Each is independently toggleable.

#### The bytes column

IDA gets this right and it is worth copying exactly: the raw encoding sits to the **left of
the instruction**, dim enough to read as marginalia rather than as content.

- **On by default, 8 bytes per line** (`ui.bytes.width`). Eight keeps the column narrow
  enough to leave real room for disassembly while covering the large majority of
  instructions outright — aarch64 is always 4, and most x86 instructions are under 8.
- **Overflow truncates by default** (`ui.bytes.overflow = "truncate"`), marking the
  remainder with a single dim glyph. x86 reaches 15 bytes, so something has to give, and
  truncating preserves **one instruction = one line** — an invariant every navigation action
  in redbg depends on (scroll, jump, xref-follow and the line-delta index are all expressed
  in lines). `"wrap"` is available for people who want IDA's continuation lines and accept
  that cost.
- **Not selectable, ever.** The cursor never enters the column, a mouse click on it selects
  the instruction row instead, and `y` yanks the disassembly without the bytes. It is
  reference material you glance at, not something you navigate through. A separate command
  yanks the bytes when those are what you actually want.
- `ui.bytes.show = false` removes it entirely; `Space` toggles it at runtime, and
  `ui.bytes.width` changes how much is shown.

- **Side panel (≈38%)**: tabbed — **Pseudocode, Strings, Functions, Bytes, Bookmarks, Agent**.
  Later: Xrefs, Segments, Carve/Entropy, Imports/Exports.
- **Status line**: mode, section+offset, function+offset, background job progress, transient
  messages, hint for `?`/`:`.
- **Command line** (transient, bottom): for `:`, `/`, `g`.

Layout is configurable: side panel left/right/bottom, ratio remembered per project in
`session.json`, `Ctrl-W`-style pane resize (`Ctrl-←/→`), and `z` to zen/maximise the focused
pane.

### 9.3 Colour system

One accent, muted base, semantic and stable. Theme = TOML in `~/.config/redbg/themes/`, ship
`redbg-dark` (default), `redbg-light`, `mono`. Define semantic slots, not raw colours:

| Slot | Used for |
|---|---|
| `addr` | addresses (dim, high-contrast on the cursor line) |
| `bytes` | the raw instruction-bytes column — **the dimmest slot in the theme**, close to the comment colour, so it reads as marginalia |
| `mnemonic.call` | `call`, `bl`, `blr` — the accent colour |
| `mnemonic.jump` | `jmp`, `b`, `br`, and conditional branches |
| `mnemonic.return` | `ret`, `retq` — visually distinct, because function ends are navigation landmarks |
| `mnemonic.arith` / `.logic` / `.move` / `.compare` / `.stack` | the remaining classes |
| `mnemonic.system` | syscalls, privileged instructions — deliberately loud; these are where the interesting behaviour is |
| `mnemonic.invalid` | undecodable bytes, `ud2` |
| `reg`, `imm`, `mem` | operand parts |
| `string` | inline string previews |
| `symbol.known` / `symbol.heuristic` | named vs guessed (the latter dimmed) |
| `comment.auto` / `comment.user` | generated vs hand-written (the user's is brighter) |
| `llm` | AI-generated content — a distinct, unmistakable slot (never blended with truth) |
| `bookmark`, `match`, `cursor`, `selection` | |
| `warn`, `error`, `progress` | |

The rules that make it *consistent* rather than merely colourful:

1. **Colour is assigned from [`InsnClass`], never from mnemonic text.** The decoder
   classifies once (Capstone's own instruction-group tables, not string matching), and every
   architecture therefore colours identically: an aarch64 `bl` is the same colour as an x86
   `call` because they are the same class. This is why classification lives in
   `redbg-disasm` and not in the renderer (Law 1).
2. **One colour, one meaning, everywhere.** The colour of a call in the listing is the colour
   of a call in the xref panel and in the call tree. A reader learns the palette once.
3. **Registers are coloured consistently within a function**, so following a value by eye
   works even before pressing `d` (§9.5.3).
4. **Never encode meaning by colour alone** — also use dim/bold and prefix glyphs, for
   colour-blind users and 16-colour terminals.
5. Contrast is checked against both the light and dark themes.

### 9.4 The listing model

The view renders `Line`s, not instructions: a function header, blank line, label, instruction,
data item and comment are all lines. The builder is `fn lines_around(va, before, after) -> Vec<Line>`.

Backward scrolling on a variable-length ISA — knowing where the *previous* instruction starts,
which on x86 is not derivable by reading backwards — is the classic hard problem here. **It is
solved by the instruction boundary bitmap in §7.3.1, not by heuristics at render time:**
`prev_insn(va) = select(rank(va) − 1)`, exact and O(1). "Scroll up 500 lines" is a single
rank/select pair plus a line-delta lookup.

Two consequences for the implementation:

1. The listing builder queries the index; it never re-derives instruction boundaries. If you
   catch yourself writing a backward-decode heuristic in `redbg-tui`, you are in the wrong crate
   and the wrong decade of this design.
2. For regions the T1 sweep has not reached yet (§7.5), fall back to decoding forward from the
   nearest anchor — function start, symbol, section start — and mark those lines
   `provisional` so a later epoch can refresh them without the user noticing a jump.

In data/unknown regions, group bytes into fixed-size data lines so the address↔line mapping
stays exact.

Test this explicitly: scroll down 10 000 lines and back up, and assert the addresses match
exactly, on every fixture architecture, at every analysis tier.

**Branch arrows**: for the visible window, collect intra-function branches, assign lanes
(greedy leftmost-free), and render with box-drawing glyphs in a 3–6 column gutter. Cap at
`N` lanes and elide with `⋯`. This single feature does more for "looks and feels like a real
RE tool" than anything else; budget a full day and unit-test the lane allocator.

---

### 9.5 Cross-references and data flow (the navigation that makes it an RE tool)

Xrefs are not a side panel feature; they are how reverse engineers actually move. Everything
below is v1 scope (Phase 3), built on the CSR xref index (§7.3.2) whose counts are free.

#### 9.5.1 Counts everywhere, because they are already computed

- **Functions tab** gains `→in` and `←out` columns: incoming xrefs (callers) and outgoing
  calls, plus a `data` count. Sortable by any of them. Sorting by incoming xrefs descending is
  an instant map of the binary's hot utility functions; sorting ascending finds dead code.
- **Strings tab** gains a `refs` column — how many instructions reference that string. Sorting
  by it surfaces the strings that actually matter and buries the linker noise. A string with
  0 refs is usually data; one with 40 is usually a log format.
- **Xrefs tab** (its own tab now): to/from the current address, with one line of disassembly
  context and the containing function for each.

```
 Functions ─────────────────────────────────────────────
  name                       addr        size   →in  ←out
  _main                      0x100003f9c  0x1a4    1    12
  check_license              0x100004140  0x0f8   17     3     ← 17 callers: interesting
  sub_1000042a0              0x1000042a0  0x024    0     0     ← dead? or indirect-only
```

#### 9.5.2 In-listing affordances

1. **Function headers** show the counts inline and are expandable:
   `;── check_license ──── 17 callers · 3 calls · 2 data refs ────` — `Enter` on the header
   opens the caller list.
2. **Any address that is referenced shows a marker in the gutter and a count** next to its
   label: `loc_100004180: ◂4` — four things jump here. This makes loop heads, switch cases
   and merge points visible at a glance without a graph view.
3. **Referenced strings render inline** on the instruction line (already Phase 2).
4. **Occurrence highlighting**: whatever token is under the cursor — a register, symbol,
   immediate or address — every other occurrence within the visible function is highlighted.
   Costs nothing, works instantly, and is the single most-noticed polish feature in any code
   viewer. Writes and reads get different intensities.
5. **Xref peek**: `x` opens a compact overlay of xrefs with context. Arrow keys **preview**
   each one — the listing behind the overlay jumps live — `Enter` commits and pushes history,
   `Esc` restores the original position. Browsing 17 callers without losing your place is the
   difference between a usable tool and a frustrating one.
6. **Call tree panel**: an expandable textual tree of callers/callees to N levels
   (`Ctrl-T`). Graph view lands in v2, but a call tree delivers most of its navigational
   value for a fraction of the effort, and it works over SSH in an 80-column terminal.

#### 9.5.3 Register and value data flow — "what set `rsi`?"

Intra-procedural def-use analysis, computed on demand per function (sub-millisecond, cached in
the line LRU), never precomputed for the whole binary.

| Key | Action |
|---|---|
| `d` | **Jump to the definition** of the operand under the cursor. Single definition → jump. Multiple (control-flow merge) → a peek list of all reaching definitions. |
| `D` | **Forward slice**: every subsequent use of the value defined here. |
| (automatic) | Cursor on `rsi` dims everything and highlights every read (one shade) and write (another) of `rsi` in the function. |
| (status line) | `rsi ← 0x100004108  lea rsi, [rip+0x2e1f]  ⇒ "/etc/config"` — resolved when statically computable. |

Implementation notes that matter more than they look:

- **Use the decoder's register sets, never operand text.** Capstone `detail` mode and
  `iced-x86` both expose `regs_read` / `regs_write` including **implicit** operands. Matching
  strings would miss `push`/`pop` touching `rsp`, `call` clobbering caller-saved registers,
  `div` writing `rdx:rax`, `rep movsb` touching `rcx`/`rsi`/`rdi`, and flags entirely.
- **Handle sub-register aliasing**: `rsi`/`esi`/`si`/`sil` are one storage location; `w0` and
  `x0` likewise. Canonicalise to a full-width register id, and note partial writes.
- **Walk the CFG, not the line order.** The last writer is found by walking basic blocks
  backwards from the current instruction through predecessors, stopping at the first writer on
  each path. Multiple paths → multiple reaching definitions (a poor man's SSA phi). Bound the
  walk and mark results reaching a bound as incomplete rather than guessing.
- **Extend to stack slots.** Treat `[rbp-0x18]` / `[rsp+0x20]` as pseudo-registers when the
  frame pointer is stable. Most interesting values live in locals, not registers, so this is
  where the feature earns its keep. Mark as `Provenance::Heuristic`.
- **Lightweight constant/pointer propagation** over the function CFG resolves the common
  patterns — `mov reg, imm`, `lea reg, [rip+disp]`, aarch64 `adrp`+`add`/`ldr` pairs — which is
  what turns "`rsi` was set at 0x...4108" into "`rsi` = pointer to `"/etc/config"`". Bounded
  iteration to a fixpoint, no loop unrolling.
- **Never assert what you inferred.** All of it is `Provenance::Heuristic`, rendered dimmer
  than ground truth, and says "unknown" rather than guessing when the walk is inconclusive. A
  data-flow hint that is confidently wrong is worse than no hint.

CLI parity (Law 2) — these are commands, so agents get them too:
`redbg xrefs --to/--from`, `redbg callers`, `redbg callees`, `redbg dataflow --at <va> --reg rsi
[--direction back|fwd]`, `redbg calltree --func <f> --depth 3`.

### 9.6 Search — one query box, five different problems

"Search" in a reverse-engineering tool spans five data shapes with almost nothing in common:
symbol names, extracted strings, raw bytes, disassembly, and decompiled C. They differ by
four orders of magnitude in size and want completely different algorithms. Picking one engine
for all of them is what makes search in most tools either slow or bad.

**ripgrep is not the answer for the core, and it is worth being precise about why.** What
makes ripgrep fast is the `regex` crate (lazy DFA, Teddy/Aho-Corasick literal prefilters) and
`memchr`'s SIMD scanning — both of which redbg can call directly, against memory it has
already mapped. Shelling out to `rg` would mean first *materialising* our data as text on
disk or through a pipe, which is the most expensive thing we could do and precisely what the
index design exists to avoid. There is one place ripgrep's libraries genuinely fit — searching
**extracted filesystem trees** from Phase 6 carving, which really are files on disk — and
`grep-searcher` should be used there rather than reimplemented.

| What | Size | Engine | Why |
|---|---|---|---|
| **Symbol / function names** | 10³–10⁶ | fuzzy matcher ([ADR 0002](docs/adr/0002-fuzzy-matching-in-house.md)), plus `regex` on request | Typing `chklic` should find `check_license`. Fuzzy matching is what a name search *is*; substring matching is a worse version of it. `nucleo` is SIMD-accelerated and built for interactive pickers. |
| **Strings** | ≤10⁶ items in one arena | `memchr::memmem` for literals, `regex` for patterns, `rayon` across chunks | The arena is one contiguous allocation (§7.3.2), so this is a linear scan at several GB/s. At 20 MB of string data a full scan is single-digit milliseconds — an index would add staleness for no gain. |
| **Raw bytes / opcode patterns** | whole file, up to GBs | `memchr::memmem::Finder` for literals; `regex::bytes` for wildcards (`de ad ?? ef` → `\xde\xad.\xef`); `aho-corasick` for multi-pattern signature sets | All three run straight over the `mmap` with no copy. Chunk in parallel with an overlap of `pattern_len - 1` so matches straddling a chunk boundary are not lost — the classic bug in parallel byte search. |
| **Disassembly** | 10⁷ instructions | **Query the index, not text**, with lazy rendering as the fallback | See below. |
| **Pseudocode** | 10³–10⁴ functions, in SQLite | **FTS5**, already built into SQLite | The blobs are already in `session.db`; FTS5 gives tokenised, ranked, prefix-capable search for free, with no second store to keep in sync. Regex falls back to scanning the cached set, which is small. |

#### Searching disassembly without materialising it

The obvious implementation — render every instruction to text, then grep it — costs roughly
600 MB of strings on a large binary, takes seconds, and is stale the moment analysis updates.
Do neither:

1. **Most "search assembly" queries are structured queries in disguise.** `call to malloc`,
   `syscall`, `mov to rsi`, `immediate 0xdeadbeef` are all answerable from the index and the
   xref graph directly, in microseconds, with no text involved. Expose them as such:
   `insn:syscall`, `call:malloc`, `imm:0xdeadbeef`, `reg:rsi`.
2. **For genuine regex over rendered text**, stream it: walk the instruction-boundary bitmap
   in parallel chunks, format each instruction into a **reused** buffer, run the regex against
   that buffer, and discard it. Memory stays flat, nothing is cached, and a result can never
   be stale.
3. **Prefilter with the index.** A query naming a mnemonic or register narrows the candidate
   set before any formatting happens, which keeps step 2 off the critical path for nearly
   every real query.

#### One query syntax, everywhere

`/` opens search; a prefix selects the scope, and no prefix searches the focused pane.

```
foo                 substring, current pane
re:^sub_[0-9a-f]+$  regex (Rust regex syntax)
sym:chklic          symbol and function names, fuzzy
str:license         extracted strings
bytes:de ad ?? ef   byte pattern, ?? is a wildcard byte
insn:syscall        mnemonic
imm:0xdeadbeef      immediate operand value
reg:rsi             instructions touching a register
call:malloc         call sites of a target
pseudo:decrypt      decompiled C (FTS5)
```

Every scope is a registered command (Law 2), so `redbg search --bytes "de ad ?? ef" --json`
reaches exactly the same engine as the TUI.

#### Rules

- **Searches are cancellable background jobs that stream results** (Law 3). The first match
  appears immediately, `Esc` cancels, and the count updates live. Nothing waits for a full
  scan before showing anything.
- **Regex is opt-in via a prefix**, never inferred from whether the input happens to look like
  a pattern — guessing turns a literal search for `main(int)` into a regex error.
- **Regex is size- and time-bounded** (the `regex` crate's size limits plus a job timeout): a
  pathological pattern must not wedge the UI.
- **Invalid patterns report the parse error inline** as you type, not on submit.

#### Budgets

| Query | Budget |
|---|---|
| Function-name fuzzy match, 100 k functions | **< 5 ms** |
| String filter, 500 k strings | **< 10 ms** |
| Literal byte search, 200 MB | **< 200 ms** |
| Wildcard byte pattern, 200 MB | **< 500 ms** |
| Structured instruction query (`insn:`, `call:`, `reg:`) | **< 10 ms** |
| Regex over rendered disassembly, 10⁷ instructions | **< 2 s** streaming, first result < 50 ms |
| Pseudocode FTS5 query | **< 20 ms** |

---


## 10. Default keymap

Fully rebindable via `~/.config/redbg/keys.toml`. Ship three presets: `default` (vim-flavoured,
below), `ida`, `binja` — muscle memory is real and cheap to accommodate. `xtask docs`
generates `docs/KEYMAP.md` from the registry, so this table is illustrative; the registry is
the source of truth.

### Global

| Key | Command | Action |
|---|---|---|
| `?` | `help.show` | Contextual help overlay for the focused pane |
| `:` / `Ctrl-K` | `palette.open` | Command palette (fuzzy, shows bindings) |
| `Tab` / `Shift-Tab` | `focus.next` / `focus.prev` | Move focus between main pane and side panel |
| `1`–`6` | `panel.select N` | Jump directly to a side tab |
| `]` / `[` | `panel.next` / `panel.prev` | Cycle side tabs |
| `z` | `pane.zen` | Maximise/restore focused pane |
| `Ctrl-←/→` | `pane.resize` | Adjust split ratio |
| `F12` | `mouse.toggle` | Toggle mouse capture (restores native text selection) |
| `Ctrl-L` | `view.redraw` | Force redraw |
| `q` | `app.quit` | Quit (flushes project state) |
| `Esc` | `nav.back` | Back / cancel — never quits |

### Listing (main pane)

| Key | Command | Action |
|---|---|---|
| `↑`/`↓` `k`/`j` | `nav.line` | Move one line |
| `PgUp`/`PgDn` `Ctrl-U`/`Ctrl-D` | `nav.page` | Page |
| `Home`/`End` | `nav.section.start/end` | Start/end of current section |
| `g` | `goto.address` | **Prompt: jump to address / symbol / `+off`** |
| `G` | `goto.end` | End of image |
| `e` | `goto.entry` | Entry point |
| `Enter` | `nav.follow` | Follow call/branch/data reference under cursor |
| `Esc` / `Backspace` | `nav.back` | Back in history |
| `Ctrl-I` / `Ctrl-]` | `nav.forward` | Forward in history |
| `x` | `xrefs.to_cursor` | Xref **peek** overlay: live preview while browsing, `Enter` commits, `Esc` restores |
| `X` | `xrefs.from_cursor` | Xrefs from here |
| `d` | `flow.definition` | **What set this?** Jump to the reaching definition of the operand under the cursor |
| `D` | `flow.uses` | Forward slice: every later use of the value defined here |
| `Ctrl-T` | `xrefs.calltree` | Call tree (callers/callees, expandable, N levels) |
| `*` | `view.highlight_token` | Pin occurrence highlighting for the token under the cursor |
| `r` | `sym.rename` | Rename function/label at cursor (user provenance) |
| `;` | `mark.comment.set` | Set or edit the comment on this line (saved as a `Mark`, listed in the Bookmarks panel) |
| `b` | `mark.bookmark.toggle` | Toggle bookmark here (prompts for a label on create) |
| `B` | `mark.bookmark.edit` | Edit the bookmark's label or colour |
| `/` | `search.open` | Search: text, `bytes:de ad be ef`, `re:…`, `sym:…` |
| `n` / `N` | `search.next` / `search.prev` | Next/previous match |
| `y` | `clipboard.yank` | Yank address / line / selection |
| `Space` | `view.bytes.toggle` | Show/hide the raw instruction-bytes column |
| `Alt-+` / `Alt--` | `view.bytes.width` | Show more or fewer bytes per line |
| `a` | `view.toggle_arrows` | Toggle branch arrows |
| `c` / `Alt-D` | `analysis.make_code` / `analysis.make_data` | Reclassify region (Phase 3+). `d` is data-flow here because it is the far more frequent action; the `ida` keymap preset restores `d` = make-data |
| `f` | `analysis.define_function` | Force a function start here |
| `u` | `analysis.undefine` | Undefine |
| `p` | `panel.pseudocode.sync` | Decompile the function under the cursor and focus Pseudocode |
| `m` | `view.map` | Toggle the entropy/section minimap (Phase 6) |

### Side panels

| Key | Action |
|---|---|
| `↑`/`↓`, `j`/`k`, `PgUp`/`PgDn` | Move selection |
| `Enter` | Act on selection: jump to address (strings/functions/bookmarks/xrefs), expand (carve) |
| `/` | Filter the current list (incremental, fuzzy) |
| `s` | Cycle sort (name / address / size / length / entropy) |
| `Esc` | Return focus to the listing |
| `Ctrl-R` (Pseudocode) | Re-decompile, bypassing cache |
| `L` (Pseudocode) | Toggle the LLM readability layer (Phase 7) |
| `d` (Bookmarks) | Delete bookmark |

Mouse: click to focus a pane, click a tab header to select it, click a row to select, wheel to
scroll, double-click a reference to follow it, drag the split to resize. Mouse is a
convenience layer over the same commands — it never reaches a capability the keyboard cannot.

---

## 11. Phases

Each phase lists: goal, tasks, exit criteria, and what the next agent needs to know. Tick
boxes as you land work. A phase is "Completed" only when `xtask ci` passes on its branch and
the relevant §8 budgets are recorded.

---

### Phase 0 — Foundations

**Goal:** a workspace that builds, tests, lints, benchmarks, and knows what tools exist on the
machine. No features. Getting this right is what lets Phases 1–9 move fast.

**Completed:** 2026-09-12 — see the handoff note in §19.

- [x] Convert the root `Cargo.toml` into a workspace (`resolver = "3"`, edition 2024) with the
      crates in §4. Empty crates with a `lib.rs` and a doc comment stating their responsibility
      and what they must never depend on.
- [x] Shared `[workspace.lints]`: `unsafe_code = "forbid"` everywhere except an explicitly
      allowed list (`redbg-binfmt` for mmap, and `redbg-disasm` if a backend needs it);
      `clippy::unwrap_used`, `expect_used`, `indexing_slicing`, `panic` = deny in
      `redbg-model`/`redbg-binfmt`/`redbg-disasm`/`redbg-analysis`; `clippy::pedantic` = warn.
- [x] Error strategy: `thiserror` typed errors in library crates, `anyhow` only in
      `redbg-cli`/`redbg-tui`/`xtask`. A `RedbgError` enum with a `code` (used by CLI JSON errors)
      and a `hint` field (used by UI toasts).
- [x] Logging: `tracing` + `tracing-subscriber`, to stderr only when `--verbose`, otherwise
      to a sink. The TUI must never write to stdout/stderr while the alternate screen is
      active — that corrupts the display; this is a common bug, guard it with a custom writer.
- [ ] **Carry-over to Phase 1:** rolling, capped file logging into the session's `logs/`
      directory. There is nowhere durable to log until a session exists, so records are
      currently dropped rather than risking corrupt terminal output.
- [x] Panic policy: a panic hook that restores the terminal (leaves alternate screen, disables
      raw mode, shows the cursor) *before* printing, then writes a crash report to
      `.redbg/logs/`. A panicking TUI that leaves the terminal unusable is unforgivable UX.
      (Carry-over to Phase 1: the catch-unwind boundary around worker jobs, which cannot be
      written before the job scheduler exists.)
- [x] `xtask` with subcommands: `ci`, `fixtures`, `bench`, `docs`, `doctor`.
- [x] `xtask doctor`: detect Ghidra (scan `/Applications/ghidra_*_PUBLIC`, `/opt/ghidra*`,
      `~/ghidra*`, `$GHIDRA_INSTALL_DIR`; prefer highest version), Java, binwalk, radare2,
      upx, and report versions + what is degraded without each. Print the same report from
      `redbg doctor`.
- [x] `xtask fixtures`: generate test binaries into `tests/fixtures/` (gitignored):
      - a small C program compiled locally → Mach-O arm64 (and x86_64 via `-arch x86_64`);
      - ELF x86_64 and ELF aarch64 (via `cross`/`zig cc`/Docker — if unavailable, commit
        tiny pre-built fixtures under 100 KB with their source and build command);
      - a PE x86_64 (`x86_64-w64-mingw32-gcc` or a committed tiny fixture);
      - a UPX-packed sample (skip with a clear message if `upx` is absent);
      - a synthetic "firmware" blob: header + gzip + JFFS2-ish + random padding, for binwalk;
      - malformed/hostile samples: truncated headers, absurd section counts, overlapping
        segments, 4 GB declared sizes in a 1 KB file.
- [x] `xtask ci`: `fmt --check`, `clippy -D warnings`, `test --workspace`, dependency-direction
      check (§4), generated-docs freshness check, `cargo deny check` (licences + advisories).
- [x] `criterion` bench harness wired into `xtask bench`, with a JSON result file committed per
      phase under `docs/bench/phase-N.json` so regressions are visible in diffs.
- [x] `README.md` with a one-paragraph pitch, build instructions, and a "status: Phase N" line.
- [x] Config loading: `~/.config/redbg/config.toml` + `$REDBG_*` env overrides + CLI flags,
      merged in that precedence order, with a `redbg config print` dump. Sections: `ui`,
      `theme`, `keys`, `project`, `analysis`, `external`, `llm`.

**Exit criteria:** `cargo xtask ci` green on a clean checkout; `cargo xtask doctor` correctly
reports the §2 table; `cargo xtask fixtures` produces every fixture or explains precisely why
one was skipped.

**Met.** `zig` 0.16.0 was installed (with the user's approval) to cross-build the ELF
fixtures, so `elf-x86_64`, `elf-aarch64`, `macho-arm64`, `macho-x86_64`, `macho-fat`,
`pe-x86_64.exe`, the synthetic firmware image, and the hostile inputs all build. Only the
UPX-packed fixture is skipped, and `xtask fixtures` says so precisely. `cargo-deny` is
installed and `xtask ci` runs the licence and advisory audit.

---

### Phase 1 — Load, index, navigate (the skeleton that already feels fast)

**Goal:** `redbg ./target` opens a binary, analyses headers, lands on the entry point, and lets
you fly around the disassembly with the keyboard. One pane, no side panel yet. This phase
must already hit the §8 latency budgets — speed is an architectural property, not a polish
item.

**Completed:** _(sha: ________)_

**1.1 Loading (`redbg-binfmt`)**
- [ ] `mmap` via `memmap2`; `LoadedImage` owns the mapping, everything borrows from it.
- [ ] `goblin`-based parsing for ELF, PE, Mach-O; detect fat/universal Mach-O and prompt for
      (or `--arch`-select) the slice. On this machine most system binaries are fat — handle it
      on day one, not as an afterthought.
- [ ] Raw/headerless mode: `--raw --arch aarch64 --base 0x0` for firmware dumps and carved
      blobs. Phase 6 depends on this.
- [ ] Build the address map: sections, segments, permissions, file↔VA translation both ways,
      gaps and overlaps handled explicitly (Law 4).
- [ ] Symbols: static + dynamic, imports, exports, and demangling (`rustc-demangle`,
      `cpp_demangle`, Swift via `swift demangle` if present, Objective-C method names from
      Mach-O `__objc_*` sections — very common on this platform).
- [ ] Entry point resolution per format (ELF `e_entry`, PE `AddressOfEntryPoint` + base,
      Mach-O `LC_MAIN`/`LC_UNIXTHREAD`); fall back to first executable section start and say
      so in the UI.
- [ ] `MemorySource` impl over the image (Law 5).
- [ ] Hostile-input tests for each format parser, driven by `tests/fixtures/hostile/`:
      malformed input must return `Err`, never panic, never allocate gigabytes, and must
      complete in <1 s.

**1.2 Disassembly (`redbg-disasm`)**
- [ ] `trait Decoder { fn decode(&self, bytes: &[u8], va: Va) -> Option<Instruction>; fn max_insn_len(&self) -> u8; }`
- [ ] Capstone backend covering x86/x86_64, aarch64, arm/thumb (broad coverage cheaply).
      Keep the seam clean so `iced-x86` can replace the x86 path in Phase 8 for speed —
      swap it only with a benchmark proving the win.
- [ ] Instruction classification (`InsnClass`, `Flow`) — required by the colouriser, the
      arrow renderer, and the recursive-descent analyser. Do not let the TUI infer this from
      mnemonic strings (Law 1).
- [ ] Reference resolution: direct branch/call targets, x86 rip-relative operands, aarch64
      `adrp`+`add`/`ldr` pair reconstruction (this is what makes arm64 listings readable —
      without it every string reference is invisible).
- [ ] The `Line`/listing builder, driven by `redbg-index` (§9.4): `lines_around` resolves
      instruction boundaries with rank/select, **never** by backward-decode heuristics.
      Anchor-based forward decode remains only as the not-yet-swept fallback, and those lines
      are marked `provisional`.
- [ ] Decoded-window LRU keyed by `(anchor, width, AnalysisEpoch)`.
- [ ] Tests: round-trip scroll test (down 10 000 lines, back up, addresses identical) on each
      fixture arch; differential test comparing a sample of decoded instructions against
      `objdump`/`otool`/`r2` output (all three are on this machine — use them as oracles).

**1.3 Engine (`redbg-engine`)**
- [ ] `Workspace { documents: Vec<Document>, active: DocumentId }` — plural from the start
      (Law 6), even though only one document can be opened in this phase.
- [ ] `Engine` owning workspace + caches + job scheduler; single-writer state, results
      delivered by message (Law 3). Frontends never touch a `Mutex` in the frame path.
- [ ] Job scheduler: submit/cancel/progress, `rayon` pool for CPU work, and an
      `EngineEvent` channel (`JobProgress`, `JobDone`, `AnalysisUpdated`, `Toast`, `Error`,
      and a reserved `TargetStopped` variant for Phase 9).
- [ ] Command registry (§6) with the Phase 1 commands: `goto.*`, `nav.*`, `view.*`,
      `app.quit`, `search.open` (stub).
- [ ] Navigation history stack (back/forward, capped, deduped).

**1.4 TUI (`redbg-tui`)**
- [ ] `ratatui` + `crossterm`: alternate screen, raw mode, bracketed paste, mouse capture,
      restored correctly on quit, panic, `SIGINT`, `SIGTERM`, and `SIGWINCH` resize.
- [ ] Event loop: `poll(16ms)` + `needs_redraw` dirty flag; idle CPU ≈ 0%. Verify with
      `top` — an idle TUI burning a core is the classic ratatui mistake.
- [ ] Header, listing pane, status line per §9.2 (side panel comes in Phase 2).
- [ ] Theme engine with semantic slots (§9.3), truecolor/256/16/no-color detection,
      `--theme`, `--ascii`, `NO_COLOR` support.
- [ ] Keymap engine: TOML-driven, command-ID-based, presets, conflict detection at load.
- [ ] `g` goto dialog with address/symbol/`+offset` parsing and inline validation feedback.
- [ ] `?` help overlay generated from the registry.
- [ ] Small-terminal handling and resize correctness.

**1.5 The hot index (`redbg-index`) — the performance foundation**
- [ ] Instruction-boundary bitmap over executable ranges, with a rank/select structure
      (superblock + block + `popcnt`). Hand-rolled is fine (~200 lines) and easier to make
      zero-copy than pulling in a general succinct-structures crate; decide and ADR it.
- [ ] `next_insn`, `prev_insn`, `nth_insn_from`, `count_in_range` — all O(1), all unit-tested
      against a brute-force reference implementation on random bitmaps.
- [ ] Line-delta array + prefix sums so instruction counts ↔ line counts (§7.3.2).
- [ ] Arena-backed string/symbol tables — no per-item `String` allocation anywhere.
- [ ] CSR xref structure with O(1) counts (populated in Phase 2, built here).
- [ ] **Zero-copy snapshot**: `rkyv` (or flat hand-rolled) load/store for every structure;
      warm open is `mmap` + manifest validation with **no deserialisation pass**. Manifest
      carries format version, binary blake3, size, analyser version, tier flags, epoch.
      Truncated/corrupt/mismatched ⇒ discard silently and re-analyse (Law 7).
      Built flat and validated, but the arrays are copied rather than borrowed —
      [ADR 0001](docs/adr/0001-snapshot-copies-rather-than-borrows.md).
- [ ] Bench: `prev_insn` < 100 ns; snapshot load of a 200 MB-binary index < 10 ms.

**1.6 Tiered analysis, T0 + T1 (`redbg-analysis`)**
- [ ] T0: headers/sections/symbols/entry — must complete in <50 ms so the first frame renders.
- [ ] T1: parallel chunked linear sweep filling the bitmap; chunks overlap by
      `2 × max_insn_len`, leading instructions of each chunk discarded to absorb resync.
      Streams into the index as chunks finish; publishes progress.
- [ ] `AnalysisEpoch` bumped on every merge; dependent caches keyed by it.
- [ ] Segmented progress in the status line (`T1 ▓▓▓▓░░ 74%`), cancellable.

**1.7 Session store (`redbg-session`)**
- [ ] `~/.redbg/` layout per §7.1: `index.db` registry, `sessions/<stamp>_<name>_<hash8>/`.
- [ ] Content-hash → session lookup so reopening a binary **reuses** its directory; the
      datestamp records first-open, not now. `--new-session` / `--session <id>` honoured.
- [ ] SQLite (`rusqlite`, bundled) with WAL, `user_version` migrations, and the §7.4 schema.
      User tables and cache tables created separately from day one.
- [ ] Multi-process test: hold the DB open in one process while another reads — must not
      block or corrupt (this is what Phase 5's CLI parity depends on).
- [ ] Session state (cursor, scroll, layout, open tab, history) saved debounced at 250 ms and
      flushed on quit/`SIGTERM`/panic; restored on reopen.
- [ ] `redbg session ls|info|path` implemented (gc/rm/export/import may land in Phase 5).

**Exit criteria:**
- `redbg /bin/ls` (fat Mach-O arm64) opens at the entry point in <250 ms and scrolls at 60 fps.
- `redbg tests/fixtures/hello-elf-x86_64` likewise; backward scrolling is exact on x86.
- Quit and reopen restores the cursor, and the **warm open loads the snapshot in <10 ms with
  no re-analysis**.
- Scrolling up 5 000 lines from an arbitrary address lands on exactly the address you started
  from (rank/select correctness, at every tier).
- Killing the process with `SIGKILL` mid-session leaves no corrupt session files.
- Budgets recorded in `docs/bench/phase-1.json`.

---

### Phase 2 — The side panel: strings, functions, bytes, xrefs, bookmarks, search

**Goal:** the panel from the sketch in §9.2 with everything except pseudocode and the agent.
After this phase the tool is genuinely useful for triage.

**Completed:** _(sha: ________)_

**2.1 Analysis (`redbg-analysis`)**
- [ ] **Function discovery**, merging sources in priority order, each tagged with
      `Provenance`: symbol table → exports/entry → recursive descent from known entries →
      call-target discovery → prologue pattern scan (`push rbp; mov rbp,rsp`,
      `sub rsp, imm`, arm64 `stp x29, x30, [sp, #-N]!`) → gap analysis.
- [ ] **Recursive descent** producing basic blocks, xrefs, and instruction-start anchors
      (which the listing's backward scroll consumes — §9.4). Handle: noreturn calls
      (`exit`, `abort`, `__stack_chk_fail`), jump tables (x86 `jmp [reg*8+disp]`, arm64
      `br` after `adr`+`ldr`) at least heuristically, and tail calls.
- [ ] **Xref index**: build the CSR structure from `redbg-index` — forward and reverse edge
      arrays plus offset arrays, u32 RVAs. Counts come free from `offsets[i+1] − offsets[i]`.
      Never `HashMap<Va, Vec<Va>>`: it fragments and roughly triples the memory.
- [ ] Per-function and per-string `XrefCounts` materialised during the T2 merge, so panel
      columns cost nothing at render time.
- [ ] **String scanner**: parallel chunked scan for ASCII / UTF-8 / UTF-16LE / UTF-16BE runs
      ≥ `min_len` (default 4), `memchr`-accelerated, streaming results as they are found.
      Map each to its VA when it falls inside a mapped section, and count xrefs to it.
- [ ] **Inline string comments**: when an instruction references a string address, render the
      string on the instruction line. This is the highest value-per-line-of-code feature in
      the whole tool — prioritise it.
- [ ] Cache all of the above to `.redbg/cache/*.bin` (bincode with a versioned header:
      schema version + tool version + content hash). Warm open must skip all analysis.

**2.2 Panels (`redbg-tui`)**
- [ ] Tabbed side panel with the six tabs; `Tab`/`1`–`6`/`[`/`]`; focus ring drawn clearly;
      the focused pane's border uses the accent colour.
- [ ] **Strings**: virtualised list (never materialise 500 000 rows), incremental filter,
      sort by address/length/encoding, `Enter` jumps to the string's address, `x` shows its
      xrefs. **A `refs` column** showing how many instructions reference each string, sortable
      — this is what separates the strings that matter from linker noise (§9.5.1).
- [ ] **Functions**: virtualised, fuzzy filter (`nucleo` or `fuzzy-matcher`), provenance
      shown, `Enter` jumps. **Columns: `→in` (callers), `←out` (calls made), `data`**, all
      sortable — sort by callers descending to find the hot utility functions, ascending to
      find dead code (§9.5.1).
- [ ] **Bytes**: a proper hex view synced to the cursor — offset, hex, ASCII columns,
      selection, `y` to yank as hex/C array/base64, and a colour tint by entropy
      (Phase 6 supplies the data; leave the hook).
- [ ] **Bookmarks**: the panel for everything the user has written down — both bookmarks
      and comments, since they are one type (§5 `Mark`). Columns: kind glyph, address,
      containing function, text. Filter by kind, jump with `Enter`, edit in place, delete,
      colour. Persisted immediately (Law 8), grouped by section, import/export with the
      session.
- [ ] Comments render **inline on the instruction line** as well as appearing in the panel,
      in the `comment.user` slot so they are visibly brighter than generated annotations.
      Bookmarks get a gutter marker instead.
- [ ] An address may carry both a comment and a bookmark; they are not in conflict, and the
      panel shows them as separate rows.
- [ ] **Xrefs** panel (bonus tab, or an overlay on `x`): to/from lists with context lines.
- [ ] **Agent**: placeholder in this phase — renders the chat scaffold (message list + input
      box) with a clear "coming in Phase 7" state. Wire the layout now so Phase 7 only adds a
      backend.
- [ ] Virtualised list widget shared by all panels — one implementation, not five.

**2.3 Search**
- [ ] `/` opens a search bar with the scoped query syntax in §9.6 — `re:`, `sym:`, `str:`,
      `bytes:`, `insn:`, `imm:`, `reg:`, `call:`, `pseudo:` — with inline pattern-error
      reporting as the user types.
- [ ] Engines per §9.6: `nucleo` for names, `memchr::memmem` + `regex` over the string arena,
      `regex::bytes` over the `mmap` for byte patterns (chunked in parallel with
      `pattern_len - 1` overlap so straddling matches are not lost), and structured index
      queries for `insn:`/`imm:`/`reg:`/`call:`.
- [ ] Regex over rendered disassembly streams through a **reused** format buffer and caches
      nothing (§9.6) — never materialise the listing as text.
- [ ] Cancellable background jobs streaming results (Law 3); results as a jumpable list;
      `n`/`N` cycle; matches highlighted in the listing and the hex view.
- [ ] Meet the §9.6 search budgets and record them.

**2.4 Mouse**
- [ ] Click to focus a pane; click a tab header; click a row to select; wheel scroll (with
      correct backward-scroll behaviour, which is where the §9.4 algorithm pays off);
      double-click a reference to follow; drag the split to resize; `F12` toggles capture.

**Exit criteria:** open a 100 MB binary, first strings appear <100 ms, full scan <2 s while the
UI stays at 60 fps; every panel navigable by keyboard alone and by mouse alone; warm reopen
<150 ms; bookmarks survive `SIGKILL`.

---

### Phase 3 — Cross-references and data flow

**Goal:** the navigation that turns a disassembly viewer into a reverse-engineering tool. You
can see what calls what, what references a string, and — the one nobody else does well in a
terminal — *what set this register*.

Phase 2 built the xref index; this phase builds everything on top of it. Graph view is
deliberately v2; a call tree plus good xref peeking covers most of its value at a fraction of
the cost, and works in an 80-column SSH session.

**Completed:** _(sha: ________)_

**3.1 Xref navigation**
- [ ] **Xref peek overlay** (`x`): compact list with one line of disassembly context and the
      containing function per entry. Arrow keys **preview live** — the listing behind the
      overlay jumps as you move — `Enter` commits and pushes navigation history, `Esc`
      restores the original position. Browsing 17 callers without losing your place is the
      whole feature; do not settle for a static list.
- [ ] Filter the overlay by kind (call / jump / read / write / pointer).
- [ ] **Xrefs side tab** mirroring the overlay for the current cursor, always live.
- [ ] **Function headers in the listing** render counts inline and expand on `Enter`:
      `;── check_license ──── 17 callers · 3 calls · 2 data refs ────`.
- [ ] **Referenced-address markers**: any address something jumps to gets a gutter marker and
      an inbound count on its label (`loc_100004180: ◂4`). Loop heads, switch cases and merge
      points become visible without a graph.
- [ ] **Call tree panel** (`Ctrl-T`): expandable textual tree of callers or callees to N
      levels, with recursion detection and cycle marking, `Enter` to jump.
- [ ] CLI: `redbg xrefs`, `redbg callers`, `redbg callees`, `redbg calltree` (Law 2).

**3.2 Occurrence highlighting**
- [ ] Token under the cursor (register, symbol, immediate, address) highlights every other
      occurrence in the visible function — reads and writes at different intensities. `*` pins
      the highlight so it survives cursor movement.
- [ ] Must be allocation-free per frame; it runs on every cursor move.

**3.3 Register and value data flow ("what set `rsi`?")**
- [ ] Per-function def-use construction, computed on demand and cached in the line LRU. Never
      precomputed binary-wide — it is sub-millisecond per function and rarely needed globally.
- [ ] **Register sets come from the decoder's detail mode, never from operand text.** Capstone
      `regs_read`/`regs_write` and `iced-x86` both expose *implicit* operands; string matching
      silently misses `push`/`pop` on `rsp`, `call` clobbering caller-saved registers, `div`
      writing `rdx:rax`, `rep movsb` touching `rcx`/`rsi`/`rdi`, and flags entirely. Getting
      this wrong produces confidently wrong answers, which is the worst outcome (§14).
- [ ] **Sub-register aliasing**: canonicalise `rsi`/`esi`/`si`/`sil` (and `x0`/`w0`) to one
      register id, tracking partial writes.
- [ ] **Backward CFG walk** from the use site through predecessors to the first writer on each
      path; multiple paths ⇒ multiple reaching definitions (poor man's SSA phi). Bound the
      walk; report `complete: false` rather than guessing when the bound is hit.
- [ ] `d` — jump to the definition (single) or open a peek list (multiple).
- [ ] `D` — forward slice: every later use of the value defined at the cursor.
- [ ] **Stack slots as pseudo-registers**: `[rbp-0x18]` / `[rsp+0x20]` when the frame pointer
      is stable. Most interesting values are locals, so this is where the feature earns its
      keep. `Provenance::Heuristic`, clearly marked.
- [ ] **Constant/pointer propagation** over the function CFG, bounded to a fixpoint, resolving
      `mov reg, imm`, `lea reg, [rip+disp]`, and aarch64 `adrp`+`add`/`ldr` pairs. This is what
      turns "`rsi` was set at 0x…4108" into
      `rsi ← 0x100004108  lea rsi, [rip+0x2e1f]  ⇒ "/etc/config"` in the status line — the
      actual question the user is asking.
- [ ] Everything here is `Provenance::Heuristic`, rendered dimmer than ground truth, and says
      **"unknown"** rather than guessing.
- [ ] CLI: `redbg dataflow --at <va> --reg <name> [--direction back|fwd] --json`.

**Exit criteria:** on a stripped arm64 Mach-O, pressing `d` on a register operand resolves its
definition in <1 ms and, where the value is a string pointer, shows the string; sorting the
Functions tab by callers is instant on a 100 k-function binary; the xref peek preserves cursor
position on `Esc` in every case; every feature here is reachable from the CLI with `--json`.

---

### Phase 4 — Pseudocode via external decompilers (Ghidra first)

**Goal:** press `p` on a function and see readable C in the Pseudocode tab, quickly, without
the UI ever freezing.

**Completed:** _(sha: ________)_

- [ ] `trait Decompiler { fn id(&self); fn available(&self) -> Availability;
      fn decompile(&self, doc, va, cancel) -> Result<Decompilation>; fn functions(&self, doc) -> Result<Vec<Function>>; }`
      with implementations selected by `config.external.decompiler` and per-call `--provider`.
- [ ] **Ghidra provider**, in two modes:
      - **Batch (implement first)**: `analyzeHeadless <cache/ghidra> proj -import <bin>
        -scriptPath <bundled> -postScript RedbgExport.java …` run once per binary in the
        background at load (or on first pseudocode request, per config). The bundled script
        exports `functions.jsonl`, `symbols.jsonl`, `xrefs.jsonl` and per-function
        `decomp/<va>.c` in a single JVM run. Subsequent requests are cache hits (~1 ms).
      - **Resident (implement second)**: a PyGhidra-based helper process (Ghidra 12.0 ships
        PyGhidra; Java 21 is present) that opens the analysed project once and serves
        newline-delimited JSON requests over stdin/stdout. Turns a 10–20 s JVM cold start
        into a one-time cost and gives <200 ms on-demand decompilation of arbitrary
        addresses, including after a rename.
- [ ] Process supervision: timeouts, cancellation that actually kills the JVM, stderr to
      `.redbg/logs/ghidra.log`, crash detection with a single actionable toast, and a clear
      `ExternalUnavailable` when Ghidra cannot run. Batch and resident are two modes of the
      *same* provider producing identical output, so choosing between them automatically is
      not a fallback (Law 9) — but the active mode is shown in the pane. Never let a wedged
      JVM wedge the UI (Law 3).
- [ ] Honest progress UI in the Pseudocode tab: "Ghidra: importing (4s)…", "analysing 62%…",
      "decompiling `sub_100003fb0`…" — with `Esc` to cancel. Waiting is acceptable; waiting
      blind is not.
- [ ] Cache decompilations in `.redbg/cache/ghidra/decomp/`, keyed by function VA + binary hash
      + Ghidra version + our exporter version. A Ghidra upgrade invalidates cleanly.
- [ ] Merge Ghidra's functions/symbols/xrefs back into the engine's analysis with
      `Provenance::Ghidra`, without clobbering user renames (user always wins) and without
      discarding our own heuristics (show conflicts rather than silently picking).
- [ ] Pseudocode rendering: C syntax highlighting (`tree-sitter-c` or a small hand-rolled
      lexer — prefer the lexer for startup time and binary size unless tree-sitter proves
      cheap), line numbers, folding, and **address↔line mapping** so moving the listing cursor
      highlights the matching pseudocode line and `Enter` on a pseudocode line jumps the
      listing. The two panes staying in sync is what makes this feel like a real tool.
- [ ] `Ctrl-R` re-decompiles bypassing cache; `p` decompiles the function under the cursor.
- [ ] **Binary Ninja provider** (headless Python API / `binaryninja` CLI) and **IDA provider**
      (`idat -A -S<script>`) behind the same trait, feature-gated and skipped gracefully when
      absent — neither is installed on this machine, so they must be written defensively and
      tested only via a mock provider in CI.
- [ ] **radare2 provider** as a peer option (`r2 -q -c 'pdf @ addr'`, or `pdc` for pseudo-C).
      r2 6.1.4 is installed and starts in milliseconds, which makes it a reasonable choice for
      someone who wants speed over depth — but it is **selected**, never substituted (Law 9).
      If `external.decompiler = "ghidra"` and Ghidra is unavailable, the pseudocode pane says
      exactly that and how to fix it; it does not quietly show r2 output instead.
- [ ] CLI: `redbg decompile <bin> --func <addr|name> [--provider …] [--json]`.

**Exit criteria:** on a 5 MB Mach-O, first pseudocode within 30 s cold (dominated by Ghidra
analysis, with visible progress) and <200 ms warm; killing `redbg` mid-decompilation leaves no
orphan JVM; with Ghidra deliberately mis-configured the pseudocode pane names the offending config key,
the install hint, and the `--provider` flag for choosing another — and shows no decompilation
at all (Law 9).

---

### Phase 5 — CLI parity and agent-facing interfaces

**Goal:** everything a human can do in the TUI, an agent can do from a shell, with stable JSON.
Requirement 9, delivered.

**Completed:** _(sha: ________)_

- [ ] Implement the full CLI surface in §6.3 on top of the command registry. No logic in
      `redbg-cli` beyond argument parsing and output formatting (Law 1).
- [ ] Output modes: human (coloured, aligned, respects `NO_COLOR` and non-tty), `--json`,
      `--jsonl` (streaming). Human output when piped must be plain and greppable.
- [ ] Stable schema `redbg.v1`, documented in generated `docs/SCHEMA.md`, with a golden-file
      test per command so an accidental field rename fails CI.
- [ ] Exit codes: `0` ok, `1` generic, `2` bad usage, `3` unsupported format/arch,
      `4` external tool unavailable, `5` cancelled/timeout.
- [ ] `redbg run <command.id> --arg k=v` universal dispatcher + `redbg commands [--json]` to
      enumerate the registry (agents introspect this instead of hard-coding).
- [ ] **Parity test in CI**: every `CommandSpec` must be reachable from the CLI or carry an
      explicit exemption annotation with a reason.
- [ ] `redbg serve --stdio`: a long-lived session speaking NDJSON requests/responses over
      stdio, holding the analysed binary in memory. Analysing once and answering a hundred
      questions beats a hundred cold starts — this is the interface agents should prefer.
      Today agents drive the ordinary subcommands; `--agents-read-this` orients them.
- [ ] Shell completions (`clap_complete`) for zsh/bash/fish, and a `man` page via
      `clap_mangen`.
- [ ] `docs/CLI.md` and `docs/AGENTS.md` generated/written: how an agent should drive `redbg`,
      with worked examples (triage a sample, find and decompile the function referencing a
      suspicious string, dump its xrefs).

**Exit criteria:** `redbg functions ./fixture --json | jq '.functions | length'` works warm in
<150 ms; the parity test passes; the docs are generated and fresh.

---

### Phase 6 — Carving, entropy, packing, multi-document

**Goal:** the binwalk/entropy feature set, and the ability to pull a carved blob into the
disassembler as a first-class document.

**Completed:** _(sha: ________)_

- [ ] `trait Carver` with a **binwalk** implementation. Prefer the `binwalk` **library crate**
      (v3 is Rust — see §2); fall back to the CLI with `--log <json>` if the API is awkward.
      Record which path was taken in an ADR.
- [ ] **Carve panel**: signature hits with offset, type, size, confidence, and a tree for
      recursive (matryoshka) results. `Enter` previews; `e` extracts.
- [ ] **Extraction**: into `.redbg/extracted/<offset>-<type>/`, with path-traversal guards,
      a total-size cap, a recursion-depth cap, and a per-extraction timeout (Law 7). Never
      extract to the binary's own directory.
- [ ] **Open extracted artifacts as new documents** — this is where `Workspace`'s plurality
      from Phase 1 pays off. Document switcher (`Ctrl-Tab` / `Ctrl-B` list), breadcrumb in
      the header showing `firmware.bin → 0x4a000 squashfs → /bin/busybox`, and back-navigation
      to the parent document. Carved blobs usually have no headers, so they open in raw mode
      with an arch/base prompt (pre-filled with a guess from a heuristic arch detector).
- [ ] **Entropy**: Shannon entropy over configurable windows (default 256 B), parallel,
      cached. Rendered three ways: a colour tint column in the hex view, a per-section column
      in the Segments panel, and a **full-width minimap** (`m`) showing the whole file with
      section boundaries, entropy colouring, carve hits, bookmarks, and the current viewport —
      clickable, and genuinely the nicest navigation aid in the tool.
- [ ] **Packing detection**: a small signature DB shipped as TOML (UPX, ASPack, MPRESS,
      Themida, VMProtect, PyInstaller, Nuitka, Go, Rust, .NET, Electron/asar) scored against
      section names, entry-section entropy, import-count anomalies, section-name entropy,
      and `size(.text)` vs file size. Verdict shown in the header as
      `packed: likely UPX (0.93)` with a `why` popover listing the evidence. Never assert
      packing without showing the evidence.
- [ ] **Unpack**: `upx -d` when available (not installed here — detect and suggest
      `brew install upx`), otherwise offer carve-and-load. Unpacked output becomes a new
      document, never overwrites the original.
- [ ] Optional (stretch): YARA scanning via the `yara-x` crate (pure Rust, no system
      dependency) with a user rules directory. Nice for triage; cut it if time is short.
- [ ] CLI: `redbg entropy`, `redbg carve [--extract]`, `redbg unpack`, all with `--json`.

**Exit criteria:** the synthetic firmware fixture carves, extracts, and opens its embedded
squashfs/gzip payload as a second document; entropy of a 200 MB file computes in <1 s; a
UPX-packed fixture is correctly flagged with evidence.

**→ End of Stage 1 (v0.1).** Tag `v0.1.0`. Write release notes. Everything the user asked for
in the first pass is now delivered: load, instructions, strings, bytes, pseudocode, functions,
bookmarks, keyboard and mouse navigation, CLI parity, carving/entropy/unpacking. No debugger.

---

### Phase 7 — The LLM layer: readable pseudocode and the Agent tab

**Goal:** an optional, clearly-labelled assistance layer on top of ground truth. Never a
replacement for it.

**Completed:** _(sha: ________)_

**Ground rules (these are product requirements, not caution theatre):**

- **Opt-in per binary, per session.** Reverse engineers work on malware, client code under
  NDA, and leaked firmware. Silently uploading any of it to a third-party API would be a
  serious breach of trust. First use on a binary shows a consent prompt naming the provider,
  the model, and exactly what will be sent. Consent is recorded in `project.json`.
  Default configuration is **offline**.
- **Never overwrite ground truth.** LLM output lives in `.redbg/llm/`, is rendered with the
  `llm` colour slot and a visible badge, and is toggled with `L`. `Ctrl-D` diffs the refined
  version against the raw decompilation.
- **Never let the model silently rename things.** Suggested names go into a review list the
  user accepts or rejects; accepted names become `Provenance::User`, not `Llm`.
- **Redaction option**: strip string literals before sending (`llm.redact_strings = true`)
  for sensitive samples.

- [ ] `trait LlmProvider` with OpenAI-compatible, Anthropic, and local (Ollama /
      llama.cpp OpenAI-compatible endpoint) implementations. API keys from env or the *user's*
      config, never from the project dir, never logged, never written into `.redbg/`.
- [ ] Pseudocode refinement: prompt versioned in-repo, caches keyed by
      `hash(input) + model + prompt_version`. Output = renamed variables, inferred types,
      a short summary comment, and a bullet list of "what this function does" — presented as
      an overlay toggled with `L`.
- [ ] Function summarisation for the Functions panel (one line per function, generated lazily
      and cached) — a genuinely useful triage accelerator for large binaries.
- [ ] **Agent tab**: chat UI (message list, streaming tokens, input box with multi-line
      support, cancel with `Esc`) where the model is given the command registry (§6) as its
      toolset. It can navigate, search, read strings, decompile — exactly what the human can,
      with every tool call shown inline in the transcript and destructive/external-spawning
      commands requiring confirmation. Transcript persisted to `.redbg/llm/chat.jsonl`.
- [ ] Token/cost accounting displayed in the tab; hard caps configurable.
- [ ] CLI: `redbg decompile --refine-llm`, `redbg ask "<question>"` (one-shot, uses the same
      toolset).

**Exit criteria:** with no API key configured, everything in Phases 1–6 works identically and
the LLM UI states clearly how to enable it. With a key, refinement round-trips and caches.
Nothing is sent before consent — verified by a test that fails if any network call precedes it.

---

### Phase 8 — Performance, polish, packaging

**Goal:** make it fast where it isn't yet, and make it look finished.

**Completed:** _(sha: ________)_

- [ ] Profile with `samply`/`cargo flamegraph` on a 500 MB input and fix the top three costs.
      Record before/after in `docs/bench/phase-7.json`.
- [ ] Swap the x86 decode path to `iced-x86` **if and only if** the benchmark shows a
      meaningful win (it typically decodes an order of magnitude faster than Capstone FFI and
      gives richer operand info). Keep Capstone for every other architecture.
- [ ] Memory: audit for accidental `Vec<String>` per line, per-frame allocations in the render
      path, and xref-index fragmentation. Add an allocation-count assertion to the scroll
      benchmark.
- [ ] Startup: lazy-init everything not needed for the first frame; verify `redbg --version`
      in <20 ms.
- [ ] Visual polish pass: consistent padding, borders, and truncation with ellipses; sensible
      empty states for every panel ("no strings ≥4 chars — press `s` to lower the threshold"
      beats a blank box); loading skeletons; toast styling; help overlay layout; a genuinely
      good first-run experience.
- [ ] Accessibility: `--no-color` / `NO_COLOR` correctness, `--ascii`, screen-reader-friendly
      plain mode (`--plain` renders without box drawing), and no meaning conveyed by colour
      alone.
- [ ] `--record`/`--replay` of an input session for reproducible bug reports (a keystroke log
      + binary hash). Cheap to build, invaluable for debugging TUI issues.
**8.1 First-run setup — `redbg setup`**

Every optional tool redbg can drive (Ghidra, radare2, Binary Ninja, IDA, binwalk, upx, yara,
and the `zig` cross compiler used for fixtures) currently has to be found, installed, and put
on `PATH` by the user. `redbg doctor` already reports what is present and what each missing
tool costs; this turns that report into something that fixes itself.

- [~] `redbg setup` — an interactive first-run wizard. **The decompiler half is built**: it
      surveys the four candidates, shows each with the install it found and whether redbg can
      drive it at all, and writes the chosen name and path to the user's config. It opens by
      itself on the first launch of the interface and never again. Still to do are steps 3
      and 5 below — offering install commands, and re-probing afterwards.
      1. Survey what is installed (reuse `redbg_extern::survey`, already shared by
         `redbg doctor` and `xtask doctor` so the three cannot drift).
      2. For each missing tool, show **what it unlocks** in redbg's own terms — "pseudocode",
         "carving", "unpacking" — not just a package name. A user should never have to guess
         whether they care.
      3. Offer the concrete install command for the detected platform and package manager
         (Homebrew, apt, dnf, pacman, winget, or a direct download for Ghidra and Binary
         Ninja, which are not in package managers). **Show the command and ask** — never run
         a package manager without explicit confirmation, and never install anything the user
         did not select.
      4. For tools that install outside `PATH` (Ghidra is a directory, Binary Ninja is an
         app bundle, IDA is a licensed install), locate them by scanning the usual roots and
         write the resolved path into `~/.config/redbg/config.toml` (`external.ghidra_dir`
         and friends) rather than asking the user to edit `PATH` by hand.
      5. Verify after installing: re-probe, confirm the version is usable (Ghidra needs
         JRE 17+), and say plainly what still is not working.
- [ ] `redbg doctor --fix` — the non-interactive form of the same thing, for scripts.
- [ ] Run the survey on first launch and, if something is missing, show a single dismissible
      hint ("pseudocode needs Ghidra — run `redbg setup`"). Once, never nagging, and
      suppressible with `ui.hide_setup_hint`.
- [ ] Auto-detection must remain **discovery, not substitution** (Law 9): setup configures
      which tool is used; it never silently changes providers at runtime because one is
      missing.
- [ ] `redbg setup --check` exits non-zero when a configured tool is unusable, so CI and
      dotfile bootstraps can gate on it.
- [ ] Document the whole thing in `docs/INSTALL.md`, including the manual path for people who
      do not want a wizard touching their system.

**8.2 Packaging and polish**

- [ ] Packaging: `cargo dist` or hand-rolled release workflow producing macOS arm64/x86_64
      and Linux x86_64/aarch64 binaries; a Homebrew tap formula; `cargo install redbg` path;
      and a check that the binary name doesn't collide with an existing tool (consider
      shipping as `redbg` with a distinct crate name if taken).
- [ ] `README` with asciinema/`vhs` demo GIF, full keymap, and a "how it compares" section.
- [ ] `CHANGELOG.md`, semantic versioning, and a documented stability promise for `redbg.v1`
      JSON.

**Exit criteria:** every §8 budget met on the dev machine and recorded; release artefacts
build in CI; a first-time user can open a binary and find a string's xrefs without reading
docs.

**→ End of Stage 2 (v0.2).** Tag `v0.2.0`.

---

### Phase 9 — The interactive debugger (Stage 3 — do not start before Phases 0–8 are done)

**Goal:** the static views become live views. This phase is described here so that earlier
phases build the right seams, not so that anyone starts it early.

**Forward-compatibility contract (verify these before starting; fix them if Phases 1–8 let
them rot):**

- [ ] All memory reads go through `MemorySource` (Law 5) — no view reads the mmap directly.
- [ ] `Va` vs `FileOffset` are distinct types everywhere (Law 4) and the address map supports
      a runtime slide/rebase.
- [ ] `Workspace` supports multiple documents and a document can be backed by a live target.
- [ ] Listing lines have a gutter slot; the renderer already reserves the column.
- [ ] The engine event bus accepts unsolicited async events.
- [ ] `debug.*` command namespace is free; `.redbg/user/breakpoints.json` schema is reserved.

**Then build:**

- [ ] `trait DebugBackend`: launch, attach, detach, kill; continue, step-instruction,
      step-over, step-out, run-to-cursor; breakpoints (software, hardware, conditional);
      watchpoints; read/write memory and registers; thread enumeration; stop-event stream.
- [ ] macOS backend first (the dev platform): prefer driving **LLDB** via its C++/Python API
      or the MI-ish `lldb-dap` protocol rather than raw `mach_vm_*` + `task_for_pid`, because
      code-signing/entitlement requirements for direct Mach debugging on modern macOS are a
      swamp. Document the entitlement/`sudo` story clearly for users.
- [ ] Linux backend via `ptrace` (`nix` crate) — simpler, and worth having for CI coverage.
- [ ] New/extended panels: Registers (with change highlighting), Stack (with symbolisation),
      Memory watch, Threads, Breakpoints, Call stack, Watch expressions.
- [ ] Listing integration: PC marker in the gutter, breakpoint dots, live register values
      annotated on the current instruction, and "jump to PC" (`Ctrl-P`).
- [ ] Time-saving affordances: run-to-cursor, breakpoint on every xref to a string, break on
      library call, and (stretch) rr/`lldb` reverse-execution where available.
- [ ] Safety: a loud, unmistakable banner when a target is live, because this is the first
      feature that *executes* potentially malicious code. Default to no-execute; require an
      explicit `--allow-exec` or an in-app confirmation naming the binary. Document that
      analysing malware on a host machine without a VM is a bad idea.
- [ ] CLI parity for the debugger too (`redbg run <bin> --break main --json`), keeping Law 2.

---

## 12. Testing strategy

| Layer | Approach |
|---|---|
| Parsers (`redbg-binfmt`) | Unit tests per format, plus the deliberately malformed fixtures from Phase 0 — truncated headers, absurd counts, declared sizes far beyond the file. Zero panics is a hard requirement (Law 7). |
| Decoders (`redbg-disasm`) | Differential testing against `objdump`, `otool -tV`, and `r2` on the fixtures — all three are installed. Sample thousands of addresses; diff mnemonics modulo known formatting differences. |
| Listing/scroll | Property test: from a random start, scroll a random walk of ±N lines and assert the address sequence is self-consistent and reversible. This catches the §9.4 class of bug. |
| Analysis | Golden tests: function counts and entry sets on committed fixtures, with tolerance bands documented. Ghidra's function list as a comparison oracle in a non-blocking "quality report" (`xtask quality`) rather than a hard assertion. |
| Engine/commands | Unit tests per command; a registry snapshot test so adding/renaming a command is a visible diff. |
| TUI | `ratatui::backend::TestBackend` + `insta` snapshots of rendered frames for key screens at 3 terminal sizes (80×24, 120×40, 200×60) and in both themes. Snapshot tests are what keep a TUI from silently degrading. |
| Keymap | Test that every default binding resolves to a registered command and that presets have no conflicts. |
| CLI | Golden JSON per command (`trycmd`/`assert_cmd`); schema stability test. |
| Parity | Registry-vs-CLI coverage test (§6.2). |
| External tools | Mock providers in CI; real-tool tests behind `--ignored` / a `REDBG_TEST_GHIDRA=1` env gate, since CI won't have Ghidra. Run them locally before merging a Phase 4 change. |
| Project IO | Crash-injection test: `SIGKILL` during a write; assert no corruption and no data loss. Schema migration tests from every prior version. |
| Performance | `criterion` benchmarks gated in `xtask ci` with a 15% regression threshold; results committed per phase. |
| Security | Path-traversal tests for extraction; allocation caps; timeout enforcement; a test asserting the target binary is never executed in Stage 1. |

---

## 13. Security and privacy considerations

This tool ingests hostile input by design and may handle confidential samples. Treat the
following as requirements, tested where testable:

1. **Never execute the target** before Phase 9, and only with explicit consent after.
2. **Never pass target-derived data to a shell.** External tools are invoked with argument
   vectors, never `sh -c`. Filenames from carved artifacts are sanitised before use.
3. **Extraction is sandboxed**: canonicalise and verify every output path stays within
   `.redbg/extracted/`, cap total bytes and recursion depth, and time out.
4. **Resource caps** on every parse: allocation ceilings derived from actual file size, not
   from header fields; iteration bounds on relocation/symbol loops.
5. **No telemetry.** None. Not opt-out — absent.
6. **LLM data flow is consent-gated, logged, and inspectable** (Phase 7). `redbg project info`
   shows whether anything has ever been sent off-machine for this binary.
7. **Secrets hygiene**: API keys only from env/user config; redacted from logs and crash
   reports; never written into the project dotfolder (which users will share).
8. **Crash reports are local-only** and scrubbed of file contents (paths and hashes only).

---

## 14. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Backward scrolling on x86 is subtly wrong | Erodes trust in every address shown | Anchor algorithm (§9.4) + property tests in Phase 1; never "fix" it with heuristics later |
| Ghidra's JVM start (10–20 s) makes pseudocode feel broken | The headline feature feels slow | Batch export at load, resident PyGhidra process, prefetch around the cursor (§7.6), honest progress (Phase 4). Never by substituting another provider — Law 9 |
| Business logic creeps into the TUI | Phase 5 CLI parity becomes a rewrite | Law 1 + Law 2 + the CI parity test, from Phase 1 |
| Bare `u64` addresses | Phase 9 becomes a full refactor | Law 4 newtypes on day one |
| Analysis blocks the UI on large files | Tool feels sluggish, reputation lost immediately | Law 3, streaming everything, budgets in §8 enforced per phase |
| Per-instruction data put in SQLite | Listing drops to ~1 ms/row; the tool feels broken | §7.2 rule: tier 1 is columnar arrays, tier 3 is SQLite. Enforced by the scroll-latency bench gate |
| Snapshot format drift silently loads garbage | Wrong addresses, lost trust | Version + hash + epoch in the manifest; mismatch or truncation ⇒ discard and re-analyse (Law 7 applies to our own files) |
| Data-flow hints confidently wrong | Worse than no hints | Everything `Provenance::Heuristic`, dimmed, says "unknown" rather than guessing; bounded CFG walks report incompleteness |
| A "helpful" silent fallback creeps in | Two runs disagree and the user cannot tell which tool produced what | Law 9; `ExternalUnavailable` carries the config key and the install hint |
| Feature creep before the core is solid | Nothing is finished well | Phase gates; no work from Phase N+1 before Phase N's boxes are ticked |
| External tool version drift (Ghidra 11 vs 12) | Stale or wrong cached output | Tool version in every cache key; `xtask doctor`; ADR when behaviour differs |
| Terminal left corrupted by a panic | Users lose their shell, and their goodwill | Panic hook restoring the terminal, tested (Phase 0) |
| Mouse capture breaks copy/paste | Constant low-grade annoyance | `F12` toggle, documented shift-drag bypass, `y` yank command |
| Hostile input panics or OOMs the tool | A crash on the sample you most needed to analyse | Law 7, the hostile fixtures from Phase 0, and allocation caps derived from real file size rather than header fields |
| Cache corruption loses user bookmarks | Unforgivable | Law 8: user data in separate files, atomic writes, never auto-deleted |
| `redbg` name collides with another tool | Install friction | Decide the published binary name in Phase 8 before any release |

---

## 15. Appendix A — Dependency shortlist

Run `cargo add` to resolve current versions; record what resolved in the phase notes. Rationale
matters more than the version number.

| Area | Crate | Why |
|---|---|---|
| TUI | `ratatui`, `crossterm` | The standard, actively maintained, good widget primitives, `TestBackend` for snapshot tests |
| Binary formats | `goblin` | ELF/PE/Mach-O/fat in one pure-Rust crate, zero-copy friendly. (`object` is the alternative; pick one, ADR it) |
| Memory mapping | `memmap2` | mmap without copying (§8) |
| Disassembly | `capstone` | Broad arch coverage immediately |
| Disassembly (x86 fast path) | `iced-x86` | Phase 8, benchmark-gated |
| Demangling | `rustc-demangle`, `cpp_demangle`, `msvc-demangler` | Readable symbols; Swift/ObjC handled separately |
| DWARF / PDB | `gimli`, `addr2line`, `pdb` | Source line info when present (Phase 2 stretch / Phase 8) |
| Hashing | `blake3` | Fast content identity for the session dir (§7.1) |
| Session DB | `rusqlite` (`bundled`) | Tier 3 store: transactions, WAL multi-process reads (§7.2) |
| Zero-copy snapshot | `rkyv` | Tier 2: the on-disk format *is* the in-memory format (§7.3.3) |
| Rank/select | `sucds`/`succinct`, or ~200 lines hand-rolled | The instruction-boundary bitmap (§7.3.1); hand-rolling is reasonable and fully testable |
| Bitmaps | raw `Vec<u64>` (prefer) or `bitvec` | Keep the hot path free of abstraction |
| Serialisation | `serde`, `serde_json`, `bincode` (cache), `toml` (config/themes) | |
| Parallelism | `rayon`, `crossbeam-channel` | Data-parallel analysis; message passing (Law 3) |
| Search | `memchr`, `aho-corasick`, `regex` | The engines behind ripgrep, called directly against mapped memory (§9.6) |
| File-tree search | `grep-searcher` | Only for extracted filesystem trees in Phase 6, which are genuinely files on disk |
| Full-text | SQLite **FTS5** (via `rusqlite`) | Pseudocode search, in the store that already holds it |
| Fuzzy matching | `nucleo` or `fuzzy-matcher` | Palette + panel filters |
| CLI | `clap` (derive), `clap_complete`, `clap_mangen` | |
| Errors | `thiserror`, `anyhow` | Typed in libs, contextual at the edges |
| Logging | `tracing`, `tracing-subscriber`, `tracing-appender` | |
| Clipboard | `arboard` | `y` yank; degrade silently over SSH (and fall back to OSC 52) |
| Carving | `binwalk` (v3 library) | It's Rust now — §2 |
| Entropy/compression ID | hand-rolled + `infer` | Small and fast |
| YARA (optional) | `yara-x` | Pure Rust, no system dependency (Phase 6 stretch) |
| Testing | `insta`, `criterion`, `proptest`, `assert_cmd`/`trycmd` | |
| Supply chain | `cargo-deny`, `cargo-audit` | Run in `xtask ci` |

Avoid, for now: async runtimes (`tokio`) — the workload is CPU-bound and process-driven;
threads plus channels are simpler and faster here. Revisit only if Phase 5's `serve` mode or
Phase 7's streaming HTTP genuinely needs it, and confine it to those crates if so.

---

## 16. Appendix B — JSON output examples (`redbg.v1`)

```jsonc
// redbg info ./target --json
{
  "schema": "redbg.v1",
  "file": { "path": "/Users/x/target", "size": 51232, "blake3": "9f2a…" },
  "format": "macho", "arch": "aarch64", "bits": 64, "endian": "little",
  "image_base": "0x100000000", "entry": "0x100003f9c",
  "slices": [ { "arch": "aarch64", "offset": 16384 }, { "arch": "x86_64", "offset": 49152 } ],
  "sections": [ { "name": "__text", "va": "0x100003f9c", "size": 3248,
                  "file_off": 16284, "perms": "r-x", "entropy": 6.12 } ],
  "packing": { "verdict": "none", "confidence": 0.97, "evidence": ["entry section entropy 6.12",
               "imports: 34", "no known packer section names"] },
  "analysis": { "functions": 42, "strings": 118, "xrefs": 903, "provenance": "symbols+heuristic" },
  "project_dir": "/Users/x/.redbg/9f2a1c4e-target"
}

// redbg disasm ./target --at entry --count 2 --json
{
  "schema": "redbg.v1",
  "instructions": [
    { "va": "0x100003f9c", "len": 4, "bytes": "fd7bbfa9",
      "mnemonic": "stp", "operands": "x29, x30, [sp, #-0x10]!",
      "class": "mem", "flow": "fallthrough", "refs": [],
      "comment": null, "function": "0x100003f9c", "section": "__text" },
    { "va": "0x100003fa0", "len": 4, "bytes": "fd030091",
      "mnemonic": "mov", "operands": "x29, sp",
      "class": "mov", "flow": "fallthrough", "refs": [] }
  ]
}

// redbg strings ./target --min 6 --jsonl   (one object per line, streamed)
{"schema":"redbg.v1","va":"0x100004010","off":16400,"enc":"ascii","len":13,"text":"Hello, world!","xrefs":1}

// error form (stderr, exit 4)
{"schema":"redbg.v1","error":{"code":"external_unavailable",
 "message":"Ghidra not found","hint":"Set external.ghidra_dir or run `redbg doctor`"}}
```

---

## 17. Appendix C — Ghidra integration notes (verified paths)

```bash
GHIDRA=/Applications/ghidra_12.0_PUBLIC          # prefer newest; 11.0.3 also present
$GHIDRA/support/analyzeHeadless \
    "<project_dir>/.redbg/<id>/cache/ghidra" redbgproj \
    -import "<binary>" \
    -scriptPath "<bundled scripts dir>" \
    -postScript RedbgExport.java "<out_dir>" \
    -analysisTimeoutPerFile 600 \
    -deleteProject false
```

- Java 21 is installed and satisfies Ghidra 11/12.
- `RedbgExport.java` (bundled in `crates/redbg-extern/scripts/`) should, in **one** JVM run,
  export: `functions.jsonl` (entry, size, name, signature, calling convention),
  `symbols.jsonl`, `xrefs.jsonl`, `datatypes.json`, and `decomp/<va>.c` for every function
  (or for a supplied address list). One cold run then serves the whole session.
- For on-demand decompilation after the batch run, use the **PyGhidra** feature present in
  `$GHIDRA/Ghidra/Features/PyGhidra`: a helper Python process opens the existing project once
  and answers NDJSON requests on stdin/stdout. Keep the protocol trivial:
  `{"op":"decompile","va":"0x100003f9c"}` → `{"ok":true,"c":"…","lines":[[va,line]…]}`.
- The line↔address map from the decompiler is what powers pane synchronisation (§ Phase 4).
  Ghidra exposes it through `DecompileResults`/`ClangTokenGroup`; extract it in the script
  rather than trying to reconstruct it later.
- Always record the Ghidra version in the cache key. The two installed versions will produce
  different output.

---

## 18. Appendix D — Stage 1 acceptance walkthrough

An agent finishing Phase 6 must run this by hand and paste the results into the phase notes.
It is written against binaries that exist on this machine.

1. `redbg /bin/ls` — opens in <250 ms at the entry point. The header shows `macho/arm64` (fat
   binary: the arm64 slice is selected automatically). A session appears at
   `~/.redbg/sessions/<stamp>_ls_<hash8>/`; `redbg session path /bin/ls` prints it.
2. `↓`×20, `PgDn`×5, `PgUp`×5, `↑`×20 — the cursor returns to exactly the starting address.
3. `g` → type `main` → Enter — jumps to `main` if symbolised, else reports "no such symbol"
   without closing the dialog.
4. `Tab` → Strings → `/` → `usage` → Enter — jumps to the string; `x` shows its xrefs;
   `Enter` on an xref lands on the referencing instruction, whose line shows the string
   inline as a comment.
5. `b` — bookmark it, label it "usage string". Bookmarks tab shows it.
5b. Functions tab: sort by `→in` descending — the most-called helper is at the top; sort
    ascending — candidates for dead code. Strings tab: sort by `refs` — the strings that
    actually matter rise above the linker noise.
5c. On an instruction using a register (e.g. `mov x1, x8` / `mov rsi, rax`), press `d` — the
    cursor jumps to the instruction that set it, and the status line resolves the value where
    it is statically computable. `Esc` returns. `Ctrl-T` shows the call tree of the containing
    function.
6. `p` — Ghidra decompiles the containing function; progress is visible; the pseudocode pane
   syncs to the listing cursor. `Esc` cancels cleanly if it takes too long.
7. `Ctrl-C`/`q` then reopen `redbg /bin/ls` — **warm start <150 ms with no re-analysis**
   (snapshot `mmap`), same session directory reused, cursor and bookmark restored.
8. `redbg functions /bin/ls --json | jq '.functions | length'` — matches the TUI's count, in
   <150 ms warm.
9. `redbg strings /bin/ls --min 8 --jsonl | head -5` — streams immediately.
9b. `redbg dataflow /bin/ls --at <va> --reg x1 --json` — same answer the TUI gave in step 5c.
9c. Run a CLI query **while the TUI is open on the same binary** — both succeed (SQLite WAL).
10. `redbg carve tests/fixtures/firmware.bin --extract` then open an extracted payload as a
    second document; the breadcrumb shows the parent → offset → child chain.
11. `m` — the entropy minimap renders, with the packed region visibly hotter.
12. `kill -9` the process mid-session; reopen; bookmarks and comments are intact and the
    index snapshot either loads or is cleanly discarded and rebuilt — never half-read.
13. Resize the terminal to 70 columns — the side panel collapses cleanly; to 50 — a polite
    "terminal too small" message; back to 120 — everything returns.
14. `NO_COLOR=1 redbg --plain /bin/ls` — readable, no escape sequences beyond cursor control.

---

## 19. Handoff notes

_Each agent appends a dated entry here when finishing a phase: what landed, what was harder
than expected, what the next agent should be careful about._

- **2026-09-12 — Fuzzing removed at the user's request.** The `fuzz/` directory and every
  reference to `cargo-fuzz` are gone. Hostile-input coverage now rests entirely on the
  deliberately malformed fixtures in `tests/fixtures/hostile/` — truncated headers, absurd
  section counts, declared sizes far beyond the file — which the loader tests consume
  directly. Law 7 is unchanged; only the tooling for exercising it is narrower.
- **2026-09-12 — Search design decided (§9.6).** Five data shapes, five engines, one query
  syntax. Deliberately **not** ripgrep for the core: its speed comes from `regex` and
  `memchr`, which we call directly against already-mapped memory, whereas shelling out to
  `rg` would first require materialising our data as text — the one thing the index exists to
  avoid. `grep-searcher` is the right tool for extracted filesystem trees in Phase 6, where
  the data really is files on disk. Disassembly search queries the index structurally
  (`insn:`, `call:`, `reg:`, `imm:`) instead of rendering 600 MB of text, with a streaming
  reused-buffer fallback for genuine regex. Pseudocode uses SQLite FTS5, already in the store.
- **2026-09-12 — Feature requests recorded: bytes column and unified marks.**
  The raw instruction-bytes column (§9.2) is IDA-style: left of the instruction, dimmest
  theme slot, 8 bytes by default, never selectable, configurable width or off entirely. It
  truncates rather than wraps by default so that one instruction stays one line, which the
  whole navigation model depends on. §9.3 now states that instruction colour is assigned
  from `InsnClass` rather than mnemonic text, which is what makes it consistent across
  architectures. Bookmarks and comments became **one** `Mark` type with a `kind` (§5, §7.4):
  one table, one persistence path, one panel listing both; comments additionally render
  inline on the instruction line.
- **2026-09-13 — Twenty-six themes, a real canvas background, and `ui.theme` wired up.** The setting was written to
  config and read by nothing: `App` hardcoded `Theme::dark()`, so `REDBG_THEME` did nothing and
  `NO_COLOR` — which sets `ui.theme = "mono"` — selected a theme that did not exist. Both work
  now. Eight dark palettes were added (Monokai, Monokai Pro, Dracula, Nord, Gruvbox Dark, One
  Dark, Tokyo Night, Catppuccin Mocha) plus the greyscale `mono` that `NO_COLOR` needs.
  Each is mapped onto the *semantic* slots rather than transcribed, so the meaning of a colour
  is the same in every theme — control flow is the primary accent, jumps orange, returns red,
  syscalls purple, arithmetic green — and a reader who learns the palette once keeps it. The
  §9.2 invariants are asserted for every theme rather than only the default: the bytes column
  recedes behind the address column, the cursor's address stands out, a nop recedes behind
  control flow, and a call never looks like a move. Selectable from Settings → Display, applied
  live as the cursor moves over the choice.

  The choice persists: closing the settings dialog writes `ui.theme` to the user's own config
  and every later session opens with it. `Config::set_user_value` edits that one key in the
  file's own table rather than saving the loaded configuration, because the loaded one has the
  project `.redbg.toml` and every `REDBG_*` override folded into it — writing it back would
  bake a project's choice into the global file, and would freeze today's defaults into every
  key the user never set. The result is parsed before it is written, so a bad value leaves the
  old settings rather than a file redbg cannot read.

  `REDBG_THEME` was removed outright: a preference that the settings dialog saves must not be
  silently outranked by the environment. `NO_COLOR` stays (§9.1) but is now a render-time
  override in `Theme::resolve` rather than a rewrite of `ui.theme` — previously a single
  `NO_COLOR=1` run could have been persisted as the user's permanent choice.

  A second gap turned up while adding them: there was no canvas background slot at all. Only
  the current line and the menu bar were painted, so every palette showed the terminal's own
  ground underneath — which is most of what distinguishes one dark theme from another, and
  meant none of them really looked like the theme they were named after. `Theme::bg` now
  paints the frame and all six modals, so a dialog is opaque rather than a hole.

  The set then grew along two axes the ground made possible: palettes with genuinely
  different grounds (`darcula` `#2B2B2B`, `dimmed`, `palenight`, `zenburn` `#3F3F3F` — a true
  mid grey, the lightest here) and vibrant high-contrast ones (`synthwave`, `neon`, `vivid`,
  `matrix`). Eight of the tinted palettes also ship a `-black` variant produced by
  `Theme::on_black`, which overrides only the three ground slots — derived rather than copied,
  so a variant can never drift from its parent, and a test asserts every accent matches while
  the ground differs.

- **2026-09-13 — The four research follow-ups completed.**
  - **dyld chained fixups decoded** (`redbg-binfmt::fixups`). A modern Mach-O stores packed
    chain entries where pointers used to be, which is what defeats Objective-C, Swift and
    vtable walking on anything built since macOS 12. Decoding is on demand — the caller has a
    slot address and the word it read, and the parser supplies the segment's pointer format —
    rather than walking every page chain to answer one question. Binds resolve to their import
    name, so an external superclass is named rather than guessed. Verified on a freshly built
    `LC_DYLD_CHAINED_FIXUPS` binary (`Widget : NSObject` with its methods) with the classic
    `LC_DYLD_INFO_ONLY` path unchanged.
  - **Swift reflection parsed** (`__swift5_fieldmd`). Real stored properties with types, via
    the 32-bit self-relative pointers Swift metadata is built from — including *symbolic
    references*, where the name is not a string at all but a control byte and an offset to a
    context descriptor. On the sample app this recovers `AppDelegate { window: NSWindow?,
    nameField/keyField/statusLabel: NSTextField? }`, matching the source.
  - **Go `pclntab` function recovery.** Found by magic rather than section name, since it is
    `__gopclntab`, `.gopclntab` or unnamed depending on the format. Implemented to the Go 1.18+
    layout and unit-tested against a synthetic table built to spec — **not yet verified against
    a real Go binary**, because no Go toolchain or Go binary exists on this machine.
  - **Type propagation** (`redbg type sig`, `redbg type trace`, `redbg-engine::typeflow`). A
    prototype bound to a function shows above its pseudocode; a struct bound to a register is
    followed forward, naming every `[reg + offset]` it touches. The walk stops at a write to
    the register, because past that point the pointer is not the object the type described —
    a short honest trace beats a long wrong one, and following it across branches needs the
    CFG dataflow redbg still lacks.
  - **Decompiler-level diffing** (`redbg diff --decompile`) with an LCS line diff and unified
    context, run only on the functions the structural pass flagged.
  - **Two-hash matching.** Testing the diff on a real patch exposed a flaw: a mnemonic-only
    fingerprint cannot see `x * 3` become `x * 5`, so a constant edit read as *identical*. The
    fingerprint is now coarse (mnemonics, for **matching** across builds) plus fine (operands
    with addresses normalised out, for **change detection**), which is the correct separation.
  - **Similarity matching** through inlining and optimisation: a `MinHash` sketch of mnemonic
    3-grams, an inverted index over gram hashes so the pass is not quadratic, and best-pair-
    first assignment so a strong match is never stolen by a weaker one considered earlier.
  - **Generic palette execution** (`redbg-engine::execute`, registry `ArgSpec`). Every command
    declares its arguments; the palette walks them, prompts for each, and runs the command
    through one executor returning structured data, which the TUI shows in a scrollable
    viewer. A coverage test asserts every registered command is known to the executor, so the
    registry and the executor cannot drift.

- **2026-09-13 — Five research features landed (Stage 2 groundwork).** Each is a new,
  additive module with its own tests, its own CLI command, and a JSON contract, wired without
  disturbing the existing surfaces:
  - **Analysis manifest** (`redbg manifest`, `redbg_engine::manifest`): a reproducible record
    — binary content hash and scheme, redbg version, analysis parameters, the resolved
    decompiler and its version, the tool survey. The provenance a research result needs to be
    checkable by someone else.
  - **Language-runtime metadata** (`redbg runtime`, `redbg_analysis::runtime`): detects
    C/C++/Objective-C/Swift/Go/Rust from sections and symbols with evidence, walks the ObjC
    class list to classes and methods, recovers Swift `Module.Type` names, and parses the Go
    build-info blob. Defensive on pointers so a chained-fixups binary degrades to names rather
    than garbage — full chained-fixup decoding is the noted follow-up.
  - **Binary diffing** (`redbg diff`, `redbg_engine::diff`): matches functions across two
    builds by an address-invariant mnemonic-sequence fingerprint, then by name, reporting
    identical / renamed / changed / added / removed. Verified: self-diff is all-identical, a
    one-byte edit isolates exactly the touched function.
  - **Type modelling with propagation** (`redbg type`, `redbg_model::types`): a type
    vocabulary (primitives, pointers, arrays, named structs, prototypes) with C-rule layout, a
    compact parser, session-persisted definitions and applications, and an overlay that lays a
    struct over an address and reads each field's live bytes — the shape propagating onto
    memory.
  - **The command registry** (`redbg_engine::registry`, `redbg commands`): one catalogue of
    every command, with parity mechanically enforced — a test fails unless the clap tree and
    the registry list the same commands, and only commands that block on a terminal may be
    withheld from what `--agents-read-this` prints. The TUI reads the same catalogue through a
    `:` command palette. New features register once and are reachable from the CLI, an agent
    and the palette by construction.

- **2026-09-13 — IDA landed as a decompiler provider (Phase 4).** `redbg decompile --provider
  ida`, `external.decompiler = "ida"`, and the Settings picker all reach it. What the provider
  knows about IDA was measured with `RedbgProbe.py` on IDA Professional 9.1 rather than read
  out of the documentation, because none of it is what the documentation suggests: `-A -S` is
  not headless without `TVHEADLESS=1`; IDA splits `-S` on spaces itself and takes script
  arguments through `idc.ARGV`; `-c` is what answers the "database exists" prompt; and the
  line↔address map comes from the `COLOR_ADDR` anchors resolved through `cfunc.treeitems`,
  which mapped 34 of 42 lines on a sample function where `get_line_item` managed 18.
- **2026-09-13 — Decided (Law 9): `redbg setup` chooses, redbg never does.** A fallback chain
  — IDA, then Ghidra, then Binary Ninja — was asked for and rejected as exactly the silent
  substitution Law 9 exists to prevent: two machines would decompile the same binary with
  different tools and neither user would know. Instead the choice is made **once, visibly, by
  the user**: the first launch of the interface opens a wizard that surveys what is installed,
  shows each candidate with the installation it found, and records the answer — name *and*
  resolved path — in `~/.config/redbg/config.toml`. The preselected row is the best tool
  actually present, so accepting it is one keystroke, but nothing is written until the user
  says so, and `none` is an answer. Nothing else ever starts the wizard: an agent driving the
  CLI must never meet a prompt, so a non-interactive command with no decompiler configured
  fails with `ExternalUnavailable` naming `redbg setup`.
- **2026-09-13 — Config gained a project layer.** `.redbg.toml`, found by walking up from the
  working directory, overlays the user's file; the two merge section by section rather than
  replacing, so a project that wants a different decompiler says so in three lines and
  inherits the rest. Precedence: defaults → user config → project config → `REDBG_*` → flags.
- **2026-09-12 — Feature request recorded (Phase 8.1): `redbg setup`.** A guided install
  experience that surveys the optional tooling (Ghidra, radare2, Binary Ninja, IDA, binwalk,
  upx, zig), explains what each one unlocks in redbg's terms, offers the right install
  command per platform, and writes the resolved paths into the config for tools that do not
  live on `PATH`. Deliberately confirm-before-installing, and discovery only — it configures
  which provider is used, never substitutes one at runtime (Law 9). The survey code it needs
  already exists in `redbg-extern` from Phase 0.
- **2026-09-12 — Phase 0 landed.** Workspace of ten crates plus `xtask`; dependency
  direction enforced mechanically by `xtask ci`. `redbg-model` has the typed addresses
  (Law 4), the error type with stable JSON codes and exit statuses, and `Provenance`.
  `redbg-session` has the `~/.redbg` store layout, session ids, UTC datestamps and layered
  config. `redbg-extern` has tool discovery, shared by `redbg doctor` and `xtask doctor` so
  they cannot drift. `redbg-tui` has the terminal guard and panic policy. 37 tests, clippy
  pedantic clean with `unwrap_used`/`expect_used`/`panic`/`indexing_slicing` denied in the
  library crates.
  - **Two real bugs were caught by their own tests while writing this**, both worth knowing
    about: `SessionPaths::contains` compared a canonicalised base against a
    non-canonicalised target, which fails on macOS because `/tmp` is a symlink to
    `/private/tmp` — it now resolves the longest existing prefix of both sides; and the
    `civil_from_days` date maths needed checking against `date -u` rather than against
    constants written from memory.
  - **Open question for Phase 1: ELF fixture coverage.** No cross compiler is available
    (`zig` absent, Docker installed but not running, no `*-linux-gnu-gcc`). Developing the
    loader against Mach-O and PE only risks format-blind design. Options: `brew install zig`
    (one tool, covers ELF x86_64 + aarch64 + PE), start Docker, or commit small pre-built
    ELF fixtures. **Ask before installing anything.**
  - Carry-overs into Phase 1, both blocked on code that does not exist yet: file logging
    into the session `logs/` directory, and the catch-unwind boundary around worker jobs.
  - `cargo-deny` is not installed; `xtask ci` announces the skip rather than passing
    silently over it.
- **2026-09-12 — Storage, xref/data-flow, and naming revision.** Tool renamed **`redbg`**.
  Session state moved out of the binary's directory into `~/.redbg/sessions/<stamp>_<name>_<hash8>/`
  (§7.1). Added the three-tier storage design (§7.2–7.4): columnar hot index + zero-copy
  `mmap` snapshot + SQLite for user data and pseudocode. The instruction-boundary bitmap with
  rank/select (§7.3.1) **replaces the anchor-and-resync heuristic** for backward scrolling —
  exact and O(1). Added analysis tiers T0–T4 (§7.5) and the caching policy table (§7.6).
  New **Phase 3 — cross-references and data flow**; later phases renumbered +1, so Stage 1 is
  now Phases 0–6.
- **2026-09-12 — Phase plan authored.** Environment verified (§2): Ghidra 11.0.3 + 12.0 with
  PyGhidra, Java 21, binwalk 3.1.0 (Rust), radare2 6.1.4, capstone, lldb; `upx` and `yara` are
  **not** installed. Repo was an empty `cargo new` with a single `src/main.rs` and no commits.
  Start at Phase 0: convert to a workspace before writing any feature code.
