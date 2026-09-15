# NEXT_PASS.md

Everything asked for that is **not yet done**, plus gaps found while building. Written
2026-09-12. Companion to [PLAN.md](PLAN.md), which holds the architecture; this file holds
the backlog.

Ordered by what blocks the most other work.

---

## 1. CLI parity — the big one

**Status: partial, and the important half is missing.**

### What exists

| TUI capability | CLI command |
|---|---|
| Header / sections / slices | `redbg info` |
| Listing | `redbg disasm --at --count --bytes` |
| Functions panel | `redbg functions --filter` |
| Strings panel | `redbg strings --min --filter` |
| Cross-references | `redbg xrefs --to --from --kind --limit` |
| Imports & exports (Image tab) | `redbg symbols --kind --filter --by-name` |
| Hex view | `redbg bytes --at --len --format --width` |
| Bookmarks | `redbg bookmark list\|add\|rm --at --text` |
| Comments | `redbg comment list\|set\|rm --at --text` |
| Renames | `redbg name list\|set\|rm --at --text` |
| Pseudocode | `redbg decompile --func --provider --refresh --list` |
| Extract | `redbg extract --out` |
| Carve tab + entropy | `redbg carve` |
| Ctrl-F find / filter | `redbg search -q --from --limit` |
| Tool survey | `redbg doctor` |
| Config, sessions | `redbg config`, `redbg session` |

The write commands share the session store with the TUI: a bookmark added by a script is on
screen the next time the binary is opened, and one added in the TUI is listed by the CLI.

### What is missing

- **Patching** — `Space` in the TUI edits an instruction; there is no `redbg patch`. Worth
  doing *after* the copy-on-write question below is settled, so the CLI does not have to
  invent its own answer to "which file am I writing".
- **`redbg entropy [--window N]`** — currently only folded into `carve`.
- **`redbg resolve <expr>`** — the address grammar (`0x1000`, `main`, `.text`, `entry`) has
  no standalone command, so a script cannot ask "where is `main`".
- **`redbg functions --sort name|addr|size|refs`** — the panel sorts, the CLI does not.
- **Raw mode** — `LoadOptions::raw` exists and the TUI cannot reach it either, so
  `redbg extract` on a headerless firmware image fails at load rather than carving it.
- **Operand number formats, register dataflow, undo/redo** — TUI-only, and deliberately so
  for now: they are gestures rather than queries.

### Still no command registry

PLAN.md §3 Law 2 says one registry that the TUI binds keys to and the CLI dispatches to.
There is not one. The parity above was restored by hand and will drift again the next time a
feature lands with a key binding and no command, which is exactly how it drifted before.

### What is *wrong*, not merely missing

**Every CLI invocation re-runs the whole analysis.** Measured today: a 13 MB binary takes
0.17 s per call, and the second call takes exactly as long as the first. `/bin/ls` takes
23 ms. On a 200 MB firmware image this is seconds, every call, and an agent asking twenty
questions pays it twenty times.

What *is* shared between processes: marks and pseudocode, both in SQLite with WAL. What is
not: the instruction index, functions, cross-references, strings, entropy — everything the
analysis produces.

The fix is already designed and not built: **the zero-copy analysis snapshot** (PLAN.md
§7.3.3). Persist the columnar index to `index/` with `rkyv` or a flat layout, so a warm open
is `mmap` plus a manifest check with no deserialisation pass. Budget in §8 is **< 10 ms** for
a 200 MB binary. This is the single highest-value item in this file: it makes CLI parity
worth having, and it is what the plan's warm-open promise rests on.

### And parity is not enforced

PLAN.md §6 specifies a **command registry** — one list of capabilities that the TUI binds
keys to and the CLI dispatches to, with a CI test asserting every command is reachable from
both. That was never built, so parity is maintained by discipline, which is precisely how it
drifted: `n` (rename), `c` (carve), `E` (extract) and `p` (decompile) all exist in the TUI
with no CLI equivalent, and nothing caught it.

Build the registry before adding the missing commands, or the same drift recurs.

### Related

- **`redbg serve --stdio`** (PLAN.md Phase 5) — a long-lived NDJSON session holding the
  analysed binary in memory. Analysing once and answering a hundred questions beats a
  hundred cold starts.
- **Shell completions and a man page** (`clap_complete`, `clap_mangen`).
- **Worked examples for agents** — `--agents-read-this` orients; a walkthrough of a real
  investigation would go further.

---

## 2. Asked for, not yet built

### Text selection scoped to a pane

Highlighting instructions currently selects across the whole terminal, including the side
panel, because that is the *terminal's* selection and it knows nothing about panes. Scoping
it means redbg owning selection: drag tracking, its own highlight, and copy to the system
clipboard. That changes how copy/paste behaves in every terminal, so it is worth a decision
before building.

### File menu

- **Open…** — opening another binary at runtime is stubbed; the menu says so.
- **Save session** — stubbed. Marks already persist on every edit, so this would be an
  explicit flush plus export.

### Unpacking

`upx -d` is not wired up (`upx` is also not installed on this machine). The original ask was
"see how it's packed, unpack it, load pieces into the disassembler view" — carving and
loading work, packer detection and unpacking do not.

### Packer detection

PLAN.md Phase 6 specifies a signature DB (UPX, ASPack, Themida, VMProtect, PyInstaller, Go,
Rust, .NET) scored against section names, entry entropy and import counts, with the verdict
in the header and a "why" popover listing the evidence. Not started. `redbg info --json`
currently reports `"packing": null`.

### Extract a *single* carve finding

Today `E` extracts everything binwalk can and opens each artifact. The ask was to unpack
**one selected section** and load it. Needs per-finding extraction (`binwalk --include`, or
slicing the range ourselves and opening it in raw mode).

### Entropy graph per section

The Carve tab shows an entropy bar per finding. Not done: entropy per *section*, and the
full-file minimap (PLAN.md Phase 6) showing section boundaries, carve hits and the current
viewport as a navigation aid.

### Graph view

Deferred to v2 by agreement. The call tree (`Ctrl-T` in PLAN.md §9.5.2) is also not built.

### Agent tab

Placeholder. Phase 7, alongside the LLM layer.

### LLM pseudocode refinement

The original ask — "ChatGPT integration which takes the pseudocode and makes it more
readable, as a toggleable layer". PLAN.md Phase 7 has the design, including the consent
model. Not started.

### Debugger

Stage 3. The seams exist (`MemorySource`, typed addresses, multi-document workspace,
reserved `debug.*` namespace and `breakpoints` table); no debugger code is written.

### `redbg setup`

PLAN.md Phase 8.1 — the guided installer that surveys optional tooling, explains what each
unlocks, offers the right install command per platform, and writes resolved paths into the
config. The survey it needs already exists in `redbg-extern`.

---

## 3. Gaps found while building

These were not asked for; they are things that are wrong, incomplete, or silently
misleading, and each has a concrete symptom.

### Analysis is synchronous at load — **done**

T1 is a parallel chunked sweep (`sweep_parallel`), T3 runs alongside T2, every tier reports
into a shared `Monitor`, and the TUI enters the terminal before opening so a cold analysis
draws `T1 ▓▓▓▓░░ 74%` and takes `Esc`. Cancelling exits with status 5 rather than half an
index — a partial bitmap is not a smaller answer, it is a wrong one.

On a 5.8 MB library: 2.08 s → 1.47 s cold, of which descent is now the bulk.

What is *not* done: results do not stream in tier by tier. The UI is usable only once the
open returns, because a `Document` owns a Capstone handle that is not `Send`, so it cannot
be built on a worker and handed over. The screen moved to the worker instead, which buys
progress and cancellation but not incremental publication.

### Cold analysis is cached — **done**

`crates/redbg-engine/src/snapshot.rs` writes the columnar index to the session's `index/`
directory keyed by content hash, architecture and an analysis schema version. Warm open is
`mmap` + validate + bulk array reads: **8–10 ms** for that 5.8 MB library against 1.5 s of
analysis, and `redbg info` on it went 2.13 s → 0.045 s.

Not literally zero-deserialisation as PLAN.md §8 describes it — the arrays are copied out
rather than borrowed from the mapping, because borrowing needs a self-referential struct and
the workspace denies `unsafe_code` outside `mmap.rs`. Addresses are stored as 32-bit offsets
from a base to halve what has to be copied.

### Search is partly built — **mostly done**

Ctrl-F searches the listing and filters the panel tab on show; `redbg search -q …` reaches
the same engine. Scopes: unscoped (the rendered listing row, headers and inline names
included), `sym:`, `str:`, `bytes:` with `??` wildcards, `insn:`, `imm:`, `reg:`, `pseudo:`,
`call:`, each optionally followed by `re:` or `fuzzy:`.

- **`imm:`** compares numbers rather than text, so `imm:4096` finds `mov w1, #0x1000`. It
  reads signs (`imm:-8` finds `[rbp - 8]`) and does not mistake `r15` for the number 15.
- **`reg:`** uses capstone's operand access lists, not the operand text, so `reg:x1` finds
  `str x0, [x1]` and `reg:rax` finds `eax`.
- **`pseudo:`** searches decompilations already cached in the session. It never starts a
  decompiler run to answer a search, and an empty cache is reported as an empty cache.
- **Fuzzy matching** is `fuzzy:`, ranked so `mem` puts `memcpy` above
  `__cxx_managed_epilogue_memoisation`. Written in-house rather than with `nucleo` because
  every good fuzzy matcher on crates.io is copyleft and `deny.toml` is permissive-only.
- **Cancellable**, via the same `Monitor` the analysis tiers use: `Esc` stops a scan and it
  reports what it found and that it was stopped, which is a third answer distinct from
  "no matches" and "out of budget".

Still not **streaming**: results arrive when the scan finishes rather than appearing one by
one, for the same `Send` reason as the analysis tiers.
- **Parse errors as you type** in the find box. The panel filter does this; the listing
  find reports on Enter.
- **`--json` for search is there, but there is no `redbg search --scope` form** — the scope
  travels inside the query string, which is fine for a person and awkward for a script.

### Register dataflow follows the listing, not the control-flow graph

`←` picks an operand and `Enter` on a register answers "what set this" by walking back
through the preceding instructions to the last one that writes it, stopping at the start of
the function. Within a basic block that is exactly right, and that is where the question is
nearly always asked. It does **not** follow branches: a value that arrives from another
block, or one written on only one side of an `if`, is not found — the walk reports nothing
rather than the wrong instruction. Real dataflow wants the block graph and a proper
reaching-definitions pass.

Register access comes from capstone's operand access flags plus its implicit read/write
lists, so x86 and aarch64 are covered and every other architecture answers "I cannot tell"
rather than "nothing writes it". A `bl`/`call` is not treated as writing the return
register: that is an ABI convention, not something the encoding says.

### Cross-reference cap is silent — **done**

`Document::references_capped` returns what it dropped, the listing draws `… N more` above
the stack, and `redbg xrefs` prints the same and carries `hidden` in its JSON.

### Two different meanings of "outgoing" — **done**

The column is labelled `calls`, in the panel and in `redbg functions`, because that is what
it counts. `xrefs --from` keeps "references from", which is the other, wider question.

### Import addresses on PE and ELF

**Done for Mach-O.** Each import is bound to its `__stubs`/`__auth_stubs` entry through the
indirect symbol table, the stub is seeded as a named function, and a call renders as
`bl _acl_free` instead of `bl sub_100004304`. Note that the obvious route — goblin's
`imports()`, which reads `LC_DYLD_INFO` bind opcodes — returns nothing at all on anything
built for macOS 12 or later, because Apple now emits `LC_DYLD_CHAINED_FIXUPS` instead.

**Done for PE and ELF too.** goblin's `Import::rva` is the hint/name string, not the slot;
`Import::offset` is the IAT entry, and using the wrong one put every PE import a few bytes
apart in `.idata` where no code points. ELF imports have `st_value == 0` in the symbol table,
so the addresses come from `.rela.plt` and `.rela.dyn` instead.

Stub naming is one shared pass in `redbg-analysis` (`bind_thunks`) that follows the jump
rather than assuming a layout, so a lazy PLT, a `.plt.sec` entry, an `adrp`/`ldr`/`br`
sequence and an MSVC `jmp [__imp_x]` all work. On IDA's aarch64 Android debug server it names
167 stubs; `call 0x2ed30` now renders as `; malloc`.

PLT entries nothing reachable calls are still `sub_`: they are never discovered as functions.
That is function discovery, not binding.

### PE and ELF have no function-start table — **done for PE**

`.pdata` (the x64/ARM64 exception directory) is now read into `function_starts`, deduped —
chained unwind info gives one function several entries. The bundled PE fixture went from 34
discovered functions to 91, with real extents. x86-32 PE has no exception directory and ELF
has no equivalent at all, so both still lean on symbols, descent and prologue scanning.

### Only one decompiler provider — **partly**

Ghidra and IDA both work. Binary Ninja and radare2 are hidden from the setup wizard and the
settings dialog rather than offered and failing at the point of use; `provider_by_name` still
names them as planned, so an existing config that says `binaryninja` gets an explanation.

### No command palette, no rebindable keys

PLAN.md §6 and §10 specify both, including `ida`/`binja` keymap presets. Keys are hard-coded.

### Theme is hard-coded — **done**

Nine themes ship (`dark`, `monokai`, `monokai-pro`, `dracula`, `nord`, `gruvbox`, `one-dark`,
`tokyo-night`, `catppuccin`, `mono`), chosen in Settings → Display or with `ui.theme` /
the config file, and `NO_COLOR` now reaches the greyscale one as a render-time override. The
choice persists: the dialog writes `ui.theme` back to the user's config on close, surgically.
Still to come: the *other* settings the dialog edits are still session-only — the same
`set_user_value` mechanism would persist them, which is Phase 8's job for the set as a whole —
and a light theme, since every palette here is dark.

### No snapshot tests for the TUI

PLAN.md §12 specifies `ratatui::TestBackend` plus `insta` snapshots at three terminal sizes.
Rendering is currently verified by driving a pty by hand, which caught real bugs but is not
a regression net.

### Binwalk extraction trust boundary

Extraction is confined to the session directory and returned paths are checked, but binwalk
does the writing, so that check is a backstop on its behaviour rather than a guarantee about
it. A stronger answer is extracting into a temporary directory we create and own.

### `redbg info` still reports `packing: null`

The JSON schema advertises a field that is never populated. Either implement it (see above)
or remove it from the schema until it is real.

---

## 4. Agreed additions

Proposed and accepted 2026-09-12. Ordered within each group by value per unit of work, and
each notes what it depends on — several of these are only sensible after earlier items land.

### Library function identification (FLIRT-style)

Signature-match statically linked library code so `sub_401000` reads as `memcpy` or
`SSL_read`. **The largest readability win available**, and it compounds: every other feature
here reads better once the library noise is named. On a stripped static binary this is the
difference between 900 anonymous functions and 200 real ones.

Needs a signature format (pattern plus mask plus a tail hash, the way FLIRT works), a
signature store, and a matching pass after function discovery. Generating signatures from
real libraries is a second project; consuming an existing set is the place to start.

### Function emulation

Run one function under an emulator (`unicorn`) with chosen inputs, to resolve what static
analysis cannot: decrypted strings, computed jump tables, obfuscated constants. Attacks
exactly the cases where the listing stops being useful.

Depends on a `MemorySource` that can be written to — the trait is already there (Law 5) and
the debugger will want the same thing, so this is shared groundwork rather than a detour.
Must be loudly sandboxed: this executes bytes from the target.

### Binary diffing — **first cut done**

`redbg diff a b` matches functions by an address-invariant mnemonic fingerprint then by name,
reporting identical / renamed / changed / added / removed (`redbg_engine::diff`). `--decompile` shows an LCS line diff of each changed function's pseudocode, matching now uses a
coarse hash for pairing and a fine one for change detection (so an edited constant is caught),
and a `MinHash` similarity pass matches functions through inlining and optimisation. Still to
come: a byte-level diff, and call-graph-aware matching for functions whose bodies changed too
much for gram overlap.

### Types and structures — **first cut done**

`redbg type` defines structs, typedefs and prototypes (`redbg_model::types`), lays them out
with C alignment rules, persists them and their applications in the session, and overlays a
struct on an address reading each field's live value (`redbg type at`). `redbg type sig` binds a prototype to a function and shows it with the pseudocode, and
`redbg type trace` follows a register naming the struct fields it touches. Still to come:
nested-struct descent in the overlay, re-basing the trace through pointer arithmetic
(`add rdi, 0x68` currently ends it), and following the type across branches, which needs
CFG-aware dataflow rather than the straight-line walk redbg has.

### Patching: writing it to disk

**Editing is built.** Space on an instruction opens a dialog with the instruction in it,
syntax-coloured and editable; what is typed is assembled by the system `as` (or read as raw
hex) and shown as bytes *and* as disassembly before Enter commits it. The patch lands as a
`Patch` mark holding `original|patched|live`, a comment records what the line used to say,
`z` swaps between the two, Ctrl-Z undoes, and deleting the mark from the Marks tab reverts
the bytes. The mark is the truth and the image is made to match it, which is why every one
of those routes works without knowing that patches exist.

**Nothing is written to disk yet.** A patch lives in the image's overlay, so it is visible
everywhere — listing, analysis, search, the decompiler's input — and vanishes when redbg
exits. What is left:

- The copy-on-write decision on the first patch: modify the loaded binary in place (naming
  its path) or copy it into the session folder, with the session's marks and caches copied
  alongside, and an offer to reopen the copy. Afterwards a copied binary is edited inline
  with no further asking, and a permission failure on the original forces the copy.
- Writing the overlay through to whichever file was chosen, at `va_to_file` offsets.
- Re-running analysis after a patch. Instruction boundaries survive — a replacement must be
  exactly the length of what it replaces — but cross-references from the patched instruction
  are stale until the binary is reopened.



**This reverses an explicit non-goal in PLAN.md §1**, which said redbg reads and does not
write. Taken deliberately. It brings real obligations: never modify in place, always write a
copy; make the patched state visible in the listing rather than silently altering what is
shown; and keep the original bytes recoverable. Needs an assembler (`keystone`, or Capstone's
counterpart) and a patch set persisted with the session.

### IDA as a decompiler provider — **done**

Built and driven on IDA Professional 9.1. `redbg decompile --provider ida`, `external.decompiler
= "ida"`, and Settings → Decompiler all reach it, and `redbg doctor` reports the installation
it found. What the provider knows about IDA was measured with
`crates/redbg-extern/scripts/RedbgProbe.py` rather than read out of the documentation, and the
answers are worth keeping because none of them is what the documentation suggests:

- **`-A -S` alone is not headless.** `idat` drives a TVision text UI and refuses to start with
  redirected stdio unless `TVHEADLESS=1` is set; given a terminal it reads it directly, which
  from the TUI means eating the user's keystrokes. The provider sets the variable and gives
  the child a null stdin.
- **Script arguments arrive in `idc.ARGV`, not `sys.argv`**, and IDA splits the value of `-S`
  on spaces itself — a path with a space in it is silently truncated. The provider runs `idat`
  with its working directory set to the session's and passes bare names it chose.
- **`-c` is what avoids the "database already exists" prompt** that `-A` does not answer.
- **The line↔address route is the anchor tags, not `get_line_item`.** Of the three candidates,
  `get_line_item` mapped 18 of 42 lines on a sample function, `get_eamap` and `get_boundaries`
  are keyed by ctree item rather than by line, and reading every `COLOR_ADDR` anchor in the
  line and resolving it through `cfunc.treeitems` mapped 34. Braces and blank lines carry
  their enclosing block's address and are dropped, or `{` highlights for the first instruction
  of every function.
- **IDA 9 dropped the 32/64 split**: there is one `idat`, not `idat64`. Discovery prefers
  `idat64` where both exist, because before 9 the plain one addresses 32-bit databases only.

The licence constraints stand: `idat` and IDAPython ship with IDA **Pro** only, and Hex-Rays
is licensed separately and per architecture — the script reports that refusal as such rather
than as an empty result, so "no pseudocode" and "no licence for this architecture" read
differently.

### Language-runtime metadata — **Go and Rust done**

`redbg runtime` detects C/C++/ObjC/Swift/Go/Rust, walks ObjC classes to their methods, and
recovers Swift `Module.Type` names (`redbg_analysis::runtime`).

Go (`redbg_analysis::golang`) reads all four `pclntab` layouts (1.2, 1.16, 1.18, 1.20+) for
names, extents and `file:line`, falling back to the text section when an externally linked
Mach-O leaves `textStart` unrelocated; the names are merged into the image's symbol table as
`Provenance::Pclntab`, so a stripped Go binary resolves `main.main` and lists no `sub_*` at
all. Type and interface tables are found by validating what candidate addresses point at
rather than by a table of per-version `moduledata` field offsets, which change every release.
Goroutine bodies come from the `runtime.newproc` call sites (`Document::goroutines`).

Rust (`redbg_analysis::rustlang`) reads the `core::panic::Location` table for source
`file:line:column`, attributes each site to its function through the reference graph, and
derives the crate-and-version inventory from the paths — an SBOM from a stripped binary.
Trait vtables are reported as candidates.

Follow-ups: decode dyld **chained fixups** so ObjC struct-walking works on recent binaries
(today it degrades to names when pointers are encoded); full Swift reflection (`__swift5_*`)
parsing for field types; Go closures passed to `runtime.newproc` need dataflow to resolve, so
only statically built function values are reported today.

### Analysis manifest and the command registry — **done**

`redbg manifest` writes the reproducibility record (binary hash, tool versions, parameters,
resolved decompiler). `redbg commands` and `redbg_engine::registry` are the single command
catalogue, with CLI/registry parity enforced by test and a TUI `:` palette reading the same
source.
Generic palette execution is **done**: every command declares its arguments, the palette
prompts for them, and one engine-side executor runs it and shows the result. The remaining step
is the deeper unification — having the *CLI* dispatch through the same executor instead of its
own handlers, so there is one implementation rather than two that a test keeps in agreement.

### Call graph export

Emit the call graph as DOT or Mermaid. Cheap — the CSR cross-reference index already holds
it — and it covers much of what a graph view gives, well before the v2 graph view exists.
Should scope to a function and a depth, because a whole-binary graph is unreadable.

### Debug info fetching

Pull dSYM or PDB from symbol servers when available, so a stripped Microsoft or Apple binary
gets real names. High value when it hits.

This is **network access to a third party**, so it is consent-gated like the LLM layer
(PLAN.md Phase 7): off by default, asked once per binary, and `redbg session info` reports
whether anything about this binary has left the machine. Sending a build ID is far less
sensitive than sending code, but the principle is the same and the default should match.

### Scripting / plugin API

Expose the command registry to a scripting language — Rhai in-process, or Python over the
`serve` protocol — so analysis passes and custom annotations can be automated without forking
the tool.

**Only worth building after the command registry (§1) exists**, since that registry is the
API. Built before it, this becomes a second parallel surface that drifts from the first.

### YARA scanning

Scan against a user rules directory using `yara-x` (pure Rust, no system dependency), with
hits shown in the listing and a panel. Already a Phase 6 stretch in PLAN.md. A standard
triage step for anything malware-adjacent, and it composes well with carving: scan the
extracted artifacts too.

---

## 5. Notes for whoever picks this up

- `cargo xtask ci` must be green; it runs fmt, clippy with the Law 7 denies, tests, the
  dependency-direction check, and the licence/advisory audit.
- Drive the TUI through a pty to see it (`scratchpad/drive.py` pattern) — rendering bugs do
  not show up in unit tests, and every UI bug in this project so far was found that way.
- Tests that assert an **invariant** rather than a case have earned their keep twice here:
  the scroll test ("the cursor is always visible after any sequence of moves") caught a
  code/data boundary asymmetry nobody would have thought to write a case for.
