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
  hundred cold starts. Design it so an MCP adapter is a thin shim later.
- **Shell completions and a man page** (`clap_complete`, `clap_mangen`).
- **`docs/AGENTS.md`** — how an agent should drive redbg, with worked examples.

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

### Analysis is synchronous at load

PLAN.md §7.5 specifies tiered analysis (T0–T4) that streams with visible progress and is
cancellable. What exists is a synchronous sweep, descent and string scan inside
`Document::open`. `/bin/ls` is instant and a 13 MB binary is 0.17 s, but a 200 MB firmware
image would block with no progress and no way out. **The tiering matters most for exactly
the files this tool is for.**

### Search is partly built

Ctrl-F searches the listing and filters the panel tab on show; `redbg search -q …` reaches
the same engine. Implemented scopes: unscoped (the rendered listing row, headers and inline
names included), `re:`, `sym:`, `str:`, `bytes:` with `??` wildcards, `insn:`, `call:`.

Still to do from PLAN.md §9.6:

- **`imm:`, `reg:`, `pseudo:`** — parsed and refused by name (Law 9), not implemented.
- **Fuzzy name matching.** `sym:` is substring or regex; the plan calls for `nucleo`, so
  that typing `chklic` finds `check_license`.
- **Streaming, cancellable searches.** A search runs to completion on the keystroke and is
  capped at 2,000,000 decoded instructions, reporting `truncated` when it stops. On a
  200 MB image that cap is doing real work; it should be a background job instead.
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

### Cross-reference cap is silent

Capped at 32 lines per row with no "… N more" indicator. A function with 200 callers shows
32 and says nothing.

### Two different meanings of "outgoing"

The Functions panel's `←out` column counts **calls**; the listing's outgoing references
count **everything leaving the function**, including data pointers. Both are useful, but the
numbers disagree and nothing explains why. Pick one definition or label them distinctly.

### Import addresses on PE and ELF

**Done for Mach-O.** Each import is bound to its `__stubs`/`__auth_stubs` entry through the
indirect symbol table, the stub is seeded as a named function, and a call renders as
`bl _acl_free` instead of `bl sub_100004304`. Note that the obvious route — goblin's
`imports()`, which reads `LC_DYLD_INFO` bind opcodes — returns nothing at all on anything
built for macOS 12 or later, because Apple now emits `LC_DYLD_CHAINED_FIXUPS` instead.

PE's import address table and ELF's PLT still need the equivalent treatment: on those
formats an imported call is still a bare address.

### PE and ELF have no function-start table

Mach-O's `LC_FUNCTION_STARTS` is what took `/bin/ls` from 22 discovered functions to 94. PE
has an equivalent in `.pdata` (x64 exception directory); ELF has none, so it leans on symbols
plus descent plus prologue scanning. Decoding `.pdata` would make stripped Windows binaries
markedly better.

### Only one decompiler provider

Ghidra works. Binary Ninja, IDA and radare2 are listed in Settings and will fail with
"no decompiler provider named …". Either implement them or hide what is not there.

### No command palette, no rebindable keys

PLAN.md §6 and §10 specify both, including `ida`/`binja` keymap presets. Keys are hard-coded.

### Theme is hard-coded

One dark theme in source. No TOML themes, no light theme, no `--ascii`, no `NO_COLOR`
handling in the TUI (the CLI honours it).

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

### Binary diffing

Match functions between two builds and report what changed — the standard workflow for patch
analysis and malware variants. The multi-document workspace already holds both binaries, so
the missing piece is a similarity metric (basic-block structure, call-graph position,
instruction mnemonic histograms) and a UI for the matched/changed/new sets.

### Types and structures

Define structs and enums and apply them to addresses, so `[rax+8]` reads as `->next`. Large:
a type system, a parser for C-like declarations, per-address type state, and rendering that
threads types through the listing and the decompiler pane. Worth it for anything
protocol-parsing or object-oriented, but it is the biggest single item in this file.

Best attempted after the analysis snapshot exists, since type state is per-address data that
wants the same persistence.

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

### IDA as a decompiler provider

Ghidra is the only decompiler wired up. The seam for a second one already exists and already
names this one: `Decompiler` is three methods, `provider_by_name` has an `ida` arm that
errors by name, the settings picker lists it, and everything downstream — the JSONL
contract, the session cache keyed by provider and version, the line↔address map, the
`FUN_`→`sub_` rewriting, the Law 9 refusal — is provider-agnostic already.

So the work is about **150 lines of Rust and 80 of IDAPython**: a `RedbgExport.py` mirroring
`RedbgExport.java` (walk `idautils.Functions()`, `ida_hexrays.decompile(ea)`, emit the same
JSON lines), plus discovery and a provider impl. Half a day to a day.

**What blocks it is a licence, not the code.** Driving IDA the way redbg drives Ghidra needs:

- a headless binary — `idat`/`idat64`, which ships with IDA **Pro**. Free and Home have only
  the GUI `ida`/`ida64`;
- IDAPython — absent from IDA Free entirely;
- a Hex-Rays licence for the architecture in question. Hex-Rays is a separate product from
  IDA and is licensed per architecture, so `hexx64` alone means x86-64 pseudocode and nothing
  for ARM64.

Anyone building this should run `crates/redbg-extern/scripts/RedbgProbe.py` first on a
machine with IDA Pro:

```sh
idat64 -A -S"RedbgProbe.py /tmp/redbg-probe.txt" -L/tmp/ida.log <binary>
```

It answers the questions documentation cannot: whether `-A -S` really runs headless, what
`decompile()` raises and on which functions, and which of the several line→address routes
Hex-Rays offers actually works in that version. `get_line_item`, `get_eamap` and
`get_boundaries` all exist and which one to use varies; Ghidra's equivalent is one tidy
`ClangLine` walk and IDA's is not.

Write the provider against the probe's output rather than against the documentation. The
Rust half can be built and tested anywhere with a stub that emits the expected JSON lines —
it is the IDAPython half that has to be run to be believed.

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
