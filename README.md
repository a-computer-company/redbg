# redbg

A fast, keyboard-first terminal UI for reverse engineering: static disassembly and analysis
first, interactive debugging later. Written in Rust.

**Status: Phase 1 — it opens binaries and you can navigate them.** See [PLAN.md](PLAN.md)
for the full roadmap.

## What it will be

Point it at a binary and it is immediately useful: analysed, sitting at the entry point,
showing disassembly, with strings, functions, hex, cross-references, pseudocode and your
bookmarks one key away. Fast enough that you never wait on it, and it never loses your work.

Everything the TUI can do is also reachable from the command line with stable JSON output, so
an agent can drive exactly the same capabilities a human has. `redbg --agents-read-this`
prints an orientation for one that has not seen redbg before.

## Installing

```sh
make install                    # release build → /usr/local/bin
make install PREFIX=~/.local    # somewhere that needs no sudo
make help                       # every target
```

`make uninstall` removes the binary and leaves your sessions alone.

## Building

```sh
cargo build --workspace
cargo xtask doctor      # what external tools are present, and what degrades without each
cargo xtask fixtures    # build the test binaries
cargo xtask ci          # fmt, clippy, tests, dependency direction
```

Requires Rust 1.88+ (edition 2024). Nothing else is required: loading, disassembly,
navigation, strings, functions, cross-references and data flow are all self-contained.
External tools add capabilities on top — Ghidra or IDA for pseudocode, binwalk for carving,
upx for unpacking — and `redbg doctor` reports exactly what each one buys you.

## Trying it today

```sh
cargo build
./target/debug/redbg                      # no binary: the file picker and your recent ones
./target/debug/redbg /bin/ls              # interactive listing
./target/debug/redbg info /bin/ls
./target/debug/redbg disasm /bin/ls --at entry -n 20 --bytes
./target/debug/redbg disasm /bin/ls --at entry --json
```

The first time you open the interface, redbg asks which decompiler to use — it surveys what
is installed, shows you where it found each one, and remembers your answer. `redbg setup`
runs the same thing again later.

```sh
./target/debug/redbg setup
```

redbg uses the tool you chose and no other. If it is missing, it says so and names the
setting; it never quietly produces output from something else, so two runs can never
disagree about what you are reading. Ghidra and IDA are implemented:

```sh
./target/debug/redbg decompile /bin/ls --provider ida --list
./target/debug/redbg decompile /bin/ls --provider ida --func entry
```

IDA needs **Pro** — headless `idat` and IDAPython ship with no other edition — and Hex-Rays
is licensed separately and per architecture. Set `REDBG_IDA_DIR` if it is installed somewhere
`redbg doctor` does not find it.

### Settings for one project

A `.redbg.toml` beside your work overrides your own defaults for everything under it. The
files layer, so it only has to name what differs:

```toml
[external]
decompiler = "ghidra"
```

Precedence is defaults, then `~/.config/redbg/config.toml`, then the nearest `.redbg.toml`
above the working directory, then `REDBG_*`, then command-line flags.

### Research commands

```sh
./target/debug/redbg runtime /path/to/app        # ObjC/Swift/Go/Rust metadata
./target/debug/redbg runtime /path/to/app --limit 0   # every list in full, not the first page
./target/debug/redbg diff old.bin new.bin        # what changed, by function shape
./target/debug/redbg manifest /path/to/app       # reproducibility record (hash, tools, versions)
./target/debug/redbg type add /path/to/app "struct Node { u8 tag; Node *next; u32 value; }"
./target/debug/redbg type at  /path/to/app --as Node --at 0x1000   # overlay a struct on memory
./target/debug/redbg type sig /path/to/app validateKey --at 0x1000 # bind a prototype to a function
./target/debug/redbg type trace /path/to/app Node --at 0x1000 --reg rdi   # follow a struct pointer
./target/debug/redbg diff old.bin new.bin --decompile               # pseudocode diff of what changed
./target/debug/redbg commands                     # every command, from the shared registry
./target/debug/redbg --agents-read-this           # what redbg is and how to drive it
```

Every command is in one registry that the CLI and the TUI's `:` command palette both read, so
a capability added once is reachable from both. Pass `--json` to any of them for stable
machine-readable output.

### Driving it from an agent

There is no MCP server, and there does not need to be one: the commands are ordinary
subcommands with `--json` output. Point an agent at `redbg --agents-read-this` — it prints
what redbg is, which commands to reach for first, the address grammar every argument accepts,
what survives between calls, and the full catalogue. `redbg <command> --help` does the rest.

In the TUI: `↑`/`↓` or `j`/`k` move by instruction, `g` jumps to an address, symbol, section
or `entry`, `Enter` follows a call or branch, `Esc` goes back, `Tab` switches to the side
panel, `Space` toggles the bytes column, `:` opens the command palette (any command, with prompts for
its arguments), `Ctrl-1`…`Ctrl-9` switch between open binaries, `?` lists every key, `q` quits.
The Image tab holds Sections, Segments, Imports, Exports and Signature: `←`/`→` move between
them from the strip at the top, and open and close a header group from inside the Signature
list.

Twenty-six themes ship, all dark. They fall into three groups:

| | |
|---|---|
| **Tinted grounds** | `monokai`, `monokai-pro`, `dracula`, `nord`, `gruvbox`, `one-dark`, `tokyo-night`, `catppuccin` |
| **Dark-grey grounds** | `darcula` (`#2B2B2B`), `dimmed`, `palenight`, `zenburn` (`#3F3F3F`, the lightest) |
| **Vibrant / high contrast** | `synthwave`, `neon`, `vivid`, `matrix` |

Eight of them also come as a `-black` variant — `monokai-black`, `dracula-black`,
`nord-black`, `one-dark-black`, `catppuccin-black`, `palenight-black`, `synthwave-black`,
`zenburn-black` — which keep every accent colour and swap only the ground for a neutral
near-black, for Monokai's colours without Monokai's olive. `mono` is greyscale, for `NO_COLOR`.

Pick one in Settings → Display (`F12`). It applies live as you arrow through the list and is
saved to your own config when you close the dialog, so every later session opens with it.
Only that one key is rewritten — the rest of the file is left exactly as you wrote it.

You can also set it by hand:

```toml
# ~/.config/redbg/config.toml
[ui]
theme = "monokai-black"
```

There is deliberately no `REDBG_THEME` environment variable: the theme is a saved preference,
and an env var would silently outrank what the settings dialog just wrote. `NO_COLOR` is still
honoured — it forces the greyscale rendering for that run without changing your saved choice.

Working: ELF, PE and Mach-O (including universal binaries and slice selection), raw blobs,
disassembly for x86, x86-64, aarch64 and arm, exact backward navigation, symbol and section
panels, and a hex view.

Not built yet: string scanning, function discovery, cross-references, pseudocode, bookmarks,
search, and the debugger. The side panel says which phase each is waiting on.

## Layout

| Crate | Responsibility |
|---|---|
| `redbg-model` | Pure types. Depends on nothing. |
| `redbg-binfmt` | ELF / PE / Mach-O / raw loading |
| `redbg-disasm` | Decoding and the listing line model |
| `redbg-index` | The hot index: rank/select instruction bitmap, CSR xrefs, snapshots |
| `redbg-analysis` | Tiered analysis: functions, xrefs, strings, entropy, data flow |
| `redbg-session` | `~/.redbg` layout, SQLite session DB, configuration |
| `redbg-extern` | Ghidra, IDA, radare2, binwalk, upx — each behind a trait |
| `redbg-engine` | Engine, job scheduler, event bus, command registry |
| `redbg-tui` | The terminal frontend |
| `redbg-cli` | The `redbg` binary |

Dependencies point strictly downward, and `cargo xtask ci` enforces it.

## License

MIT OR Apache-2.0
