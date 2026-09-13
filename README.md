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
an agent can drive exactly the same capabilities a human has.

## Installing

```sh
make install                    # release build → /usr/local/bin, and the MCP manifest
make install PREFIX=~/.local    # somewhere that needs no sudo
make help                       # every target
```

`make install` also writes a tool manifest into the session root (`~/.redbg/mcp`) describing
every command for an LLM, and prints the client configuration to paste. See
[mcp/README.md](mcp/README.md). `make uninstall` removes the binary and the manifest and
leaves your sessions alone.

## Building

```sh
cargo build --workspace
cargo xtask doctor      # what external tools are present, and what degrades without each
cargo xtask fixtures    # build the test binaries
cargo xtask ci          # fmt, clippy, tests, dependency direction
```

Requires Rust 1.88+ (edition 2024). Nothing else is required: loading, disassembly,
navigation, strings, functions, cross-references and data flow are all self-contained.
External tools add capabilities on top — Ghidra for pseudocode, binwalk for carving, upx for
unpacking — and `redbg doctor` reports exactly what each one buys you.

## Trying it today

```sh
cargo build
./target/debug/redbg /bin/ls              # interactive listing
./target/debug/redbg info /bin/ls
./target/debug/redbg disasm /bin/ls --at entry -n 20 --bytes
./target/debug/redbg disasm /bin/ls --at entry --json
```

In the TUI: `↑`/`↓` or `j`/`k` move by instruction, `g` jumps to an address, symbol, section
or `entry`, `Enter` follows a call or branch, `Esc` goes back, `Tab` switches to the side
panel, `Space` toggles the bytes column, `?` lists every key, `q` quits.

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
| `redbg-extern` | Ghidra, radare2, binwalk, upx — each behind a trait |
| `redbg-engine` | Engine, job scheduler, event bus, command registry |
| `redbg-tui` | The terminal frontend |
| `redbg-cli` | The `redbg` binary |

Dependencies point strictly downward, and `cargo xtask ci` enforces it.

## License

MIT OR Apache-2.0
