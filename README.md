# redbg

A fast, keyboard-first terminal UI for reverse engineering.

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

## License

MIT OR Apache-2.0
