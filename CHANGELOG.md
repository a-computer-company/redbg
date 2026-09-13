# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses semantic
versioning once `v0.1.0` is tagged.

## [Unreleased]

### Added — Phase 0: foundations
- Cargo workspace with ten crates and a mechanically enforced dependency direction.
- `redbg-model`: typed addresses (`Va`, `Rva`, `FileOffset`), the shared error type with
  stable machine-readable codes, and `Provenance`.
- `redbg-session`: `~/.redbg` session store layout, session ids, UTC datestamps, and
  layered configuration (defaults → file → environment).
- `redbg-extern`: external tool discovery, shared by `redbg doctor` and `xtask doctor`.
- `redbg-tui`: terminal guard and panic policy — the terminal is restored before anything is
  printed, from `Drop`, from an explicit call, and from the panic hook.
- `redbg-cli`: the `redbg` binary with `doctor`, `config`, and `session` commands.
- `xtask`: `ci`, `doctor`, `fixtures`, `bench`.
- Test fixtures: Mach-O arm64/x86_64/fat, PE x86_64, a synthetic firmware image, and
  deliberately malformed inputs for the hostile-input tests.
