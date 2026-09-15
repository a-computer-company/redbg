# 0002. The fuzzy matcher is written here, not pulled in

Status: accepted, 2026-09-13.

## Context

PLAN.md §9.6 names `nucleo` for fuzzy name matching, and §10's dependency table offers
`nucleo` or `fuzzy-matcher`. The reasoning there is sound: fuzzy matching is what a name
search *is*, and `nucleo` is SIMD-accelerated and built for interactive pickers.

`nucleo` and `nucleo-matcher` are MPL-2.0. `fuzzy-matcher` is MIT, but unmaintained.
`deny.toml` allows MIT, Apache-2.0, the BSDs, ISC, Unicode-3.0 and Zlib, and says why:
"Permissive only. A copyleft dependency would change what users can do with redbg."

## Decision

`Matcher::Fuzzy` and `fuzzy_score` in `crates/redbg-engine/src/search.rs`, about forty lines:
a subsequence test with the usual scoring — consecutive matches beat scattered ones, a match
at a word boundary beats one buried mid-token, and a shorter text beats a longer one holding
the same characters.

## Consequences

The ranking is what makes a fuzzy search useful rather than noisy, and it is tested for that
directly: `mem` must put `memcpy` above `__cxx_managed_epilogue_memoisation`. What is given
up is `nucleo`'s SIMD throughput, which matters for a picker filtering a million names per
keystroke and does not for redbg's largest symbol table so far.

Revisit if a name search becomes visibly slow, or if the licence policy changes.
