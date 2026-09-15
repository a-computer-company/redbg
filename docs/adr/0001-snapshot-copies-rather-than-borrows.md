# 0001. The analysis snapshot copies rather than borrows

Status: accepted, 2026-09-13.

## Context

PLAN.md §7.3.3 and the §1.5 checklist call for a zero-copy snapshot: "the on-disk format
*is* the in-memory format", warm open is `mmap` + manifest validation "with **no
deserialisation pass**", serialised with `rkyv` or a flat hand-rolled equivalent. The budget
in §8 is a snapshot load under 10 ms for a 200 MB binary.

Zero-copy in the literal sense means `CodeIndex`, `XrefIndex` and `StringTable` hold slices
that borrow from a live memory mapping. In safe Rust a struct cannot own a mapping and also
hold slices into it; that is a self-referential type. The routes to it are an `unsafe`
lifetime transmute, a crate that encapsulates one (`yoke`, `ouroboros`, `rkyv`'s unaligned
archived types), or making every index type generic over borrowed and owned storage and
threading a lifetime through the whole engine.

The workspace denies `unsafe_code`, with one module-scoped exemption in
`redbg-binfmt/src/mmap.rs` that exists so the exemption "cannot quietly spread". `rkyv` in
its zero-copy mode is a large dependency whose validation story is the part that matters and
the part that is easy to get subtly wrong on untrusted input, which is the input this tool
reads.

## Decision

`crates/redbg-engine/src/snapshot.rs` is a flat little-endian format read through the
existing `MappedFile`, with each array copied out into a `Vec` on load. It does the manifest
validation the plan asks for — magic, format version, analysis schema version, and a key of
content hash plus architecture — and bounds-checks every length and offset, discarding the
file and re-analysing if anything does not describe a structure this code could have written.

To keep the copying cheap the format stores addresses as 32-bit offsets from a base whenever
the image spans less than 4 GB, which is every real binary. That halves the largest arrays —
the two CSR directions are most of the file — and took the snapshot from 6.8 MiB to 4.6 MiB
on a 5.8 MB library.

## Consequences

Warm open is **8–10 ms** for a 5.8 MB library with 13 194 functions and 625 919 instruction
starts, against 1.5 s to analyse it: the same order as the §8 budget, and comfortably inside
the "warm open, any size, < 150 ms" budget it also has to meet. The cost scales with the size
of the index rather than being constant, so a genuinely 200 MB binary will exceed 10 ms.

If that becomes the thing standing between redbg and feeling instant, the fix is not `rkyv`;
it is making the index types generic over their storage so they can hold offsets into an
`Arc<MappedFile>` and resolve through it. That is safe, needs no new dependency, and is a
mechanical change to `code.rs` and `xref.rs`. It was not worth doing before there was a
measurement saying it was needed.
