//! Navigation-primitive benchmarks (PLAN.md §8).
//!
//! The budgets these defend: `prev_start`/`next_start` under 100 ns, and "N lines back"
//! fast enough that scrolling never misses a frame. Everything the listing does rests on
//! these two calls.

use criterion::{Criterion, criterion_group, criterion_main};
use redbg_index::{CodeIndex, CodeIndexBuilder};
use redbg_model::{AddrRange, Va};
use std::hint::black_box;

/// An index shaped like real x86 code: ~4 M instructions of irregular length over 16 MB.
fn realistic_index() -> (CodeIndex, Va, Va) {
    const BASE: u64 = 0x1_0000_0000;
    const LEN: u64 = 16 << 20;
    let mut b = CodeIndexBuilder::new(&[AddrRange::new(Va(BASE), LEN)]);
    let mut va = BASE;
    let mut i = 0u64;
    let mut first = None;
    while va < BASE + LEN - 16 {
        b.mark(Va(va));
        if first.is_none() {
            first = Some(Va(va));
        }
        // Lengths in 1..=15, irregular, averaging about 4.
        va += 1 + (i.wrapping_mul(2_654_435_761) >> 28) % 8;
        i += 1;
    }
    let idx = b.build();
    // Probe from the middle, so scans are not helped by starting at an edge.
    let middle = idx.select(idx.total() / 2).unwrap_or(Va(BASE));
    (idx, first.unwrap_or(Va(BASE)), middle)
}

fn navigation(c: &mut Criterion) {
    let (idx, _first, middle) = realistic_index();
    eprintln!(
        "index: {} instructions over {} MB",
        idx.total(),
        idx.covered_bytes() >> 20
    );

    c.bench_function("code_index/prev_start", |b| {
        b.iter(|| idx.prev_start(black_box(middle)));
    });
    c.bench_function("code_index/next_start", |b| {
        b.iter(|| idx.next_start(black_box(middle)));
    });
    c.bench_function("code_index/is_start", |b| {
        b.iter(|| idx.is_start(black_box(middle)));
    });
    // One screenful backwards — the operation a page-up performs.
    c.bench_function("code_index/back_60", |b| {
        b.iter(|| idx.nth_from(black_box(middle), -60));
    });
    // Large jump, which crosses into the rank/select path.
    c.bench_function("code_index/back_100k", |b| {
        b.iter(|| idx.nth_from(black_box(middle), -100_000));
    });
    c.bench_function("code_index/rank", |b| {
        b.iter(|| idx.rank(black_box(middle)));
    });
    c.bench_function("code_index/select", |b| {
        b.iter(|| idx.select(black_box(idx.total() / 3)));
    });
}

criterion_group!(benches, navigation);
criterion_main!(benches);
