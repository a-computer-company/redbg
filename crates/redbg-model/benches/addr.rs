//! Address arithmetic micro-benchmarks.
//!
//! These numbers are not interesting in themselves — address ops are a handful of
//! instructions. The benchmark exists so that the harness is wired, measured and recorded
//! from Phase 0, and so the first genuinely hot path (rank/select in `redbg-index`, Phase 1)
//! has somewhere to land rather than being bolted on later.

use criterion::{Criterion, criterion_group, criterion_main};
use redbg_model::{AddrRange, Va};
use std::hint::black_box;

fn addr_ops(c: &mut Criterion) {
    let range = AddrRange::new(Va(0x1000), 0x4000);
    c.bench_function("addr/contains", |b| {
        b.iter(|| black_box(range).contains(black_box(Va(0x2345))));
    });
    c.bench_function("addr/offset_of", |b| {
        b.iter(|| black_box(range).offset_of(black_box(Va(0x2345))));
    });
    c.bench_function("addr/saturating_offset", |b| {
        b.iter(|| black_box(Va(0x1000)).offset(black_box(0x40)));
    });
}

criterion_group!(benches, addr_ops);
criterion_main!(benches);
