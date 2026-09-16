//! Tier T2: recursive descent, function discovery, and the cross-reference graph.
//!
//! This is what makes a stripped binary usable. `/bin/ls` on macOS ships with exactly one
//! defined symbol — Apple strips its system binaries — so a tool that only reads the symbol
//! table shows a list of imports and nothing else. Every function a reverse engineer
//! actually wants to look at has to be *found*, by following control flow from the few
//! addresses the binary is obliged to declare.
//!
//! Three sources of function starts, in descending order of trust:
//!
//! 1. **Declared**: the entry point, exports, and any symbol marked as a function. Ground
//!    truth, such as it is.
//! 2. **Call targets**: anything reached by a `call`/`bl` during recursive descent. Nearly
//!    as reliable — something calls it, so it is a function.
//! 3. **Prologue scan**: byte patterns that begin a frame. A heuristic, marked as one, used
//!    only to fill gaps the first two leave behind.

use crate::progress::{Monitor, Tier};
use redbg_disasm::Decoder;
use redbg_index::{Edge, XrefIndex};
use redbg_model::{
    AddrRange, Arch, Flow, InsnClass, MemorySource, Provenance, RefKind, Symbol, SymbolKind, Va,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// A discovered function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub va: Va,
    pub name: String,
    /// Highest address reached by descent, minus `va`. `None` when descent could not
    /// establish an extent — an indirect-only exit, for instance.
    pub size: Option<u64>,
    pub source: Provenance,
    /// Named by a symbol rather than invented.
    pub is_named: bool,
    /// Calls made from anywhere in this function's body.
    ///
    /// Counted during the walk rather than looked up per address, because "how many calls
    /// does this function make" is a question about the whole body, and the reference graph
    /// is keyed by the calling instruction rather than by the function it sits in.
    pub calls_out: u32,
}

impl Function {
    /// A generated name, in the convention every RE tool uses.
    fn synthetic(va: Va) -> String {
        format!("sub_{:x}", va.raw())
    }
}

/// Everything T2 produces.
#[derive(Clone, Debug, Default)]
pub struct Analysis {
    pub functions: Vec<Function>,
    pub xrefs: XrefIndex,
    /// Instruction starts discovered by descent, to merge into the boundary index.
    pub insn_starts: Vec<Va>,
    /// Addresses that are branch or call targets — the listing marks these.
    pub labels: BTreeSet<Va>,
    pub stats: AnalysisStats,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AnalysisStats {
    pub functions_from_symbols: u32,
    /// From a table the format declares, such as Mach-O's `LC_FUNCTION_STARTS`.
    pub functions_declared: u32,
    pub functions_from_calls: u32,
    pub functions_from_prologues: u32,
    pub edges: u32,
    pub blocks_walked: u32,
}

/// Bounds on the walk, so a hostile or pathological binary cannot spin forever.
const MAX_BLOCKS: u32 = 2_000_000;

/// How many undecodable instructions in a row the walk steps over before giving up.
///
/// One unknown encoding in the middle of a function is an opcode the decoder has not been
/// taught, and abandoning the other forty instructions — and every call they make — is a
/// far worse answer than stepping over it. A *run* of them means the walk has left code, and
/// carrying on would invent references out of data.
///
/// The residual risk is an unknown encoding that was itself a terminator: the walk steps
/// past it into whatever follows. Keeping this small is what bounds that.
const MAX_UNKNOWN_RUN: u32 = 2;
const MAX_FUNCTIONS: usize = 500_000;
const MAX_PROLOGUE_SCAN: usize = 200_000;

/// Run recursive descent and build the reference graph.
pub fn analyze(
    memory: &dyn MemorySource,
    decoder: &mut dyn Decoder,
    symbols: &[Symbol],
    entry: Option<Va>,
    executable: &[AddrRange],
    declared_starts: &[Va],
) -> Analysis {
    analyze_watched(
        memory,
        decoder,
        symbols,
        entry,
        executable,
        declared_starts,
        &Monitor::new(),
    )
    .unwrap_or_default()
}

/// Recursive descent that reports progress and can be stopped.
///
/// `None` when cancelled. A half-finished descent is not a smaller answer, it is a wrong
/// one: the functions it did not reach would look like they do not exist (Law 9).
///
/// Progress is measured in functions rather than bytes, and the denominator grows as the
/// walk discovers call targets. That makes the bar honest — it stalls or slips backwards on
/// a binary that keeps revealing new work — rather than a smooth line to a number that was
/// never known.
pub fn analyze_watched(
    memory: &dyn MemorySource,
    decoder: &mut dyn Decoder,
    symbols: &[Symbol],
    entry: Option<Va>,
    executable: &[AddrRange],
    declared_starts: &[Va],
    monitor: &Monitor,
) -> Option<Analysis> {
    let mut stats = AnalysisStats::default();
    let mut edges: Vec<Edge> = Vec::new();
    let mut insn_starts: Vec<Va> = Vec::new();
    let mut labels: BTreeSet<Va> = BTreeSet::new();
    let mut visited: BTreeSet<u64> = BTreeSet::new();
    let (seeds, extents, seed_stats) = build_seeds(symbols, entry, executable, declared_starts);
    stats.functions_from_symbols = seed_stats.0;
    stats.functions_declared = seed_stats.1;

    // Descend. Newly discovered call targets join the worklist, so one pass reaches the
    // whole reachable call graph.
    let mut queue: VecDeque<Va> = seeds.keys().copied().collect();
    let mut discovered: BTreeSet<Va> = seeds.keys().copied().collect();
    let mut calls_made: BTreeMap<Va, u32> = BTreeMap::new();
    monitor.begin(Tier::Descent, discovered.len() as u64);

    while let Some(func_start) = queue.pop_front() {
        // Checked per function rather than per instruction: a function is a handful of
        // microseconds, so this is responsive without putting an atomic load in the decode
        // loop.
        if monitor.is_cancelled() {
            return None;
        }
        // Calls found during the walk are collected here rather than pushed straight onto
        // the queue, so the walk does not need a mutable borrow of the queue and the stats
        // at the same time.
        let mut called: Vec<Va> = Vec::new();
        walk_function(
            memory,
            decoder,
            func_start,
            executable,
            &mut visited,
            &mut edges,
            &mut insn_starts,
            &mut labels,
            &mut stats,
            &mut called,
        );
        calls_made.insert(func_start, u32::try_from(called.len()).unwrap_or(u32::MAX));
        for target in called {
            if discovered.len() < MAX_FUNCTIONS && discovered.insert(target) {
                queue.push_back(target);
                stats.functions_from_calls = stats.functions_from_calls.saturating_add(1);
            }
        }
        monitor.advance(Tier::Descent, 1);
        monitor.set_total(Tier::Descent, discovered.len() as u64);
        if stats.blocks_walked >= MAX_BLOCKS {
            break;
        }
    }

    // Descent only reaches what it can follow. Code entered through a jump table, a
    // function pointer, or an indirect call is invisible to it — and on a stripped binary
    // that is a large share of the total. The prologue scan fills those gaps, marked as the
    // heuristic it is.
    let arch = decoder.arch();
    let extra = scan_prologues(memory, arch, executable, &discovered, MAX_PROLOGUE_SCAN);
    stats.functions_from_prologues = u32::try_from(extra.len()).unwrap_or(u32::MAX);
    for va in extra {
        discovered.insert(va);
    }

    let mut functions = materialise(&discovered, &seeds, &extents, &calls_made, executable);
    bind_thunks(memory, decoder, symbols, &mut functions);

    stats.edges = u32::try_from(edges.len()).unwrap_or(u32::MAX);
    monitor.finish(Tier::Descent);
    Some(Analysis {
        functions,
        xrefs: XrefIndex::build(&edges),
        insn_starts,
        labels,
        stats,
    })
}

/// How long a stub may be and still be recognised as one.
///
/// An ELF PLT entry is 16 bytes, a `.plt.sec` one the same, and a Windows import thunk is
/// six. Anything longer is a function that happens to make an indirect jump.
const MAX_THUNK_BYTES: u64 = 32;

/// Name the stubs whose whole job is to jump into an imported function.
///
/// A PLT entry or a Windows import thunk contains no logic: it loads an address the loader
/// filled in and jumps there. The import's name is attached to that slot, not to the stub,
/// so without this pass a call to `malloc` reads as a call to `sub_2ecd0`, and the most
/// informative thing in the listing — which library function is being called — is missing.
///
/// The binding follows the jump rather than assuming the platform's stub layout, so it works
/// for a lazy ELF PLT, an IBT `.plt.sec` entry, an `adrp`/`ldr`/`br` sequence and an MSVC
/// `jmp [__imp_x]` alike, and declines rather than guessing on anything it does not
/// recognise.
fn bind_thunks(
    memory: &dyn MemorySource,
    decoder: &mut dyn Decoder,
    symbols: &[Symbol],
    functions: &mut [Function],
) {
    let imports: BTreeMap<u64, &str> = symbols
        .iter()
        .filter(|s| s.is_import && s.va.raw() != 0)
        .map(|s| (s.va.raw(), s.name.as_str()))
        .collect();
    if imports.is_empty() {
        return;
    }
    for f in functions.iter_mut() {
        if f.is_named || f.size.is_some_and(|n| n > MAX_THUNK_BYTES) {
            continue;
        }
        let Some(name) = thunk_slot(memory, decoder, f).and_then(|slot| imports.get(&slot)) else {
            continue;
        };
        f.name = (*name).to_string();
        f.source = Provenance::Import;
        f.is_named = true;
    }
}

/// The address a stub's indirect branch reads its destination from, if that is all it does.
///
/// Two shapes, because the two families of ISA build the address differently:
///
/// - x86's `jmp qword ptr [rip + disp]` names the slot outright, and the decoder has already
///   resolved it into a reference.
/// - `AArch64` cannot encode a 64-bit displacement, so it splits the address across an `adrp`
///   that produces a 4 KB page and an `ldr` that adds the offset within it. Only the page is
///   a reference; taking it as the slot would name every stub in the page after whichever
///   import happens to sit at its start, which is precisely the plausible-looking wrong
///   answer Law 9 exists to prevent. So the offset is added back here.
fn thunk_slot(memory: &dyn MemorySource, decoder: &mut dyn Decoder, f: &Function) -> Option<u64> {
    let len = usize::try_from(f.size.unwrap_or(MAX_THUNK_BYTES).min(MAX_THUNK_BYTES)).ok()?;
    let bytes = memory.read_slice(f.va, len).ok()?;
    let mut offset = 0usize;
    // Registers holding a computed address, and where a register's value was loaded from.
    let mut base: BTreeMap<String, u64> = BTreeMap::new();
    let mut loaded: BTreeMap<String, u64> = BTreeMap::new();

    while offset < bytes.len() {
        let insn = decoder.decode(bytes.get(offset..)?, f.va.offset(offset as u64))?;
        let dest = first_operand(&insn.operands);

        match insn.flow {
            Flow::Fallthrough => {}
            // The stub ends by jumping through what it loaded. A call would make it a
            // wrapper, and a return means it computed something of its own.
            Flow::Indirect | Flow::Jump(_) => {
                if let Some(slot) = insn.refs.iter().find(|r| r.kind == RefKind::Read) {
                    return Some(slot.to.raw());
                }
                return dest.and_then(|reg| loaded.get(reg)).copied();
            }
            _ => return None,
        }

        // A page-forming instruction: the decoder resolved the target, so take it verbatim
        // rather than re-deriving it from the operand text.
        if let (Some(reg), Some(r)) = (dest, insn.refs.first())
            && matches!(insn.class, InsnClass::Move | InsnClass::Arithmetic)
            && insn.refs.len() == 1
        {
            base.insert(reg.to_string(), r.to.raw());
        }
        if let Some(reg) = dest
            && let Some((source, disp)) = memory_operand(&insn.operands)
            && let Some(page) = base.get(source).copied()
        {
            let target = page.wrapping_add_signed(disp);
            if insn.mnemonic.starts_with("ldr") || insn.mnemonic.starts_with("ldur") {
                loaded.insert(reg.to_string(), target);
            } else {
                base.insert(reg.to_string(), target);
            }
        }
        offset += usize::from(insn.len.max(1));
    }
    None
}

/// The destination register of an instruction, as the disassembler spells it.
fn first_operand(operands: &str) -> Option<&str> {
    let head = operands.split(',').next()?.trim();
    (!head.is_empty() && !head.starts_with('[')).then_some(head)
}

/// `[reg, #disp]` or `[reg + disp]`, as `(reg, disp)`. `[reg]` is displacement zero.
///
/// Only a plain base-plus-constant form counts. An indexed or pre/post-indexed access is not
/// how a stub reaches its slot, and reading one as if it were would invent an address.
fn memory_operand(operands: &str) -> Option<(&str, i64)> {
    let open = operands.find('[')?;
    let rest = operands.get(open + 1..)?;
    let close = rest.find(']')?;
    let inside = rest.get(..close)?;
    if rest
        .get(close + 1..)
        .is_some_and(|t| t.trim_start().starts_with('!'))
    {
        return None;
    }
    // AArch64 writes `[x16, #0x18]` and Intel `[rip + 0x18]`; both mean the same thing.
    let mut parts = inside.splitn(2, [',', '+', '-']);
    let reg = parts.next()?.trim();
    if reg.is_empty() || reg.contains(' ') {
        return None;
    }
    let Some(tail) = parts.next() else {
        return Some((reg, 0));
    };
    let negated = inside
        .get(reg.len()..)
        .is_some_and(|t| t.trim_start().starts_with('-'));
    let tail = tail.trim().trim_start_matches('#').trim();
    let (tail, sign) = tail
        .strip_prefix('-')
        .map_or((tail, if negated { -1i64 } else { 1 }), |t| (t, -1));
    let value = if let Some(hex) = tail.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()?
    } else {
        tail.parse::<i64>().ok()?
    };
    Some((reg, sign * value))
}

/// Turn the discovered addresses into functions: name each from its seed, then give each an
/// extent.
fn materialise(
    discovered: &BTreeSet<Va>,
    seeds: &Seeds,
    extents: &Extents,
    calls_made: &BTreeMap<Va, u32>,
    executable: &[AddrRange],
) -> Vec<Function> {
    let mut functions: Vec<Function> = discovered
        .iter()
        .map(|va| {
            let calls_out = calls_made.get(va).copied().unwrap_or(0);
            match seeds.get(va) {
                Some((source, Some(name))) if name != "entry" => Function {
                    va: *va,
                    name: name.clone(),
                    size: None,
                    source: *source,
                    is_named: true,
                    calls_out,
                },
                Some((source, _)) => Function {
                    va: *va,
                    name: Function::synthetic(*va),
                    size: None,
                    source: *source,
                    is_named: false,
                    calls_out,
                },
                None => Function {
                    va: *va,
                    name: Function::synthetic(*va),
                    size: None,
                    source: Provenance::Heuristic,
                    is_named: false,
                    calls_out,
                },
            }
        })
        .collect();
    functions.sort_by_key(|f| f.va.raw());

    // Where the binary states a function's extent, an unnamed address inside it is a branch
    // target the walk mistook for a start, not a function — on a Go binary that is most of
    // what descent finds, because every `_func` covers its own jump tables.
    functions.retain(|f| f.is_named || !inside_declared(extents, f.va.raw()));

    // Extents come from the gap to the next function start. Crude, and right far more often
    // than not: compilers lay functions out contiguously. Marked `None` where it would be a
    // guess across a section boundary.
    for i in 0..functions.len() {
        let next = functions.get(i + 1).map(|next| next.va.raw());
        let Some(f) = functions.get_mut(i) else {
            continue;
        };
        // The last function before a gap would otherwise stretch to the next one across
        // everything between, and claim addresses in a different section entirely — which
        // is how a search hit in `__cstring` came back labelled with a function name.
        let limit = executable
            .iter()
            .find(|r| r.contains(f.va))
            .map(|r| r.end().raw());
        let end = match (next, limit) {
            (Some(next), Some(limit)) => next.min(limit),
            (Some(next), None) => next,
            (None, Some(limit)) => limit,
            (None, None) => continue,
        };
        if let Some(declared) = extents.get(&f.va.raw()) {
            f.size = Some(*declared);
        } else if end > f.va.raw() && end - f.va.raw() < 1 << 20 {
            f.size = Some(end - f.va.raw());
        }
    }
    functions
}

/// Does `va` fall strictly inside an extent the binary declared for some other function?
fn inside_declared(extents: &Extents, va: u64) -> bool {
    extents
        .range(..va)
        .next_back()
        .is_some_and(|(start, size)| va < start.saturating_add(*size))
}

/// Addresses the binary itself says are function starts, with why we believe each.
type Seeds = BTreeMap<Va, (Provenance, Option<String>)>;
/// Extents the binary states outright — ELF's `st_size`, Go's function table. Ground truth,
/// where the gap to the next start is only ever an inference.
type Extents = BTreeMap<u64, u64>;
/// `(from the symbol table, declared by the format)`.
type SeedCounts = (u32, u32);

/// Everything the binary states about where its functions are.
fn build_seeds(
    symbols: &[Symbol],
    entry: Option<Va>,
    executable: &[AddrRange],
    declared_starts: &[Va],
) -> (Seeds, Extents, SeedCounts) {
    let mut seeds: BTreeMap<Va, (Provenance, Option<String>)> = BTreeMap::new();
    let mut extents: Extents = BTreeMap::new();
    if let Some(entry) = entry {
        seeds.insert(entry, (Provenance::Symbol, Some("entry".into())));
    }
    for sym in symbols {
        if sym.va.raw() == 0 {
            continue;
        }
        let looks_like_code = matches!(sym.kind, SymbolKind::Function | SymbolKind::Unknown);
        // Imports belong here too. One bound to a stub *is* a function — the thunk a call
        // branches to — and naming it turns a listing full of `sub_1000042a4` back into
        // `_acl_free`. One bound to a GOT slot instead is data, and `in_executable` is what
        // tells the two apart.
        if looks_like_code && in_executable(sym.va, executable) {
            seeds.insert(sym.va, (sym.source, Some(sym.display_name().to_string())));
            if let Some(size) = sym.size.filter(|s| *s > 0) {
                extents.insert(sym.va.raw(), size);
            }
        }
    }
    let from_symbols = u32::try_from(seeds.len()).unwrap_or(u32::MAX);

    // Function starts the format declares outright, such as Mach-O's LC_FUNCTION_STARTS.
    // These are facts rather than inferences and they survive stripping, so they are the
    // best seeds available for a binary with no symbol table.
    for va in declared_starts {
        if in_executable(*va, executable) {
            seeds.entry(*va).or_insert((Provenance::DebugInfo, None));
        }
    }
    let declared = u32::try_from(seeds.len())
        .unwrap_or(u32::MAX)
        .saturating_sub(from_symbols);
    (seeds, extents, (from_symbols, declared))
}

/// Walk one function's basic blocks, following branches within it.
#[allow(clippy::too_many_arguments)]
fn walk_function(
    memory: &dyn MemorySource,
    decoder: &mut dyn Decoder,
    start: Va,
    executable: &[AddrRange],
    visited: &mut BTreeSet<u64>,
    edges: &mut Vec<Edge>,
    insn_starts: &mut Vec<Va>,
    labels: &mut BTreeSet<Va>,
    stats: &mut AnalysisStats,
    called: &mut Vec<Va>,
) {
    let mut blocks: VecDeque<Va> = VecDeque::from([start]);
    let mut pages = PagePairs::default();

    while let Some(block_start) = blocks.pop_front() {
        if visited.contains(&block_start.raw()) {
            continue; // already walked, possibly as part of another function
        }
        stats.blocks_walked = stats.blocks_walked.saturating_add(1);
        // Register state does not survive a jump into a block from elsewhere.
        pages.clear();
        if stats.blocks_walked >= MAX_BLOCKS {
            return;
        }

        let mut va = block_start;
        let align = decoder.arch().insn_align().max(1);
        let mut unknown = 0u32;
        loop {
            if !in_executable(va, executable) {
                break;
            }
            // Every instruction is marked, not just the block start. A conditional
            // branch's fall-through path runs straight through the block the branch
            // targets, so marking only starts would walk those bytes twice and count
            // every reference in them twice.
            if !visited.insert(va.raw()) {
                break;
            }
            let readable = memory.readable_from(va).min(64);
            if readable == 0 {
                break;
            }
            let Ok(bytes) = memory.read_slice(va, usize::try_from(readable).unwrap_or(0)) else {
                break;
            };
            let decoded = decoder
                .decode(&bytes, va)
                .filter(|i| i.len > 0 && i.class != InsnClass::Invalid);
            let Some(insn) = decoded else {
                unknown += 1;
                if unknown > MAX_UNKNOWN_RUN {
                    break;
                }
                va = va.offset(align);
                continue;
            };
            unknown = 0;
            insn_starts.push(va);

            // aarch64 reaches a string in two instructions: `adrp` loads the 4 KB page and
            // a following `add`/`ldr` supplies the offset within it. Neither half names a
            // useful address on its own, so without pairing them every string reference on
            // arm64 is invisible — which is exactly why the strings panel showed no
            // references at all before this.
            if let Some(target) = pages.resolve(&insn) {
                edges.push(Edge {
                    from: va,
                    to: target,
                    kind: RefKind::Pointer,
                });
            }

            for r in &insn.refs {
                // A data reference decoded from an immediate is only a candidate: `add
                // esp, 8` has an operand of 8, and 8 is an address in the same sense that
                // any number is. What settles it is whether the image maps it. Control flow
                // is already resolved to a real target and is not second-guessed here.
                if !matches!(r.kind, RefKind::Call | RefKind::Jump) && !memory.is_mapped(r.to) {
                    continue;
                }
                edges.push(Edge {
                    from: va,
                    to: r.to,
                    kind: r.kind,
                });
                if matches!(r.kind, RefKind::Call | RefKind::Jump) {
                    labels.insert(r.to);
                }
            }

            match insn.flow {
                Flow::Call(target) if in_executable(target, executable) => called.push(target),
                Flow::Jump(target) => {
                    // A branch inside the function continues the walk; one that lands on
                    // another function's start is a tail call and stops here.
                    if in_executable(target, executable) && !visited.contains(&target.raw()) {
                        blocks.push_back(target);
                    }
                }
                Flow::CondJump(target) => {
                    if in_executable(target, executable) && !visited.contains(&target.raw()) {
                        blocks.push_back(target);
                    }
                    // The not-taken path is a block too. Without it the walk stopped at the
                    // first conditional branch in every function, which left most of the
                    // binary's calls out of the reference index: /bin/ls has 275 calls and
                    // descent was finding 102.
                    let next = insn.next_va();
                    if in_executable(next, executable) && !visited.contains(&next.raw()) {
                        blocks.push_back(next);
                    }
                }
                _ => {}
            }

            if insn.flow.ends_block() {
                break;
            }
            va = insn.next_va();
        }
    }
}

fn in_executable(va: Va, ranges: &[AddrRange]) -> bool {
    ranges.iter().any(|r| r.contains(va))
}

/// Scan for function prologues in ranges descent never reached.
///
/// Purely a gap filler, and marked `Provenance::Heuristic` so the UI can dim it: a byte
/// sequence that looks like a prologue sometimes is not one. Worth doing anyway, because
/// code reached only through a jump table or a function pointer is invisible to descent.
pub fn scan_prologues(
    memory: &dyn MemorySource,
    arch: Arch,
    executable: &[AddrRange],
    known: &BTreeSet<Va>,
    limit: usize,
) -> Vec<Va> {
    let mut found = Vec::new();
    for range in executable {
        let len = usize::try_from(range.len.min(16 << 20)).unwrap_or(0);
        let Ok(bytes) = memory.read_slice(range.start, len) else {
            continue;
        };
        let step = usize::try_from(arch.insn_align().max(1)).unwrap_or(1);
        let mut offset = 0usize;
        while offset + 4 <= bytes.len() && found.len() < limit {
            let Some(window) = bytes.get(offset..) else {
                break;
            };
            if is_prologue(arch, window) {
                let va = range.start.offset(offset as u64);
                if !known.contains(&va) {
                    found.push(va);
                }
            }
            offset += step;
        }
    }
    found
}

/// Does this look like the first instruction of a function?
fn is_prologue(arch: Arch, bytes: &[u8]) -> bool {
    match arch {
        Arch::X86_64 | Arch::X86 => {
            // push rbp; mov rbp, rsp
            matches!(bytes, [0x55, 0x48, 0x89, 0xe5, ..] | [0x55, 0x89, 0xe5, ..])
        }
        Arch::Aarch64 => {
            // stp x29, x30, [sp, #-N]!  — the pre-indexed store that opens a frame.
            // Encoding: 1010 1001 1(0)... with Rt=x29, Rt2=x30, Rn=sp.
            let Some(word) = bytes.get(..4) else {
                return false;
            };
            let w = u32::from_le_bytes([
                *word.first().unwrap_or(&0),
                *word.get(1).unwrap_or(&0),
                *word.get(2).unwrap_or(&0),
                *word.get(3).unwrap_or(&0),
            ]);
            let stp_pre = w & 0xffc0_0000 == 0xa980_0000;
            let rt = w & 0x1f;
            let rn = (w >> 5) & 0x1f;
            let rt2 = (w >> 10) & 0x1f;
            stp_pre && rt == 29 && rt2 == 30 && rn == 31
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use redbg_disasm::CapstoneDecoder;
    use redbg_model::{Endian, ErrorCode, Perms, RedbgError, Region, Result};
    use std::borrow::Cow;

    struct Blob {
        base: Va,
        bytes: Vec<u8>,
        regions: Vec<Region>,
    }

    impl Blob {
        fn new(base: Va, bytes: Vec<u8>) -> Self {
            let regions = vec![Region {
                range: AddrRange::new(base, bytes.len() as u64),
                perms: Perms::RX,
                name: "text".into(),
                has_bytes: true,
            }];
            Self {
                base,
                bytes,
                regions,
            }
        }
        fn range(&self) -> AddrRange {
            AddrRange::new(self.base, self.bytes.len() as u64)
        }
    }

    impl MemorySource for Blob {
        fn regions(&self) -> &[Region] {
            &self.regions
        }
        fn read(&self, va: Va, buf: &mut [u8]) -> Result<usize> {
            let s = self.read_slice(va, buf.len())?;
            let n = s.len().min(buf.len());
            buf.get_mut(..n)
                .zip(s.get(..n))
                .map(|(d, src)| d.copy_from_slice(src))
                .ok_or_else(|| RedbgError::new(ErrorCode::NotFound, "short read"))?;
            Ok(n)
        }
        fn read_slice(&self, va: Va, len: usize) -> Result<Cow<'_, [u8]>> {
            let off = usize::try_from(va.raw().saturating_sub(self.base.raw())).unwrap_or(0);
            let end = off.saturating_add(len).min(self.bytes.len());
            self.bytes
                .get(off..end)
                .map(Cow::Borrowed)
                .ok_or_else(|| RedbgError::new(ErrorCode::NotFound, "unmapped"))
        }
    }

    /// Two aarch64 functions, the second reached only by a call from the first — exactly the
    /// case a symbol table cannot tell you about in a stripped binary.
    fn two_functions() -> Blob {
        let mut code: Vec<u8> = Vec::new();
        // 0x1000: stp x29,x30,[sp,#-16]!  / bl +0x10 / ret / nop
        code.extend_from_slice(&[0xfd, 0x7b, 0xbf, 0xa9]);
        code.extend_from_slice(&[0x03, 0x00, 0x00, 0x94]); // bl 0x1010
        code.extend_from_slice(&[0xc0, 0x03, 0x5f, 0xd6]); // ret
        code.extend_from_slice(&[0x1f, 0x20, 0x03, 0xd5]); // nop
        // 0x1010: the callee
        code.extend_from_slice(&[0xfd, 0x7b, 0xbf, 0xa9]); // stp x29,x30,[sp,#-16]!
        code.extend_from_slice(&[0xc0, 0x03, 0x5f, 0xd6]); // ret
        Blob::new(Va(0x1000), code)
    }

    #[test]
    fn finds_functions_a_stripped_binary_does_not_declare() {
        let blob = two_functions();
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, true).unwrap();
        // Only the entry point is declared — everything else must be discovered.
        let a = analyze(&blob, &mut d, &[], Some(Va(0x1000)), &[blob.range()], &[]);

        let addrs: Vec<u64> = a.functions.iter().map(|f| f.va.raw()).collect();
        assert!(addrs.contains(&0x1000), "entry: {addrs:x?}");
        assert!(
            addrs.contains(&0x1010),
            "callee found by following the call: {addrs:x?}"
        );
        assert_eq!(a.stats.functions_from_calls, 1);

        // The discovered one gets a synthetic name in the usual convention.
        let callee = a.functions.iter().find(|f| f.va == Va(0x1010)).unwrap();
        assert_eq!(callee.name, "sub_1010");
        assert!(!callee.is_named);
        assert_eq!(callee.source, Provenance::Heuristic);
    }

    #[test]
    fn builds_the_call_graph() {
        let blob = two_functions();
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, true).unwrap();
        let a = analyze(&blob, &mut d, &[], Some(Va(0x1000)), &[blob.range()], &[]);

        let callers: Vec<Va> = a.xrefs.to(Va(0x1010)).map(|r| r.addr).collect();
        assert_eq!(callers, vec![Va(0x1004)], "the bl at 0x1004 calls 0x1010");
        assert_eq!(a.xrefs.counts_to(Va(0x1010)).calls, 1);
        assert!(a.labels.contains(&Va(0x1010)), "call targets are labelled");
    }

    /// A conditional branch has two successors, and the not-taken one is where the rest of
    /// the function lives. Walking only the taken edge stopped descent at the first `b.eq`
    /// in every function: on `/bin/ls` that found 102 of the binary's 275 calls.
    #[test]
    fn conditional_branches_walk_their_fall_through() {
        let mut code: Vec<u8> = Vec::new();
        code.extend_from_slice(&[0x80, 0x00, 0x00, 0x54]); // 0x1000  b.eq 0x1010
        code.extend_from_slice(&[0x07, 0x00, 0x00, 0x94]); // 0x1004  bl   0x1020
        code.extend_from_slice(&[0x1f, 0x20, 0x03, 0xd5]); // 0x1008  nop
        code.extend_from_slice(&[0xc0, 0x03, 0x5f, 0xd6]); // 0x100c  ret
        code.extend_from_slice(&[0x1f, 0x20, 0x03, 0xd5]); // 0x1010  nop
        code.extend_from_slice(&[0xc0, 0x03, 0x5f, 0xd6]); // 0x1014  ret
        code.extend_from_slice(&[0x1f, 0x20, 0x03, 0xd5]); // 0x1018  nop
        code.extend_from_slice(&[0x1f, 0x20, 0x03, 0xd5]); // 0x101c  nop
        code.extend_from_slice(&[0xc0, 0x03, 0x5f, 0xd6]); // 0x1020  ret
        let blob = Blob::new(Va(0x1000), code);

        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, true).unwrap();
        let a = analyze(&blob, &mut d, &[], Some(Va(0x1000)), &[blob.range()], &[]);

        let addrs: Vec<u64> = a.functions.iter().map(|f| f.va.raw()).collect();
        assert!(
            addrs.contains(&0x1020),
            "the callee is only reachable through the branch's fall-through: {addrs:x?}"
        );
        assert_eq!(a.xrefs.counts_to(Va(0x1020)).calls, 1);

        // Both edges are walked, and neither block is walked twice — a duplicate would
        // count the call in it twice over.
        assert!(a.insn_starts.contains(&Va(0x1010)), "taken edge walked");
        assert_eq!(
            a.insn_starts.iter().filter(|va| **va == Va(0x1010)).count(),
            1,
            "0x1010 walked once, not once per path that reaches it"
        );
    }

    #[test]
    fn symbol_names_win_over_synthetic_ones() {
        let blob = two_functions();
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, true).unwrap();
        let syms = vec![Symbol {
            name: "do_the_thing".into(),
            demangled: None,
            va: Va(0x1010),
            size: None,
            kind: SymbolKind::Function,
            source: Provenance::Symbol,
            is_import: false,
            is_export: false,
        }];
        let a = analyze(&blob, &mut d, &syms, Some(Va(0x1000)), &[blob.range()], &[]);
        let f = a.functions.iter().find(|f| f.va == Va(0x1010)).unwrap();
        assert_eq!(f.name, "do_the_thing");
        assert!(f.is_named);
        assert_eq!(f.source, Provenance::Symbol);
    }

    #[test]
    fn function_extents_come_from_the_next_start() {
        let blob = two_functions();
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, true).unwrap();
        let a = analyze(&blob, &mut d, &[], Some(Va(0x1000)), &[blob.range()], &[]);
        let first = a.functions.iter().find(|f| f.va == Va(0x1000)).unwrap();
        assert_eq!(first.size, Some(0x10));
        // The last function has no following start, so its extent runs to the end of the
        // executable range it sits in. That bound is a fact rather than a guess, and it is
        // what stops a trailing function claiming addresses in the next section — which is
        // how a string in `__cstring` came back labelled with a function's name.
        let last = a.functions.last().unwrap();
        assert_eq!(last.va, Va(0x1010));
        assert_eq!(last.size, Some(blob.range().end().raw() - 0x1010));
    }

    #[test]
    fn instruction_starts_are_recorded_for_the_index() {
        let blob = two_functions();
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, true).unwrap();
        let a = analyze(&blob, &mut d, &[], Some(Va(0x1000)), &[blob.range()], &[]);
        assert!(a.insn_starts.contains(&Va(0x1000)));
        assert!(a.insn_starts.contains(&Va(0x1004)));
        assert!(a.insn_starts.contains(&Va(0x1010)));
    }

    #[test]
    fn aarch64_prologues_are_recognised() {
        // stp x29, x30, [sp, #-0x10]!
        assert!(is_prologue(Arch::Aarch64, &[0xfd, 0x7b, 0xbf, 0xa9]));
        // stp x28, x27, [sp, #-0x60]! — a frame save, but not the x29/x30 pair.
        assert!(!is_prologue(Arch::Aarch64, &[0xfc, 0x6f, 0xba, 0xa9]));
        // nop
        assert!(!is_prologue(Arch::Aarch64, &[0x1f, 0x20, 0x03, 0xd5]));
        assert!(!is_prologue(Arch::Aarch64, &[0x00]));
    }

    #[test]
    fn x86_prologues_are_recognised() {
        assert!(is_prologue(Arch::X86_64, &[0x55, 0x48, 0x89, 0xe5, 0x90]));
        assert!(is_prologue(Arch::X86, &[0x55, 0x89, 0xe5, 0x90]));
        assert!(!is_prologue(Arch::X86_64, &[0x90, 0x90, 0x90, 0x90]));
    }

    #[test]
    fn analysis_of_nothing_is_harmless() {
        let blob = Blob::new(Va(0x1000), Vec::new());
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, true).unwrap();
        let a = analyze(&blob, &mut d, &[], None, &[], &[]);
        assert!(a.functions.is_empty());
        assert!(a.xrefs.is_empty());
    }
}

/// Tracks pending `adrp` page loads so the `add`/`ldr` that completes them can be resolved.
///
/// Deliberately tiny and forgetful: it holds at most a handful of registers and is cleared
/// at every basic-block boundary, because a value loaded on one path says nothing about
/// another. Getting this wrong in the optimistic direction would invent references that do
/// not exist, which is worse than missing some.
#[derive(Debug, Default)]
struct PagePairs {
    /// `(register, page address)`, most recent last.
    pending: Vec<(String, u64)>,
}

impl PagePairs {
    fn clear(&mut self) {
        self.pending.clear();
    }

    /// Record an `adrp`, or resolve a pairing instruction against one.
    fn resolve(&mut self, insn: &redbg_model::Instruction) -> Option<Va> {
        let mnemonic = insn.mnemonic.trim();
        let mut operands = insn.operands.split(',').map(str::trim);

        if mnemonic == "adrp" {
            let dest = operands.next()?.to_string();
            let page = insn.refs.first()?.to.raw();
            self.pending.retain(|(reg, _)| *reg != dest);
            // A handful is plenty: the pairing instruction almost always follows within a
            // few instructions, and an unbounded map would just accumulate stale values.
            if self.pending.len() >= 8 {
                self.pending.remove(0);
            }
            self.pending.push((dest, page));
            return None;
        }

        // `add xN, xN, #imm` and `ldr xM, [xN, #imm]` both complete a page load.
        let (dest, base, offset) = match mnemonic {
            "add" => {
                let dest = operands.next()?.to_string();
                let base = operands.next()?.to_string();
                let imm = parse_imm(operands.next()?)?;
                (dest, base, imm)
            }
            "ldr" | "ldrb" | "ldrh" | "ldrsw" => {
                let _dest = operands.next()?;
                let rest = insn.operands.split_once('[')?.1;
                let inner = rest.split_once(']')?.0;
                let mut parts = inner.split(',').map(str::trim);
                let base = parts.next()?.to_string();
                let imm = parts.next().and_then(parse_imm).unwrap_or(0);
                (String::new(), base, imm)
            }
            _ => return None,
        };

        let page = self
            .pending
            .iter()
            .find(|(reg, _)| *reg == base)
            .map(|(_, p)| *p)?;
        // The register has been consumed unless it was written back to itself.
        if !dest.is_empty() && dest != base {
            self.pending.retain(|(reg, _)| *reg != dest);
        }
        Some(Va(page.saturating_add(offset)))
    }
}

/// Parse an aarch64 immediate operand: `#0x130`, `#304`, or a bare number.
fn parse_imm(text: &str) -> Option<u64> {
    let t = text.trim().trim_start_matches('#');
    if let Some(hex) = t.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).ok();
    }
    t.parse().ok()
}

#[cfg(test)]
mod thunk_tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use redbg_disasm::CapstoneDecoder;
    use redbg_model::{Endian, Perms, RedbgError, Region, Result};
    use std::borrow::Cow;

    struct Code {
        base: Va,
        bytes: Vec<u8>,
        regions: Vec<Region>,
    }

    impl Code {
        fn new(base: Va, bytes: Vec<u8>) -> Self {
            let regions = vec![Region {
                range: AddrRange::new(base, bytes.len() as u64),
                perms: Perms::RX,
                name: "plt".into(),
                has_bytes: true,
            }];
            Self {
                base,
                bytes,
                regions,
            }
        }
    }

    impl MemorySource for Code {
        fn regions(&self) -> &[Region] {
            &self.regions
        }
        fn read(&self, va: Va, buf: &mut [u8]) -> Result<usize> {
            let s = self.read_slice(va, buf.len())?;
            let n = s.len().min(buf.len());
            buf.get_mut(..n)
                .zip(s.get(..n))
                .map(|(d, s)| d.copy_from_slice(s))
                .ok_or_else(|| RedbgError::new(redbg_model::ErrorCode::NotFound, "short"))?;
            Ok(n)
        }
        fn read_slice(&self, va: Va, len: usize) -> Result<Cow<'_, [u8]>> {
            let off = usize::try_from(va.raw().saturating_sub(self.base.raw())).unwrap_or(0);
            let end = off.saturating_add(len).min(self.bytes.len());
            self.bytes
                .get(off..end)
                .map(Cow::Borrowed)
                .ok_or_else(|| RedbgError::new(redbg_model::ErrorCode::NotFound, "unmapped"))
        }
    }

    fn import(va: u64, name: &str) -> Symbol {
        Symbol {
            demangled: None,
            name: name.into(),
            va: Va(va),
            size: None,
            kind: SymbolKind::Thunk,
            source: Provenance::Import,
            is_import: true,
            is_export: false,
        }
    }

    fn stub(va: u64, size: u64) -> Function {
        Function {
            va: Va(va),
            name: Function::synthetic(Va(va)),
            size: Some(size),
            source: Provenance::Heuristic,
            is_named: false,
            calls_out: 0,
        }
    }

    #[test]
    fn an_x86_import_thunk_takes_the_name_of_its_slot() {
        // jmp qword ptr [rip + 0x10]  — the slot is the next instruction's address plus the
        // displacement, so 0x1006 + 0x10 = 0x1016.
        let code = Code::new(Va(0x1000), vec![0xff, 0x25, 0x10, 0x00, 0x00, 0x00]);
        let mut d = CapstoneDecoder::new(Arch::X86_64, Endian::Little, true).unwrap();
        let mut fns = vec![stub(0x1000, 6)];
        bind_thunks(&code, &mut d, &[import(0x1016, "kernel32!Sleep")], &mut fns);

        assert_eq!(fns[0].name, "kernel32!Sleep");
        assert_eq!(fns[0].source, Provenance::Import);
        assert!(fns[0].is_named);
    }

    /// `AArch64` splits the slot address across `adrp` and `ldr`. Only the page is a
    /// reference, so a pass that stopped there would name every stub in the page after
    /// whichever import sits at its start.
    #[test]
    fn an_aarch64_plt_stub_resolves_past_the_page_to_the_slot() {
        // adrp x16, #0x2000 ; ldr x17, [x16, #0x18] ; add x16, x16, #0x18 ; br x17
        let code = Code::new(
            Va(0x1000),
            vec![
                0x10, 0x00, 0x00, 0xb0, // adrp x16, #0x2000
                0x11, 0x0e, 0x40, 0xf9, // ldr  x17, [x16, #0x18]
                0x10, 0x62, 0x00, 0x91, // add  x16, x16, #0x18
                0x20, 0x02, 0x1f, 0xd6, // br   x17
            ],
        );
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, true).unwrap();
        let mut fns = vec![stub(0x1000, 16)];
        // Two imports in the same page: only the one at the loaded offset may win.
        bind_thunks(
            &code,
            &mut d,
            &[import(0x2000, "wrong"), import(0x2018, "memcpy")],
            &mut fns,
        );
        assert_eq!(fns[0].name, "memcpy");
    }

    #[test]
    fn a_function_that_merely_jumps_indirectly_is_left_alone() {
        // blr x8 with nothing loaded: an indirect call through a computed pointer is not a
        // thunk, and naming it after a nearby import would be an invention.
        let code = Code::new(Va(0x1000), vec![0x00, 0x01, 0x3f, 0xd6]);
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, true).unwrap();
        let mut fns = vec![stub(0x1000, 4)];
        bind_thunks(&code, &mut d, &[import(0x2000, "memcpy")], &mut fns);
        assert_eq!(fns[0].name, "sub_1000");
        assert!(!fns[0].is_named);
    }

    #[test]
    fn memory_operands_yield_their_base_and_displacement() {
        assert_eq!(memory_operand("x17, [x16, #0x18]"), Some(("x16", 0x18)));
        assert_eq!(memory_operand("x17, [x16]"), Some(("x16", 0)));
        assert_eq!(memory_operand("x17, [x16, #-8]"), Some(("x16", -8)));
        assert_eq!(memory_operand("qword ptr [rip + 16]"), Some(("rip", 16)));
        // Pre-indexed writes back to the base; treating it as a plain load would be wrong
        // about both the address and the register afterwards.
        assert_eq!(memory_operand("x17, [x16, #8]!"), None);
        assert_eq!(memory_operand("x1, x2"), None);
    }
}
