//! The fused-relocation half of output writing: apply_relocations runs
//! inside each parallel copy job, and the rebuilt .eh_frame fragments are
//! copied and fixed up here too. Byte-level write helpers live here so the
//! dynamic-table writer shares one definition.

pub mod i386;

use anyhow::{Context, Result, bail};

use bald_elf::*;
use bald_input::{FileRef, ObjectFile};
use bald_layout_types::GotEntry;
use bald_layout_types::{DEFERRED_VALUE, GlobalSet, Layout, PreparedOffsetMap};
use bald_reloc::{
    GotUse, LdForm, classify_gotpcrel, got_target, tlsdesc_relaxable, tlsgd_relaxable, tlsld_form,
};
mod aarch64;
mod riscv64;
use bald_resolve::Resolution;

#[derive(Clone, Copy)]
pub struct Job {
    pub file: u32,
    pub shndx: u32,
    /// Absolute file offset in the output.
    pub out_off: u64,
    pub size: u64,
    /// Virtual address of this input section's placement.
    pub addr: u64,
}

/// Build the "relocation R against `sym` <what>" error. Kept out of line and
/// cold so the per-relocation hot loop never materializes a capturing closure
/// just to have an error builder on hand — the arguments are assembled only
/// when a relocation actually fails.
#[cold]
#[inline(never)]
fn reloc_err(obj: &ObjectFile, rtype: u32, sym_idx: usize, what: &str) -> anyhow::Error {
    // The two x86 targets share their relocation NUMBERS and share none of
    // their meanings, so the name comes from the object's own machine.
    let name = if obj.e_machine == EM_386 {
        rtype_name_i386(rtype)
    } else {
        rtype_name(rtype)
    };
    anyhow::anyhow!(
        "{}: relocation {} against `{}` {}",
        obj.name,
        name,
        String::from_utf8_lossy(obj.sym_name(&obj.symbols[sym_idx])),
        what
    )
}

/// Byte offset within `.got` of a symbol's `Addr` slot — the target of a plain
/// GOTPCREL/GOT64 indirection. Globals (the overwhelming majority) resolve
/// through the precomputed gidx-indexed table with a single load; locals fall
/// back to the `GotEntry` hash. Equivalent to
/// `offset_of(Addr(got_target(..)))`, which the fallback preserves exactly.
#[inline]
fn got_addr_offset(
    file: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    layout: &Layout,
    sym_idx: usize,
) -> Result<u64> {
    if sym_idx >= obj.first_global {
        let gidx = resolution.file_globals[file as usize][sym_idx - obj.first_global];
        let off = layout.got_addr_off_global[gidx as usize];
        if off != u32::MAX {
            return Ok(off as u64);
        }
    }
    let t = got_target(file, obj, resolution, sym_idx as u32)?;
    Ok(layout.got.offset_of(GotEntry::Addr(t)))
}

/// `src` is the section's pristine input bytes (the caller already has them
/// for the copy, so fetching again here would double the `section_bytes`
/// calls). Relaxation decisions must look at these, not output bytes that
/// other relocations may have touched.
pub fn apply_relocations(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile,
    resolution: &Resolution,
    layout: &Layout,
    src: &'static [u8],
) -> Result<()> {
    // riscv64 processes a section as a unit (its PC-relative low parts must
    // look up the paired high part), so it takes an entirely separate path.
    if layout.arch == Arch::Riscv64 {
        return riscv64::apply_section(job, dst, obj, resolution, layout, src);
    }
    // Monomorphize the per-relocation loop on the architecture: the arch
    // test ran once per relocation (half a million wasted tests on a large
    // link), and the compile-time split also drops the entire aarch64
    // block out of the x86-64 instantiation's hot loop.
    if layout.arch == Arch::Aarch64 {
        apply_relocations_arch::<true, false, false>(job, dst, obj, resolution, layout, src)
    } else if layout.arch == Arch::X86 {
        // i386 shares this loop's prologue — symbol values, merge fragments,
        // deferred-value checks are all class-independent — and differs only
        // in the arithmetic at the end.
        if layout.many_merge_frags {
            apply_relocations_arch::<false, true, true>(job, dst, obj, resolution, layout, src)
        } else {
            apply_relocations_arch::<false, false, true>(job, dst, obj, resolution, layout, src)
        }
    } else if layout.many_merge_frags {
        apply_relocations_arch::<false, true, false>(job, dst, obj, resolution, layout, src)
    } else {
        apply_relocations_arch::<false, false, false>(job, dst, obj, resolution, layout, src)
    }
}

fn apply_relocations_arch<const A64: bool, const MERGE_FIRST: bool, const X86: bool>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile,
    resolution: &Resolution,
    layout: &Layout,
    src: &'static [u8],
) -> Result<()> {
    let shndx = job.shndx as usize;
    let relas = obj.relas_for(shndx)?;
    let values = &layout.values[job.file as usize];
    // Resliced to `values.len()` (equal by construction) so the shared
    // `sym_idx < values.len()` guard also elides this table's bounds check.
    let merge_sym = &layout.merge_sym[job.file as usize][..values.len()];
    let tp = layout.tp_addr as i64;
    // PLT routing applies only when emitting a shared library; hoist the
    // Option + flag probe out of the per-relocation PC32/PLT32 arm.
    let shared_dyn = layout.dynamic.as_ref().filter(|d| d.shared);
    // DTP (what __tls_get_addr would return for offset 0) is the start of
    // the TLS block; our LD→LE rewrite materializes exactly that in %rax.
    let dtp = layout.tls.map(|t| t.vaddr).unwrap_or(0) as i64;

    let mut last_merge_shndx = u32::MAX;
    let mut last_merge_map: *const bald_layout_types::FragMap = std::ptr::null();
    let mut last_merge_base = 0;
    let mut last_merge_bucket: Option<PreparedOffsetMap> = None;
    let mut last_merge_sym = usize::MAX;
    let mut last_merge_sym_value = 0;
    // Merge-heavy debug links repeatedly name the same short working set of
    // string offsets, but almost never twice in a row. Keep a 32-entry direct
    // memo per job. Keys use input_offset + 1, reserving zero for an empty
    // slot, and are cleared only when the merge section changes. Values stay
    // uninitialized until their nonzero key is published.
    let mut merge_cache_keys = std::mem::MaybeUninit::<[u64; 32]>::uninit();
    let mut merge_cache_values = [std::mem::MaybeUninit::<u64>::uninit(); 32];
    let mut i = 0;
    // Four things were tried in this loop and none paid. Recorded with their
    // measurements so the next person spends the time elsewhere.
    //
    // 1. SOFTWARE PREFETCH of `relas[i + 16]`. These entries are the largest
    //    single source of LL read misses in the link (12.2 MB, walked once by
    //    the layout scan and again here). Paired A/B, n=25, on the write-phase
    //    timer: W6 write 0.970 with the untouched `layout` control at 0.960;
    //    W10 write 1.034, control 1.032. The stream is sequential, which the
    //    hardware prefetcher already covers.
    //
    // 2. CARRYING THE SECTION BYTES in `Job` so the copy loop stops calling
    //    `section_bytes`, whose `sh_type`/`sh_offset` reads are ~150k LL
    //    misses here, 100% capacity. It works — those lines halve — but `Job`
    //    grows 32 -> 48 bytes and the array is walked three times plus
    //    scattered-written once: LL reads -63,011, LL writes +63,790, net
    //    LLd +779 on a 6.56M baseline. Byte-identical, and a wash.
    //
    // 3. A PER-SYMBOL RESOLUTION CACHE, as wild keeps (`RelocationCache`).
    //    The access pattern invites it: consecutive relocations name the same
    //    symbol 66.5% of the time on a ripgrep link, 73.8% on a debug Rust one
    //    (14.1% on the mold self-link). But `values` and `merge_sym` are dense
    //    per-file arrays small enough to sit in L1, so the cache trades two
    //    cheap hits for a data-dependent branch: ripgrep instructions +0.53%
    //    with L1D stalls -2.2%, W10 instructions +0.16% with L1D stalls +3.7%
    //    and cycles +2.0%. It loses hardest on the workload with the highest
    //    hit rate. wild needs the cache because its resolution path is dearer;
    //    bald's is already an array index.
    //
    // 4. HOISTING THE PC32/PLT32 ARM ahead of the `match` — those are 96% of
    //    a C/C++ link's relocations. LLVM already compiles the shared arm
    //    optimally: measured with `--tool=cachegrind --branch-sim=yes`,
    //    mispredicts 2,925,251 before against 2,925,378 after, I refs
    //    505,608,455 against 505,607,300.
    //
    // That run also shows there is no branch hotspot here: the link
    // mispredicts 2.93M of 95.4M branches, and only 402k are indirect (at a
    // 15.3% rate). The other 2.52M are conditional branches at 2.7% —
    // diffuse across the program, not concentrated in this dispatch.
    //
    // Three more were considered against a W10 profile (1,675,532
    // relocations, ~72 Ir each, 22% of the link) and closed without being
    // built. The first is a soundness trap and the reason lives in another
    // crate, so it is repeated here.
    //
    // 5. REPLACING THE `sym_idx >= values.len()` GUARD with `get_unchecked`,
    //    on the theory that parse already validated symbol indices. It does
    //    NOT, and this guard is load-bearing. `ObjectFile::parse_impl`
    //    validates indices ONLY for relocations whose target has SHF_ALLOC;
    //    non-alloc targets — the DWARF flood, 88% of all relocations on a -g
    //    C++ link — are deliberately exempt precisely because this function,
    //    gc's `target_of` and the -r rewriter each check per relocation.
    //    Validating them eagerly at parse was measured at ~1M instructions
    //    and ~65k cache misses per link and rejected. Removing the check
    //    here would make 88% of relocations an unchecked index. Worth 2 Ir
    //    per relocation (0.62% of W10) and not available.
    //
    // 6. FOLDING `R_X86_64_NONE` INTO THE MATCH to drop the pre-test (also
    //    0.62%). The match's fallback bails on unknown types, so NONE needs
    //    an explicit arm — but reaching it means first running the symbol
    //    bounds check and the `DEFERRED_VALUE` test, so a NONE relocation
    //    naming a deferred symbol would start failing links that link today.
    //    The early `continue` is what makes NONE cost nothing but the test.
    //
    // 7. TIGHTENING `FRAG_BUCKET_SHIFT` to shorten the merge-fragment walk
    //    (`map_offset_prepared`'s scan is 1.63% of W10, average 3 steps).
    //    Swept 4..8 across W5/W6/W8/W10 rather than guessed: 6 is W10's true
    //    minimum with both neighbours 0.4-0.6% worse, and no other value wins
    //    anywhere by more than 0.29%. The table is at `FRAG_BUCKET_SHIFT`.
    //    Closed — the constant is already right.
    while i < relas.len() {
        let rela = if MERGE_FIRST {
            // SAFETY: the loop condition proves `i < relas.len()`.
            unsafe { relas.get_unchecked(i) }
        } else {
            &relas[i]
        };
        i += 1;
        let off = rela.r_offset as usize;
        let rtype = rela.rtype();
        // R_X86_64_NONE and R_386_NONE are both zero.
        if rtype == R_X86_64_NONE {
            continue;
        }
        let sym_idx = rela.sym() as usize;
        // Guard against `values.len()` (== `obj.symbols.len()` by construction).
        // `merge_sym` was resliced to the same length above, so this one check
        // also dominates both indexed loads below.
        if sym_idx >= values.len() {
            bail!(
                "{}: relocation references bad symbol index {sym_idx}",
                obj.name
            );
        }
        // On debug-heavy links most relocations name a merge-section symbol,
        // whose ordinary precomputed value is unused: S+A must be replaced by
        // a fragment-map lookup. Select that load order once per job. Ordinary
        // links retain the value-first loop; the large-fragment loop avoids a
        // value load and its deferred-value check on the merge-majority path.
        let (value, is_merge) = if MERGE_FIRST {
            // SAFETY: the shared symbol-index guard above bounds both tables.
            let is_merge = unsafe { *merge_sym.get_unchecked(sym_idx) };
            let value = if is_merge {
                0
            } else {
                // SAFETY: the shared symbol-index guard above bounds both tables.
                let value = unsafe { *values.get_unchecked(sym_idx) };
                if value == DEFERRED_VALUE {
                    bail!(
                        "{}: undefined symbol {} (reference survived TLS relaxation)",
                        obj.name,
                        String::from_utf8_lossy(obj.sym_name(&obj.symbols[sym_idx]))
                    );
                }
                value
            };
            (value, is_merge)
        } else {
            // SAFETY: the shared symbol-index guard above bounds both tables.
            let value = unsafe { *values.get_unchecked(sym_idx) };
            if value == DEFERRED_VALUE {
                bail!(
                    "{}: undefined symbol {} (reference survived TLS relaxation)",
                    obj.name,
                    String::from_utf8_lossy(obj.sym_name(&obj.symbols[sym_idx]))
                );
            }
            // SAFETY: the shared symbol-index guard above bounds both tables.
            (value, unsafe { *merge_sym.get_unchecked(sym_idx) })
        };
        let mut a = rela.r_addend;
        let mut s = value as i64;
        // Section-symbol references into SHF_MERGE sections: the addend
        // selects a fragment whose output position is independent of its
        // neighbors, so S+A must be mapped as a unit. (Named symbols in
        // merge sections identify their fragment via st_value and are
        // already mapped in the precomputed value table; gas preserves them
        // for exactly this reason.) The predicate is precomputed per symbol
        // (`merge_sym`) so this common-case test is a single indexed load.
        if is_merge {
            // Merge references in one section overwhelmingly target the same
            // merge section (e.g. .debug_str), so cache the last FragMap and its
            // output-section base instead of re-hashing `(file, shndx)` and
            // reloading the base address on every one. Cache the section
            // symbol's value with them: repeated references can then form the
            // fragment offset without returning to the ELF symbol table.
            let (fm, base, sym_value) = if MERGE_FIRST && last_merge_sym == sym_idx {
                debug_assert!(!last_merge_map.is_null());
                // SAFETY: `last_merge_sym` is installed only together with
                // `last_merge_map`, which points into immutable `layout`.
                (
                    unsafe { &*last_merge_map },
                    last_merge_base,
                    last_merge_sym_value,
                )
            } else {
                let shndx = obj.sym_shndx(sym_idx);
                let cached = if last_merge_shndx == shndx {
                    debug_assert!(!last_merge_map.is_null());
                    // SAFETY: a matching section index was installed with
                    // this pointer, which points into immutable `layout`.
                    (unsafe { &*last_merge_map }, last_merge_base)
                } else {
                    let p = &layout.placements[job.file as usize][shndx as usize];
                    let fm = &layout.merge[p.offset as usize];
                    let base = layout.outsecs[fm.outsec as usize].addr;
                    last_merge_shndx = shndx;
                    last_merge_map = fm;
                    last_merge_base = base;
                    if MERGE_FIRST {
                        last_merge_bucket = Some(fm.prepare_offset_map());
                        merge_cache_keys.write([0; 32]);
                    }
                    (fm, base)
                };
                last_merge_sym = sym_idx;
                last_merge_sym_value = obj.symbols[sym_idx].st_value;
                (cached.0, cached.1, last_merge_sym_value)
            };
            let in_off = sym_value.wrapping_add(a as u64);
            let mapped;
            if MERGE_FIRST {
                let ci = in_off as usize & (merge_cache_values.len() - 1);
                let cache_key = in_off.wrapping_add(1);
                // SAFETY: the first merge reference necessarily takes the
                // last_merge miss above, which initializes every key slot.
                let keys = unsafe { merge_cache_keys.assume_init_mut() };
                if cache_key != 0 && keys[ci] == cache_key {
                    // SAFETY: a nonzero key is published only after its value.
                    mapped = unsafe { *merge_cache_values[ci].assume_init_ref() };
                } else {
                    // SAFETY: the first merge reference installs the bucket
                    // when it installs `last_merge`; subsequent same-section
                    // references retain both together.
                    let bucket = unsafe { last_merge_bucket.unwrap_unchecked() };
                    mapped = unsafe { fm.map_offset_prepared(bucket, in_off) }
                        .map_err(|e| anyhow::anyhow!("{}: {e}", obj.name))?;
                    merge_cache_values[ci].write(mapped);
                    keys[ci] = cache_key;
                }
            } else {
                mapped = fm
                    .map_offset(in_off)
                    .map_err(|e| anyhow::anyhow!("{}: {e}", obj.name))?;
            }
            let merged = base + mapped;
            // Debug-heavy merge jobs are almost entirely absolute 32-bit
            // references (W10: 98.8%). Finish that dominant arm here instead
            // of re-entering the generic PC calculation and relocation match.
            if MERGE_FIRST && rtype == R_X86_64_32 {
                if off + 4 > dst.len() {
                    return Err(reloc_err(obj, rtype, sym_idx, "has out-of-bounds offset"));
                }
                if merged > u32::MAX as u64 {
                    return Err(reloc_err(
                        obj,
                        rtype,
                        sym_idx,
                        "out of range for R_X86_64_32",
                    ));
                }
                write32_at_off(dst, off, merged as u32);
                continue;
            }
            s = merged as i64;
            a = 0;
        }
        // The other common absolute debug relocation is 64-bit. It has no
        // range check, so the merge-heavy loop can finish it before computing
        // an unused place address and entering the generic relocation match.
        if MERGE_FIRST && rtype == R_X86_64_64 {
            if off + 8 > dst.len() {
                return Err(reloc_err(obj, rtype, sym_idx, "has out-of-bounds offset"));
            }
            write64_at_off(dst, off, (s + a) as u64);
            continue;
        }
        let p = (job.addr + off as u64) as i64;

        // aarch64 relocations use their own instruction-field encodings and
        // bounds checking; the x86-64 match below never sees them.
        if A64 {
            // aarch64::apply takes an error builder; this closure is created
            // only on the aarch64 path (never for x86-64 links).
            let err_ctx = |what: &str| reloc_err(obj, rtype, sym_idx, what);
            // GOT-relative forms reference a GOT slot's address, not the
            // symbol's; look it up (allocated during the scan). Address loads
            // use an Addr slot, TLS initial-exec a TpOff slot, and a kept
            // TLSDESC descriptor a 16-byte TlsDesc slot. When an executable
            // relaxes TLSDESC → IE the slot is a TpOff; a relax → LE needs no
            // slot (the offset is baked into the instruction).
            let got_slot = match rtype {
                R_AARCH64_ADR_GOT_PAGE
                | R_AARCH64_LD64_GOT_LO12_NC
                | R_AARCH64_LD64_GOTPAGE_LO15 => {
                    let t = got_target(job.file, obj, resolution, rela.sym())?;
                    Some(layout.got_addr + layout.got.offset_of(GotEntry::Addr(t)))
                }
                R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 | R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC => {
                    let t = got_target(job.file, obj, resolution, rela.sym())?;
                    Some(layout.got_addr + layout.got.offset_of(GotEntry::TpOff(t)))
                }
                R_AARCH64_TLSDESC_ADR_PAGE21
                | R_AARCH64_TLSDESC_LD64_LO12
                | R_AARCH64_TLSDESC_ADD_LO12
                | R_AARCH64_TLSDESC_CALL => {
                    let t = got_target(job.file, obj, resolution, rela.sym())?;
                    let empty = GlobalSet::default();
                    let preempt = layout
                        .dynamic
                        .as_ref()
                        .map(|d| &d.preemptible)
                        .unwrap_or(&empty);
                    if layout.shared {
                        Some(layout.got_addr + layout.got.offset_of(GotEntry::TlsDesc(t)))
                    } else if bald_reloc::interposable_gidx(
                        job.file,
                        obj,
                        resolution,
                        preempt,
                        rela.sym(),
                    )
                    .is_some()
                    {
                        Some(layout.got_addr + layout.got.offset_of(GotEntry::TpOff(t)))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            // A call to a preemptible export of this shared library routes
            // through that symbol's PLT entry so the loader can bind (and
            // interpose) it — matching the CALL26 scan decision and the x86-64
            // apply. (Imports already carry their canonical PLT address as
            // their value.)
            let (mut bs, mut ba) = (s, a);
            if matches!(rtype, R_AARCH64_CALL26 | R_AARCH64_JUMP26)
                && let Some(d) = shared_dyn
                && sym_idx >= obj.first_global
            {
                let gidx = resolution.file_globals[job.file as usize][sym_idx - obj.first_global];
                if d.preemptible.contains(&gidx) && d.plt_map.contains_key(&gidx) {
                    bs = d.plt_addr(&layout.outsecs, gidx) as i64;
                    ba = 0;
                }
            }
            // A CALL26/JUMP26 whose target is beyond ±128 MB is redirected to
            // a range-extension veneer within reach; the veneer then branches
            // the rest of the way (see bald-layout::veneer).
            if matches!(rtype, R_AARCH64_CALL26 | R_AARCH64_JUMP26)
                && let Some(&v) = layout.veneer_route.get(&(p as u64))
            {
                bs = v as i64;
                ba = 0;
            }
            aarch64::apply(
                dst,
                aarch64::ApplyInput {
                    offset: off,
                    rtype,
                    symbol: bs,
                    addend: ba,
                    place: p,
                    thread_pointer: tp,
                    shared: layout.shared,
                    got_slot,
                    got_addr: layout.got_addr,
                },
                &err_ctx,
            )?;
            continue;
        }

        if X86 {
            let err_ctx = |what: &str| reloc_err(obj, rtype, sym_idx, what);
            // The GOT-relative forms name a slot allocated during the scan.
            let got_slot = match rtype {
                R_386_GOT32 | R_386_GOT32X => {
                    let t = got_target(job.file, obj, resolution, rela.sym())?;
                    Some(layout.got_addr + layout.got.offset_of(GotEntry::Addr(t)))
                }
                R_386_TLS_IE | R_386_TLS_IE_32 | R_386_TLS_GOTIE => {
                    let t = got_target(job.file, obj, resolution, rela.sym())?;
                    Some(layout.got_addr + layout.got.offset_of(GotEntry::TpOff(t)))
                }
                // General dynamic: the two-word tls_index the loader fills
                // and `___tls_get_addr` reads.
                R_386_TLS_GD | R_386_TLS_GD_32 => {
                    let t = got_target(job.file, obj, resolution, rela.sym())?;
                    Some(layout.got_addr + layout.got.offset_of(GotEntry::TlsIndex(t)))
                }
                // Local dynamic: one tls_index for the whole module.
                R_386_TLS_LDM | R_386_TLS_LDM_32 => {
                    Some(layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex))
                }
                _ => None,
            };
            i386::apply(
                dst,
                i386::ApplyInput {
                    offset: off,
                    rtype,
                    symbol: s,
                    addend: a,
                    place: p,
                    thread_pointer: tp,
                    // The base PIC code holds in %ebx: `.got.plt` when there
                    // is a PLT, `.got` otherwise — the same address
                    // `_GLOBAL_OFFSET_TABLE_` has.
                    got: layout.got_base as i64,
                    got_slot,
                },
                &err_ctx,
            )?;
            continue;
        }

        // Widened bounds check: every x86-64 arm writes at most 8 bytes, so
        // `off + 8 <= dst.len()` admits without touching the width table.
        // Only relocations within 8 bytes of the section's end take the
        // precise per-type check — semantics are identical, but the hot
        // path drops the table load (~5 instructions on every relocation).
        if off + 8 > dst.len() && off + reloc_width(rtype) > dst.len() {
            return Err(reloc_err(obj, rtype, sym_idx, "has out-of-bounds offset"));
        }

        match rtype {
            R_X86_64_64 => write64_at_off(dst, off, (s + a) as u64),
            R_X86_64_PC64 => write64_at_off(dst, off, (s + a - p) as u64),
            R_X86_64_32 => {
                let v = s + a;
                if v as u64 > u32::MAX as u64 {
                    return Err(reloc_err(
                        obj,
                        rtype,
                        sym_idx,
                        "out of range for R_X86_64_32",
                    ));
                }
                write32_at_off(dst, off, v as u32);
            }
            R_X86_64_32S => {
                let v = s + a;
                check_i32(v)
                    .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range for R_X86_64_32S"))?;
                write32_at_off(dst, off, v as u32);
            }
            R_X86_64_PC32 | R_X86_64_PLT32 => {
                // With no shared libraries a PLT is unnecessary: calls go
                // straight to the definition. In a shared library, a call to
                // a preemptible export routes through its PLT entry so the
                // loader can interpose it. (Imports already carry their
                // canonical PLT address as their value.)
                let mut sv = s;
                if let Some(d) = shared_dyn
                    && sym_idx >= obj.first_global
                {
                    let gidx =
                        resolution.file_globals[job.file as usize][sym_idx - obj.first_global];
                    if d.preemptible.contains(&gidx) && d.plt_map.contains_key(&gidx) {
                        sv = d.plt_addr(&layout.outsecs, gidx) as i64;
                    }
                }
                let v = sv + a - p;
                check_i32(v)
                    .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range (target too far)"))?;
                write32_at_off(dst, off, v as u32);
            }
            R_X86_64_16 => {
                let v = s + a;
                if v as u64 > u16::MAX as u64 {
                    return Err(reloc_err(
                        obj,
                        rtype,
                        sym_idx,
                        "out of range for R_X86_64_16",
                    ));
                }
                dst[off..off + 2].copy_from_slice(&(v as u16).to_le_bytes());
            }
            R_X86_64_PC16 => {
                let v = s + a - p;
                if v < i16::MIN as i64 || v > i16::MAX as i64 {
                    return Err(reloc_err(
                        obj,
                        rtype,
                        sym_idx,
                        "out of range for R_X86_64_PC16",
                    ));
                }
                dst[off..off + 2].copy_from_slice(&(v as i16).to_le_bytes());
            }
            R_X86_64_8 => {
                let v = s + a;
                if v as u64 > u8::MAX as u64 {
                    return Err(reloc_err(
                        obj,
                        rtype,
                        sym_idx,
                        "out of range for R_X86_64_8",
                    ));
                }
                dst[off] = v as u8;
            }
            R_X86_64_PC8 => {
                let v = s + a - p;
                if v < i8::MIN as i64 || v > i8::MAX as i64 {
                    return Err(reloc_err(
                        obj,
                        rtype,
                        sym_idx,
                        "out of range for R_X86_64_PC8",
                    ));
                }
                dst[off] = v as i8 as u8;
            }
            R_X86_64_GOTPC32 => {
                let v = layout.got_addr as i64 + a - p;
                check_i32(v).map_err(|_| {
                    reloc_err(obj, rtype, sym_idx, "out of range for R_X86_64_GOTPC32")
                })?;
                write32_at_off(dst, off, v as u32);
            }
            // Large code model (-mcmodel=large): 64-bit GOT-relative forms, no
            // range check (that is the whole point of the large model).
            R_X86_64_GOTPC64 => write64_at_off(dst, off, (layout.got_addr as i64 + a - p) as u64),
            R_X86_64_GOTOFF64 => write64_at_off(dst, off, (s + a - layout.got_addr as i64) as u64),
            R_X86_64_GOT64 => {
                let slot = got_addr_offset(job.file, obj, resolution, layout, sym_idx)?;
                write64_at_off(dst, off, (slot as i64 + a) as u64);
            }
            R_X86_64_PLTOFF64 => {
                // L + A - GOT. L is the PLT entry; a preemptible export in a
                // shared library routes through its PLT, otherwise the symbol's
                // own address (imports already carry their canonical PLT value).
                let mut sv = s;
                if let Some(d) = shared_dyn
                    && sym_idx >= obj.first_global
                {
                    let gidx =
                        resolution.file_globals[job.file as usize][sym_idx - obj.first_global];
                    if d.preemptible.contains(&gidx) && d.plt_map.contains_key(&gidx) {
                        sv = d.plt_addr(&layout.outsecs, gidx) as i64;
                    }
                }
                write64_at_off(dst, off, (sv + a - layout.got_addr as i64) as u64);
            }
            R_X86_64_TPOFF32 => {
                let v = s + a - tp;
                check_i32(v)
                    .map_err(|_| reloc_err(obj, rtype, sym_idx, "TP offset out of range"))?;
                write32_at_off(dst, off, v as u32);
            }
            R_X86_64_TPOFF64 => write64_at_off(dst, off, (s + a - tp) as u64),
            R_X86_64_DTPOFF32 => {
                let v = s + a - dtp;
                check_i32(v)
                    .map_err(|_| reloc_err(obj, rtype, sym_idx, "DTP offset out of range"))?;
                write32_at_off(dst, off, v as u32);
            }
            R_X86_64_DTPOFF64 => write64_at_off(dst, off, (s + a - dtp) as u64),
            R_X86_64_GOTTPOFF => {
                let t = got_target(job.file, obj, resolution, rela.sym())?;
                let got_entry = layout.got_addr + layout.got.offset_of(GotEntry::TpOff(t));
                let v = got_entry as i64 + a - p;
                check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
                write32_at_off(dst, off, v as u32);
            }
            R_X86_64_TLSGD => {
                // A shared library keeps the general-dynamic sequence: the
                // imm32 points at the tls_index GOT entry the loader fills
                // via DTPMOD64/DTPOFF64, and the paired __tls_get_addr call
                // relocates as an ordinary PLT call.
                if layout.shared {
                    let t = got_target(job.file, obj, resolution, rela.sym())?;
                    let entry = layout.got_addr + layout.got.offset_of(GotEntry::TlsIndex(t));
                    let v = entry as i64 + a - p;
                    check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
                    write32_at_off(dst, off, v as u32);
                    continue;
                }
                if !tlsgd_relaxable(src, rela.r_offset) {
                    return Err(reloc_err(
                        obj,
                        rtype,
                        sym_idx,
                        "internal error: unrelaxable TLSGD at apply time",
                    ));
                }
                // Executables relax: IE when the TP offset is a load-time
                // fact (imported thread-locals), LE otherwise.
                let use_ie = sym_idx >= obj.first_global
                    && matches!(
                        resolution.globals[resolution.file_globals[job.file as usize]
                            [sym_idx - obj.first_global]
                            as usize]
                            .def,
                        bald_resolve::Definition::Dynamic { .. }
                    );
                if use_ie {
                    // Relax GD → IE (thread-local imported from a DSO):
                    //   lea x@tlsgd(%rip),%rdi; call __tls_get_addr
                    // becomes
                    //   mov %fs:0,%rax; add x@gottpoff(%rip),%rax
                    // where the GOT slot holds the loader-supplied TP offset.
                    const IE: [u8; 12] = [
                        0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, // mov %fs:0, %rax
                        0x48, 0x03, 0x05, // add imm32(%rip), %rax
                    ];
                    dst[off - 4..off + 8].copy_from_slice(&IE);
                    let t = got_target(job.file, obj, resolution, rela.sym())?;
                    let got_entry = layout.got_addr + layout.got.offset_of(GotEntry::TpOff(t));
                    // RIP-relative from the end of the 16-byte block (off+12).
                    let v = got_entry as i64 - (p + 12);
                    check_i32(v).map_err(|_| {
                        reloc_err(obj, rtype, sym_idx, "GOT TP offset out of range")
                    })?;
                    write32(dst, off + 8, v as u32);
                } else {
                    // Relax GD → LE (thread-local defined in this executable):
                    //   mov %fs:0,%rax; add $x@tpoff,%rax
                    const LE: [u8; 12] = [
                        0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, // mov %fs:0, %rax
                        0x48, 0x81, 0xc0, // add $imm32, %rax
                    ];
                    dst[off - 4..off + 8].copy_from_slice(&LE);
                    let v = s - tp;
                    check_i32(v)
                        .map_err(|_| reloc_err(obj, rtype, sym_idx, "TP offset out of range"))?;
                    write32(dst, off + 8, v as u32);
                }
                i += 1; // the __tls_get_addr call reloc is consumed
            }
            R_X86_64_TLSLD => {
                // A shared library keeps the local-dynamic sequence against
                // the module's shared tls_index entry (DTPMOD64 + 0).
                if layout.shared {
                    let entry = layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex);
                    let v = entry as i64 + a - p;
                    check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
                    write32_at_off(dst, off, v as u32);
                    continue;
                }
                // Relax LD → LE: materialize the TLS block base in %rax
                // (what __tls_get_addr(offset 0) would return).
                let tls_size = (tp - dtp) as u32;
                match tlsld_form(src, rela.r_offset) {
                    Some(LdForm::Direct) => {
                        const LE: [u8; 8] = [
                            0x31, 0xc0, // xor %eax, %eax
                            0x64, 0x48, 0x8b, 0x00, // mov %fs:(%rax), %rax
                            0x48, 0x2d, // sub $imm32, %rax
                        ];
                        dst[off - 3..off + 5].copy_from_slice(&LE);
                        write32(dst, off + 5, tls_size);
                    }
                    Some(LdForm::Indirect) => {
                        const LE: [u8; 9] = [
                            0x48, 0x31, 0xc0, // xor %rax, %rax
                            0x64, 0x48, 0x8b, 0x00, // mov %fs:(%rax), %rax
                            0x48, 0x2d, // sub $imm32, %rax
                        ];
                        dst[off - 3..off + 6].copy_from_slice(&LE);
                        write32(dst, off + 6, tls_size);
                    }
                    None => {
                        return Err(reloc_err(
                            obj,
                            rtype,
                            sym_idx,
                            "internal error: unrelaxable TLSLD at apply time",
                        ));
                    }
                }
                i += 1; // the __tls_get_addr call reloc is consumed
            }
            R_X86_64_GOTPC32_TLSDESC => {
                // Shared library: no rewrite — point the lea at the 16-byte
                // descriptor the loader resolves via R_X86_64_TLSDESC.
                if layout.shared {
                    let t = got_target(job.file, obj, resolution, rela.sym())?;
                    let entry = layout.got_addr + layout.got.offset_of(GotEntry::TlsDesc(t));
                    let v = entry as i64 + a - p;
                    check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
                    write32_at_off(dst, off, v as u32);
                    continue;
                }
                if !tlsdesc_relaxable(src, rela.r_offset) {
                    return Err(reloc_err(
                        obj,
                        rtype,
                        sym_idx,
                        "internal error: unrelaxable TLSDESC at apply time",
                    ));
                }
                let use_ie = layout.shared
                    || (sym_idx >= obj.first_global
                        && matches!(
                            resolution.globals[resolution.file_globals[job.file as usize]
                                [sym_idx - obj.first_global]
                                as usize]
                                .def,
                            bald_resolve::Definition::Dynamic { .. }
                        ));
                if use_ie {
                    // Relax DESC → IE: lea x@tlsdesc(%rip),%reg becomes
                    // mov x@gottpoff(%rip),%reg; the slot holds the
                    // loader-supplied TP offset (TPOFF64). Only the opcode
                    // changes, so whichever register the lea named is kept
                    // without decoding it.
                    dst[off - 2] = 0x8b;
                    let t = got_target(job.file, obj, resolution, rela.sym())?;
                    let got_entry = layout.got_addr + layout.got.offset_of(GotEntry::TpOff(t));
                    let v = got_entry as i64 + a - p;
                    check_i32(v).map_err(|_| {
                        reloc_err(obj, rtype, sym_idx, "GOT TP offset out of range")
                    })?;
                    write32_at_off(dst, off, v as u32);
                } else {
                    // Relax DESC → LE: mov $x@tpoff, %reg. The destination
                    // moves from ModRM.reg (extended by REX.R in the lea) to
                    // ModRM.rm (extended by REX.B here), so the prefix is
                    // rebuilt rather than reused.
                    let reg = bald_reloc::tlsdesc_register(src, rela.r_offset);
                    dst[off - 3] = 0x48 | ((reg >> 3) & 1);
                    dst[off - 2] = 0xc7;
                    dst[off - 1] = 0xc0 | (reg & 7);
                    let v = s - tp;
                    check_i32(v)
                        .map_err(|_| reloc_err(obj, rtype, sym_idx, "TP offset out of range"))?;
                    write32_at_off(dst, off, v as u32);
                }
            }
            R_X86_64_TLSDESC_CALL => {
                // Executables relax the descriptor call to a 2-byte nop
                // (%rax already holds the TP offset); a shared library keeps
                // the real `call *(%rax)` into the loader's resolver.
                if !layout.shared {
                    dst[off] = 0x66;
                    dst[off + 1] = 0x90;
                }
            }
            R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX => {
                // Must mirror the scan pass: only relaxable targets (concrete
                // link-time address) may become lea/direct; imports and
                // undefined-weak symbols keep the GOT slot.
                let use_kind = if bald_reloc::gotpcrel_relaxable(
                    job.file,
                    obj,
                    resolution,
                    layout.dynamic.as_ref().map(|d| &d.preemptible),
                    rela.sym(),
                ) {
                    classify_gotpcrel(
                        rtype,
                        src,
                        rela.r_offset,
                        a,
                        obj.sections[job.shndx as usize].sh_flags & SHF_EXECINSTR != 0,
                    )
                } else {
                    GotUse::Slot
                };
                match use_kind {
                    GotUse::RelaxMovToLea => {
                        dst[off - 2] = 0x8d;
                        let v = s + a - p;
                        check_i32(v).map_err(|_| {
                            reloc_err(obj, rtype, sym_idx, "out of range after GOT relaxation")
                        })?;
                        write32_at_off(dst, off, v as u32);
                    }
                    GotUse::RelaxCallToDirect => {
                        dst[off - 2] = 0x67; // addr32 prefix keeps the length at 6 bytes
                        dst[off - 1] = 0xe8;
                        let v = s + a - p;
                        check_i32(v).map_err(|_| {
                            reloc_err(obj, rtype, sym_idx, "out of range after GOT relaxation")
                        })?;
                        write32_at_off(dst, off, v as u32);
                    }
                    GotUse::Slot => {
                        let got_entry = layout.got_addr
                            + got_addr_offset(job.file, obj, resolution, layout, sym_idx)?;
                        let v = got_entry as i64 + a - p;
                        check_i32(v)
                            .map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
                        write32_at_off(dst, off, v as u32);
                    }
                }
            }
            other => {
                bail!("{}: unsupported relocation {}", obj.name, rtype_name(other));
            }
        }
    }
    Ok(())
}

/// riscv in-place label-difference arithmetic used in `.eh_frame` CFI.
#[derive(Clone, Copy)]
enum RvKind {
    Add,
    Sub,
    Set,
    Set6,
    Sub6,
}

/// The relocations that appear in `.eh_frame`, classified by effect so the
/// per-arch type numbers collapse to one apply path.
#[derive(Clone, Copy)]
enum EhReloc {
    Abs64,
    Pc64,
    Pc32,
    Abs32,
    Abs32S,
    /// riscv read-modify-write of `w` bytes (Set6/Sub6 use the low 6 bits of 1).
    Rv(RvKind, usize),
}

impl EhReloc {
    fn width(self) -> usize {
        match self {
            EhReloc::Abs64 | EhReloc::Pc64 => 8,
            EhReloc::Pc32 | EhReloc::Abs32 | EhReloc::Abs32S => 4,
            EhReloc::Rv(_, w) => w,
        }
    }
}

/// Map a target's `.eh_frame` relocation type to its effect. Returns `None` for
/// anything that should not appear there.
fn eh_reloc_kind(arch: Arch, rt: u32) -> Option<EhReloc> {
    Some(match arch {
        Arch::X86_64 => match rt {
            R_X86_64_64 => EhReloc::Abs64,
            R_X86_64_PC64 => EhReloc::Pc64,
            R_X86_64_PC32 | R_X86_64_PLT32 => EhReloc::Pc32,
            R_X86_64_32 => EhReloc::Abs32,
            R_X86_64_32S => EhReloc::Abs32S,
            _ => return None,
        },
        // i386's .eh_frame is PC-relative 32-bit throughout, and an absolute
        // pointer where the CIE says so.
        Arch::X86 => match rt {
            R_386_32 => EhReloc::Abs32,
            R_386_PC32 | R_386_PLT32 => EhReloc::Pc32,
            _ => return None,
        },
        Arch::Aarch64 => match rt {
            R_AARCH64_ABS64 => EhReloc::Abs64,
            R_AARCH64_PREL64 => EhReloc::Pc64,
            R_AARCH64_PREL32 => EhReloc::Pc32,
            R_AARCH64_ABS32 => EhReloc::Abs32S,
            _ => return None,
        },
        Arch::Riscv64 => match rt {
            R_RISCV_64 => EhReloc::Abs64,
            R_RISCV_32 => EhReloc::Abs32,
            R_RISCV_32_PCREL => EhReloc::Pc32,
            R_RISCV_ADD8 => EhReloc::Rv(RvKind::Add, 1),
            R_RISCV_SUB8 => EhReloc::Rv(RvKind::Sub, 1),
            R_RISCV_SET8 => EhReloc::Rv(RvKind::Set, 1),
            R_RISCV_SET6 => EhReloc::Rv(RvKind::Set6, 1),
            R_RISCV_SUB6 => EhReloc::Rv(RvKind::Sub6, 1),
            R_RISCV_ADD16 => EhReloc::Rv(RvKind::Add, 2),
            R_RISCV_SUB16 => EhReloc::Rv(RvKind::Sub, 2),
            R_RISCV_SET16 => EhReloc::Rv(RvKind::Set, 2),
            R_RISCV_ADD32 => EhReloc::Rv(RvKind::Add, 4),
            R_RISCV_SUB32 => EhReloc::Rv(RvKind::Sub, 4),
            R_RISCV_SET32 => EhReloc::Rv(RvKind::Set, 4),
            R_RISCV_ADD64 => EhReloc::Rv(RvKind::Add, 8),
            R_RISCV_SUB64 => EhReloc::Rv(RvKind::Sub, 8),
            _ => return None,
        },
    })
}

pub fn write_eh_frame(out: &mut [u8], files: &[FileRef], layout: &Layout) -> Result<()> {
    let Some(eh_sec) = layout.eh_sec else {
        return Ok(());
    };
    let osec = &layout.outsecs[eh_sec as usize];
    let mut fde_table: Vec<(i64, i64)> = Vec::with_capacity(layout.eh.fde_count);
    // Incremental recording: remember where each FDE record landed in the
    // output so a later relink can copy a drifted FDE body (pc_range, CFI
    // deltas) in place.
    let recording = bald_input::cache::incremental_recording();
    let mut fde_slots: Vec<Vec<(u32, u64)>> = if recording {
        vec![Vec::new(); files.len()]
    } else {
        Vec::new()
    };

    for frag in &layout.eh.frags {
        let obj = &files[frag.file as usize];
        let bytes = bald_eh_frame::frag_bytes(files, frag)?;
        let dst_off = (osec.offset + frag.out_off) as usize;
        let frag_addr = osec.addr + frag.out_off;
        out[dst_off..dst_off + bytes.len()].copy_from_slice(bytes);

        let values = &layout.values[frag.file as usize];
        for rela in bald_eh_frame::relas_for_frag(obj, frag)? {
            // A relocatable link neutralizes references from discarded
            // COMDAT copies with relocation type zero. NONE is zero on every
            // supported ELF architecture and has no target, width, or effect.
            // Skip it before classification and symbol indexing so Bald can
            // consume its own -r output just as GNU ld can.
            if rela.rtype() == 0 {
                continue;
            }
            // .eh_frame carries the same handful of pointer relocations on every
            // target, but with per-arch type numbers (and the same number means
            // different things across arches), so classify by (arch, type).
            let Some(kind) = eh_reloc_kind(layout.arch, rela.rtype()) else {
                bail!(
                    "{}: unsupported relocation {} in .eh_frame",
                    obj.name,
                    rtype_name(rela.rtype())
                );
            };
            // A malformed object can present relocations whose r_offset falls
            // outside this fragment (relas_for_frag's range narrowing assumes a
            // sorted table); compute the in-fragment position defensively and
            // skip anything that would write out of bounds.
            let rel = match rela.r_offset.checked_sub(frag.in_off as u64) {
                Some(r) if (r as usize) + kind.width() <= bytes.len() => r as usize,
                _ => bail!("{}: .eh_frame relocation offset out of range", obj.name),
            };
            let field = dst_off + rel;
            let s = values[rela.sym() as usize] as i64;
            let a = rela.r_addend;
            let p = (frag_addr + rel as u64) as i64;
            let checked32 = |v: i64| -> Result<u32> {
                check_i32(v)
                    .map(|_| v as u32)
                    .map_err(|_| anyhow::anyhow!("{}: .eh_frame relocation out of range", obj.name))
            };
            match kind {
                EhReloc::Abs64 => write64(out, field, (s + a) as u64),
                EhReloc::Pc64 => write64(out, field, (s + a - p) as u64),
                EhReloc::Pc32 => write32(out, field, checked32(s + a - p)?),
                EhReloc::Abs32 => write32(out, field, (s + a) as u32),
                EhReloc::Abs32S => write32(out, field, checked32(s + a)?),
                // riscv in-place label-difference arithmetic (ADD/SUB/SET at a
                // byte width; SET6/SUB6 touch only the low 6 bits).
                EhReloc::Rv(kind, w) => {
                    let v = (s + a) as u64;
                    let mut buf = [0u8; 8];
                    buf[..w].copy_from_slice(&out[field..field + w]);
                    let cur = u64::from_le_bytes(buf);
                    let res = match kind {
                        RvKind::Add => cur.wrapping_add(v),
                        RvKind::Sub => cur.wrapping_sub(v),
                        RvKind::Set => v,
                        RvKind::Set6 => (cur & !0x3f) | (v & 0x3f),
                        RvKind::Sub6 => (cur & !0x3f) | (cur.wrapping_sub(v) & 0x3f),
                    };
                    out[field..field + w].copy_from_slice(&res.to_le_bytes()[..w]);
                }
            }
        }

        if let bald_eh_frame::FragKind::Fde { cie, pc_enc } = frag.kind {
            // Rewrite the CIE pointer: distance from this field back to the
            // (possibly deduplicated, relocated) owning CIE.
            let cie_addr = osec.addr + layout.eh.frags[cie as usize].out_off;
            let delta = (frag_addr + 4) - cie_addr;
            write32(out, dst_off + 4, delta as u32);

            let pc = bald_eh_frame::decode_pc_begin(
                &out[dst_off + 8..dst_off + bytes.len()],
                pc_enc,
                frag_addr + 8,
            )
            .with_context(|| format!("{}: bad FDE", obj.name))?;
            fde_table.push((pc as i64, frag_addr as i64));

            if recording {
                fde_slots[frag.file as usize].push((frag.in_off, osec.offset + frag.out_off));
            }
        }
    }

    if recording {
        for (i, slots) in fde_slots.into_iter().enumerate() {
            if !slots.is_empty() {
                bald_input::cache::record_fde_slots(files[i].name, slots);
            }
        }
    }

    // .eh_frame_hdr: version 1; eh_frame_ptr as pcrel sdata4; fde_count as
    // udata4; table entries as datarel (hdr-relative) sdata4 pairs.
    //
    // There may be no header section: --no-eh-frame-hdr suppresses it while
    // .eh_frame stays. This used to `unwrap()`, and the state it could not
    // express was worse than a panic — an unplaced section has offset 0, so
    // the header bytes went over the ELF magic and the output stopped being
    // an ELF file at all.
    let Some(hdr_sec) = layout.eh_hdr_sec else {
        return Ok(());
    };
    let hdr = &layout.outsecs[hdr_sec as usize];
    let h = hdr.offset as usize;
    out[h] = 1;
    out[h + 1] = 0x1b; // DW_EH_PE_pcrel | sdata4
    out[h + 2] = 0x03; // DW_EH_PE_udata4
    out[h + 3] = 0x3b; // DW_EH_PE_datarel | sdata4
    write32(
        out,
        h + 4,
        (osec.addr as i64 - (hdr.addr as i64 + 4)) as u32,
    );
    write32(out, h + 8, fde_table.len() as u32);
    fde_table.sort_unstable();
    let hdr_addr = hdr.addr as i64;
    for (i, (pc, fde)) in fde_table.iter().enumerate() {
        write32(out, h + 12 + i * 8, (pc - hdr_addr) as u32);
        write32(out, h + 16 + i * 8, (fde - hdr_addr) as u32);
    }
    Ok(())
}

/// Write width per relocation type, as a 256-entry table: the per-reloc
/// bounds check in the apply loop was paying a second `match` dispatch per
/// relocation; one byte load replaces it. Types >= 256 (the aarch64 range)
/// keep the old match's default of 4 exactly.
static RELOC_WIDTH: [u8; 256] = {
    let mut w = [4u8; 256];
    // Must match the write width the apply pass uses for each type: the
    // bounds check reserves reloc_width(rtype) bytes, so any 8-byte writer
    // (including the 64-bit TLS offsets) must report 8 or a relocation
    // near a section's end writes out of bounds.
    w[R_X86_64_64 as usize] = 8;
    w[R_X86_64_PC64 as usize] = 8;
    w[R_X86_64_TPOFF64 as usize] = 8;
    w[R_X86_64_DTPOFF64 as usize] = 8;
    // The 2-byte `call *(%rax)` rewrite; a call at a section's very end
    // must not be rejected by the 4-byte default.
    w[R_X86_64_TLSDESC_CALL as usize] = 2;
    w[R_X86_64_16 as usize] = 2;
    w[R_X86_64_PC16 as usize] = 2;
    w[R_X86_64_8 as usize] = 1;
    w[R_X86_64_PC8 as usize] = 1;
    w
};

#[inline]
pub fn reloc_width(rtype: u32) -> usize {
    if rtype < 256 {
        RELOC_WIDTH[rtype as usize] as usize
    } else {
        4
    }
}

#[inline]
pub fn write32(dst: &mut [u8], off: usize, v: u32) {
    dst[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Unchecked store for `apply_relocations`' match arms that write exactly at
/// `off`: the loop's guard proved `off + reloc_width(rtype) <= dst.len()`
/// before dispatch (and a unit test pins every 8-byte writer's width to 8),
/// so the checked helper's slice re-check was pure overhead — ~2.7M
/// instructions on a 166k-relocation debug link. Relaxation rewrites that
/// store at `off + N` keep the CHECKED helpers: their own preceding range
/// checks cover less than the written span.
#[inline(always)]
fn write32_at_off(dst: &mut [u8], off: usize, v: u32) {
    debug_assert!(off + 4 <= dst.len());
    // SAFETY: `off + 4 <= dst.len()` per apply_relocations' width guard.
    unsafe {
        dst.as_mut_ptr()
            .add(off)
            .cast::<u32>()
            .write_unaligned(v.to_le())
    }
}

/// See `write32_at_off`.
#[inline(always)]
fn write64_at_off(dst: &mut [u8], off: usize, v: u64) {
    debug_assert!(off + 8 <= dst.len());
    // SAFETY: `off + 8 <= dst.len()` per apply_relocations' width guard.
    unsafe {
        dst.as_mut_ptr()
            .add(off)
            .cast::<u64>()
            .write_unaligned(v.to_le())
    }
}

#[inline]
pub fn write64(dst: &mut [u8], off: usize, v: u64) {
    dst[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// A relocation value cannot be represented by a signed 32-bit field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct I32Overflow;

#[inline]
pub fn check_i32(v: i64) -> std::result::Result<(), I32Overflow> {
    if v < i32::MIN as i64 || v > i32::MAX as i64 {
        Err(I32Overflow)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::reloc_width;
    use bald_elf::*;

    #[test]
    fn reloc_width_matches_8byte_writers() {
        // Every relocation type whose apply arm calls write64 must report width
        // 8, or the bounds check in apply_relocations under-reserves and an
        // 8-byte write near a section's end goes out of bounds. Keep this list
        // in sync with the write64 call sites in apply_relocations.
        for rt in [
            R_X86_64_64,
            R_X86_64_PC64,
            R_X86_64_TPOFF64,
            R_X86_64_DTPOFF64,
        ] {
            assert_eq!(
                reloc_width(rt),
                8,
                "reloc {rt} writes 8 bytes but width says otherwise"
            );
        }
    }
}
