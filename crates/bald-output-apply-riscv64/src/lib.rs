//! RISC-V relocation application, for both widths: RV32 differs only in the load an initial-exec rewrite uses (`lw` for `ld`), since its scan never lets a 64-bit field through.
//!
//! The distinctive riscv wrinkle is the split PC-relative addressing pair:
//! `auipc` carries an `R_RISCV_PCREL_HI20` against the real target, and the
//! following `addi`/load/store carries an `R_RISCV_PCREL_LO12_I/S` whose
//! *symbol is a local label at the auipc* — not the target. To resolve a LO12
//! we must find the HI20 at that label and reuse its computed value, so the
//! whole section is processed together: first index every high-part
//! relocation by the address it sits at, then apply each relocation.
//!
//! Relaxation decisions come from bald-layout-relax. Apply uses the same
//! deletion mapping to relocate the compacted instruction stream.
//!
//! Instructions are little-endian in big-endian RISC-V too; only the data
//! relocations' fields follow the target's byte order (`BE`).
use anyhow::{Result, bail};
use bald_binary_write::write_u32_le as write32;
use bald_elf_byteorder::{get16, get32, get64, put16, put32, put64};
use bald_elf_types::{
    R_RISCV_32, R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_ADD8, R_RISCV_ADD16, R_RISCV_ADD32,
    R_RISCV_ADD64, R_RISCV_ALIGN, R_RISCV_BRANCH, R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_GOT_HI20,
    R_RISCV_GOT32_PCREL, R_RISCV_HI20, R_RISCV_JAL, R_RISCV_LO12_I, R_RISCV_LO12_S, R_RISCV_NONE,
    R_RISCV_PCREL_HI20, R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S, R_RISCV_PLT32, R_RISCV_RELAX,
    R_RISCV_RVC_BRANCH, R_RISCV_RVC_JUMP, R_RISCV_SET_ULEB128, R_RISCV_SET6, R_RISCV_SET8,
    R_RISCV_SET16, R_RISCV_SET32, R_RISCV_SUB_ULEB128, R_RISCV_SUB6, R_RISCV_SUB8, R_RISCV_SUB16,
    R_RISCV_SUB32, R_RISCV_SUB64, R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20, R_RISCV_TPREL_ADD,
    R_RISCV_TPREL_HI20, R_RISCV_TPREL_LO12_I, R_RISCV_TPREL_LO12_S,
};
use bald_elf_types::{
    R_RISCV_TLS_DTPREL32, R_RISCV_TLS_DTPREL64, R_RISCV_TLSDESC_ADD_LO12, R_RISCV_TLSDESC_CALL,
    R_RISCV_TLSDESC_HI20, R_RISCV_TLSDESC_LOAD_LO12, SHF_ALLOC,
};
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{InputSymbolId, ObjectFile, SymbolId, SymbolValue};
use bald_output_apply_routing::tls;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_output_apply_util::read32;
use bald_output_apply_util::riscv::read_uleb128;
use bald_ragged_table::dense::DenseRange;
use bald_resolve_types::Resolution;
use bald_riscv_encoding::{
    fits_branch, is_pcrel_hi20, padding_alignment, patch_hi20 as set_hi20,
    patch_lo12_i as set_lo12_i, patch_lo12_s as set_lo12_s, set_branch, set_jal, set_rvc_branch,
    set_rvc_jump,
};
use rustc_hash::FxHashMap;
// Most function sections contain one PC-relative pair. Keep that index inline;
// larger sections allocate their complete index once, without repeated growth.
#[derive(Default)]
enum HighParts {
    #[default]
    Empty,
    One(u64, i64),
    Many(FxHashMap<u64, i64>),
    Dense(DenseRange<i64>),
}
impl HighParts {
    fn insert(
        &mut self,
        address: u64,
        value: i64,
        bounds: impl FnOnce() -> (u64, u64, usize, bool),
    ) {
        match self {
            Self::Empty => *self = Self::One(address, value),
            Self::One(key, previous) if *key == address => *previous = value,
            Self::One(key, previous) => {
                let (first, last, count, aligned) = bounds();
                let dense = aligned
                    .then(|| DenseRange::with_bounds(first / 2, last / 2, count.saturating_mul(8)))
                    .flatten();
                if let Some(mut index) = dense {
                    index.insert(*key / 2, *previous);
                    index.insert(address / 2, value);
                    *self = Self::Dense(index);
                } else {
                    let mut index = FxHashMap::with_capacity_and_hasher(count, Default::default());
                    index.insert(*key, *previous);
                    index.insert(address, value);
                    *self = Self::Many(index);
                }
            }
            Self::Dense(index) => {
                index.insert(address / 2, value);
            }
            Self::Many(index) => {
                index.insert(address, value);
            }
        }
    }
    fn get(&self, address: u64) -> Option<i64> {
        match self {
            Self::Empty => None,
            Self::One(key, value) => (*key == address).then_some(*value),
            Self::Many(index) => index.get(&address).copied(),
            Self::Dense(index) if address.is_multiple_of(2) => index.get(address / 2).copied(),
            Self::Dense(_) => None,
        }
    }
}
/// What a TLS descriptor sequence becomes, keyed by its auipc's address.
#[derive(Clone, Copy)]
enum TlsDescForm {
    /// Shared library: the descriptor stays; the PC-relative offset of its
    /// 16-byte GOT slot from the auipc.
    Descriptor(i64),
    /// Executable, imported or preemptible: initial-exec through the
    /// TP-offset GOT slot at this address.
    InitialExec(i64),
    /// Executable, local: the TP-relative offset itself.
    LocalExec(i64),
}
const NOP: u32 = 0x0000_0013;
/// c.lui's 6-bit high part; not in bald-elf-types.
const R_RISCV_RVC_LUI: u32 = 46;
// Keep recovery for unusual record order out of the relocation loop's
// register allocation. Ordinary ordered sequences use their existing cache.
#[cold]
#[inline(never)]
fn recover_tlsdesc_bases(
    obj: &ObjectFile<'_>,
    section: usize,
    values: &[SymbolValue],
    flags: &[u8],
    bases: &mut FxHashMap<u64, i64>,
    place: impl Fn(u64) -> i64,
) -> Result<()> {
    for rela in obj.relas_for(section)? {
        if rela.rtype() == R_RISCV_TLSDESC_ADD_LO12
            && let Some(label) = values
                .get(rela.sym() as usize)
                .and_then(|value| value.get(flags[rela.sym() as usize]))
        {
            bases.entry(label).or_insert_with(|| place(rela.r_offset));
        }
    }
    Ok(())
}
fn read16(b: &[u8], o: usize) -> u32 {
    u16::from_le_bytes([b[o], b[o + 1]]) as u32
}
fn write16(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 2].copy_from_slice(&(v as u16).to_le_bytes());
}
/// Bytes a relocation's field takes at its offset, for the bounds check.
/// A high part whose instruction relaxation deleted writes nothing; a call
/// whose `jalr` it deleted writes only the `jal` in the `auipc`'s place.
#[cold]
fn width(rtype: u32, deleted: bool, call_width: impl Fn() -> usize) -> usize {
    match rtype {
        R_RISCV_HI20 | R_RISCV_PCREL_HI20 | R_RISCV_TPREL_HI20 if deleted => 0,
        R_RISCV_ADD8 | R_RISCV_SUB8 | R_RISCV_SET6 | R_RISCV_SUB6 | R_RISCV_SET8 => 1,
        R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128 => 1, // the decoder checks the rest
        R_RISCV_RVC_BRANCH | R_RISCV_RVC_JUMP | R_RISCV_RVC_LUI => 2,
        R_RISCV_ADD16 | R_RISCV_SUB16 | R_RISCV_SET16 => 2,
        R_RISCV_CALL | R_RISCV_CALL_PLT => call_width(),
        R_RISCV_64 | R_RISCV_ADD64 | R_RISCV_SUB64 | R_RISCV_TLS_DTPREL64 => 8,
        _ => 4,
    }
}
/// Apply every relocation of one input section.
pub fn apply_section<'link, const BE: bool>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    input: &'link [u8],
    merged: impl Fn(usize, i64) -> Result<u64>,
) -> Result<()> {
    let shndx = job.section.section().index();
    let debug_tombstones = bald_output_debug_relocs::Tombstones::new(obj, layout, job);
    let relas = obj.relas_for(shndx)?;
    let values = &layout.values[job.section.file().index()];
    let tp = layout.tp_addr as i64;
    // With relaxation, `dst` holds the compacted image and a relocation's
    // input offset maps to a shifted output offset (identity when unrelaxed).
    // Resolve this section's deletions once and walk them with the relocation
    // stream. The remapper falls back to a search if an offset moves backward.
    let sec_dels = layout.deletions.section(job.section);
    // This section's deletion plan already validated its padding.
    let padding_checked = sec_dels.is_some();
    let mut remapper = sec_dels.map(|sd| sd.remapper());
    // Relaxation may have removed the high part of an address computation
    // and pointed what remains at `gp` or `tp`. Both questions — was this
    // instruction deleted, and does this one read from a new base register —
    // are answered from the same per-section record.
    let gp = layout.gp_addr.unwrap_or(0) as i64;
    let set_rs1 = |insn: u32, reg: u8| (insn & !(0x1f << 15)) | ((reg as u32) << 15);
    // RV64 checks each 32-bit field, as GNU ld and lld do (RV32 wraps).
    let rv64 = !layout.arch.is_32bit();
    // GNU ld's rewrite in a position-dependent image: an `auipc` whose
    // target `t` is out of its reach from `p`, but whose absolute address a
    // `lui` reaches (an undefined weak symbol's 0, from code linked above
    // 2 GiB), becomes that `lui`, and its low part adds to 0, not the PC.
    let pic = layout.shared || layout.pie;
    let lui_instead = |t: i64, p: i64| -> bool {
        rv64 && !pic
            && i32::try_from(t.wrapping_sub(p).wrapping_add(0x800)).is_err()
            && i32::try_from(t.wrapping_add(0x800)).is_ok()
    };
    let symbol_flags = &layout.symbol_flags[job.section.file().index()];
    let unallocated = obj.sections[shndx].sh_flags & SHF_ALLOC == 0;
    // An absolute reference's TLS base, after `sym_val` checked the index.
    let tls_base = |sym: u32| tls::tls_base(layout, unallocated, symbol_flags[sym as usize]) as i64;
    let sym_val = |idx: u32, addend: i64| -> Result<i64> {
        let i = idx as usize;
        if i >= obj.symbols.len() {
            bail!("{}: relocation references bad symbol index {i}", obj.name);
        }
        if symbol_flags[i] & bald_input_types::symbol_flags::DISCARDED != 0 {
            return Ok(
                (bald_output_apply_routing::discarded::value(job, obj, layout, i, 0, addend)?
                    as i64)
                    .wrapping_sub(addend),
            );
        }
        if addend != 0
            && symbol_flags
                .get(i)
                .is_some_and(|flags| flags & bald_input_types::symbol_flags::MERGE != 0)
        {
            // Map the original symbol plus addend to its merged fragment;
            // adding to the symbol's mapped first byte can cross fragments.
            return Ok((merged(i, addend)? as i64).wrapping_sub(addend));
        }
        let Some(value) = values[i].get(symbol_flags[i]) else {
            bail!(
                "{}: undefined symbol {}",
                obj.name,
                String::from_utf8_lossy(obj.sym_name(&obj.symbols[i]))
            );
        };
        // Match merge handling above: callers add A after this answer.
        // Section-symbol offsets into relaxed code must move with S+A.
        let mapped = if addend != 0 {
            bald_reloc::relaxed_addend(
                obj,
                layout.deletions,
                InputSymbolId::new(job.section.file(), SymbolId::from_u32(idx)),
                addend,
            )
        } else {
            0
        };
        Ok((value as i64).wrapping_add(mapped).wrapping_sub(addend))
    };
    // S + A, wrapping as GNU ld and lld compute it; range checks come after.
    let sa = |idx: u32, addend: i64| sym_val(idx, addend).map(|v| v.wrapping_add(addend));
    // A call target's effective address. In a shared library a call to a
    // preemptible export routes through that symbol's PLT entry so the loader
    // can bind (and interpose) it; everything else resolves straight to the
    // definition. Mirrors the aarch64 apply and the CALL_PLT scan decision.
    let call_target = |idx: u32, addend: i64| -> Result<i64> {
        if let Some(dynamic) = layout.dynamic.as_ref() {
            let i = idx as usize;
            if dynamic.shared && i >= obj.first_global {
                let gidx =
                    resolution.file_globals[job.section.file().index()][i - obj.first_global];
                if let Some(address) = dynamic.preemptible_plt(layout.outsecs, gidx) {
                    return Ok(address as i64);
                }
            }
        }
        let value = sym_val(idx, addend)?;
        // Undefined weak names keep S = 0 for address-taking references.
        // A dynamic executable may nevertheless have allocated a PLT entry
        // for a runtime provider; only its calls use that entry.
        if value == 0
            && let Some(dynamic) = layout.dynamic.as_ref().filter(|dynamic| !dynamic.shared)
            && let Some(index) = (idx as usize).checked_sub(obj.first_global)
            && let Some(&global) = resolution.file_globals[job.section.file().index()].get(index)
            && let Some(address) = dynamic.plt_addr(layout.outsecs, global)
        {
            return Ok(address as i64);
        }
        Ok(value)
    };
    let jump_target = |idx: u32, addend: i64| -> Result<i64> {
        if !layout.lld
            && (layout.pie || layout.shared)
            && let Some(i) = (idx as usize).checked_sub(obj.first_global)
        {
            let g = resolution.file_globals[job.section.file().index()][i];
            if layout.global_flags[g.index()] & bald_reloc_scan::GF_INTERPOSABLE != 0 {
                if let Some(address) = layout
                    .dynamic
                    .as_ref()
                    .and_then(|d| d.plt_addr(layout.outsecs, g))
                {
                    return Ok(address as i64);
                }
                bail!(
                    "{}: jump to preemptible symbol requires a PLT entry",
                    obj.name
                );
            }
        }
        call_target(idx, addend)
    };
    let relative_branch = |sym: u32, addend: i64, target: i64, place: i64| -> Result<i64> {
        let value = if layout.lld
            && target.wrapping_sub(addend) == 0
            && layout.undefined_weak(
                obj,
                resolution,
                InputSymbolId::new(job.section.file(), SymbolId::from_u32(sym)),
            )
            && call_target(sym, addend)? == 0
        {
            addend
        } else {
            target.wrapping_sub(place)
        };
        Ok(if rv64 { value } else { i64::from(value as i32) })
    };
    // The address of a symbol's GOT slot of a given kind (allocated in scan).
    let tpoff = |sym: u32, addend: i64| -> Result<i64> {
        let value = sa(sym, 0)?;
        let id = InputSymbolId::new(job.section.file(), SymbolId::from_u32(sym));
        Ok(layout
            .tls_symbol(obj, resolution, id, value)
            .wrapping_add(addend)
            .wrapping_sub(tp))
    };
    let slot_of = |sym: u32, kind: fn(GotTarget) -> GotEntry| -> Result<i64> {
        if symbol_flags
            .get(sym as usize)
            .is_some_and(|flags| flags & bald_input_types::symbol_flags::DISCARDED != 0)
        {
            bald_output_apply_routing::discarded::value(job, obj, layout, sym as usize, 0, 0)?;
        }
        let id = InputSymbolId::new(job.section.file(), SymbolId::from_u32(sym));
        let target = bald_reloc::got_target(obj, resolution, id)?;
        let entry = kind(target);
        if let Some(offset) = layout.got.get(&entry) {
            return Ok((layout.got_addr + offset) as i64);
        }
        if matches!(entry, GotEntry::Addr(_))
            && layout.pie
            && let Some(slot) =
                bald_output_apply_routing::ifunc_address_slot(obj, resolution, layout, id)?
        {
            return Ok(slot as i64);
        }
        Ok(layout.got_slot(obj, resolution, id, kind)? as i64)
    };
    // TLS descriptor sequences, indexed by the auipc like the other pairs.
    // The map stays unallocated for the sections that have none.
    let mut descriptors: FxHashMap<u64, TlsDescForm> = FxHashMap::default();
    // Where an initial-exec rewrite put its auipc, for the load that follows.
    let mut initial_exec_base: FxHashMap<u64, i64> = FxHashMap::default();
    for rela in relas
        .iter()
        .filter(|rela| rela.rtype() == R_RISCV_TLSDESC_HI20)
    {
        let mapped = sec_dels.map_or(rela.r_offset, |section| section.remap(rela.r_offset));
        let p = (job.addr + mapped) as i64;
        let target = InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym()));
        let form = if layout.shared {
            TlsDescForm::Descriptor(
                slot_of(rela.sym(), GotEntry::TlsDesc)?
                    .wrapping_add(rela.r_addend)
                    .wrapping_sub(p),
            )
        } else if layout.tls_loader_bound(obj, resolution, target) {
            TlsDescForm::InitialExec(slot_of(rela.sym(), GotEntry::TpOff)?)
        } else {
            TlsDescForm::LocalExec(tpoff(rela.sym(), rela.r_addend)?)
        };
        descriptors.insert(p as u64, form);
    }
    // First pass: index each high part by its original input offset. Deleted
    // instructions can collapse distinct labels onto one output address. The
    // GOT/TLS high parts address a GOT slot rather than the symbol itself.
    let mut hi = HighParts::default();
    for rela in relas {
        // Only high parts need an index entry. In particular, RELAX markers
        // must not advance a stateful remapper just to discard the result.
        if !is_pcrel_hi20(rela.rtype()) {
            continue;
        }
        let (mapped, deleted) = remapper.as_mut().map_or((rela.r_offset, false), |cursor| {
            cursor.remap_deleted(rela.r_offset)
        });
        let p = (job.addr + mapped) as i64;
        let v = match rela.rtype() {
            // A deleted `auipc` means the planner made this pair
            // gp-relative; the low part reads its value from here, so this
            // is where the base changes from the (gone) PC to gp.
            R_RISCV_PCREL_HI20 if deleted => sa(rela.sym(), rela.r_addend)?.wrapping_sub(gp),
            R_RISCV_PCREL_HI20 => {
                let ifunc = !layout.lld && layout.shared
                    && (rela.sym() as usize).checked_sub(obj.first_global)
                        .and_then(|i| resolution.file_globals[job.section.file().index()].get(i))
                        .is_some_and(|id| matches!(resolution.globals[id.index()].def,
                            bald_resolve_types::Definition::Section(origin)
                            if layout.files[origin.file.index()].symbols[origin.sym.index()].sym_type() == bald_elf_types::STT_GNU_IFUNC));
                let t = if ifunc {
                    call_target(rela.sym(), rela.r_addend)?.wrapping_add(rela.r_addend)
                } else {
                    sa(rela.sym(), rela.r_addend)?
                };
                t.wrapping_sub(if lui_instead(t, p) { 0 } else { p })
            }
            R_RISCV_GOT_HI20 => slot_of(rela.sym(), GotEntry::Addr)?
                .wrapping_add(if layout.lld { rela.r_addend } else { 0 })
                .wrapping_sub(p),
            R_RISCV_TLS_GOT_HI20 => slot_of(rela.sym(), GotEntry::TpOff)?
                .wrapping_add(if layout.lld { rela.r_addend } else { 0 })
                .wrapping_sub(p),
            R_RISCV_TLS_GD_HI20 => slot_of(rela.sym(), GotEntry::TlsIndex)?
                .wrapping_add(if layout.lld { rela.r_addend } else { 0 })
                .wrapping_sub(p),
            _ => continue,
        };
        hi.insert(rela.r_offset, v, || {
            // This scan runs only when the inline entry first spills; sparse
            // or odd input offsets keep the existing hash representation.
            let (mut first, mut last, mut count, mut aligned) = (u64::MAX, 0, 0usize, true);
            for high in relas.iter().filter(|rela| is_pcrel_hi20(rela.rtype())) {
                let address = high.r_offset;
                first = first.min(address);
                last = last.max(address);
                count += 1;
                aligned &= address.is_multiple_of(2);
            }
            (first, last, count, aligned)
        });
    }
    let mut uleb_set = (usize::MAX, 0);
    for rela in relas {
        let rtype = rela.rtype();
        if matches!(rtype, R_RISCV_NONE | R_RISCV_RELAX | R_RISCV_TPREL_ADD) {
            continue;
        }
        // Relaxation chose how much of this padding to keep on the unrelaxed
        // layout; that holds only while the section keeps its address modulo
        // the alignment asked for. Refuse rather than misalign.
        if rtype == R_RISCV_ALIGN {
            if layout.deletions.is_empty() {
                continue;
            }
            let n = rela.r_addend as u64;
            let align = if padding_checked {
                (n + 1).next_power_of_two()
            } else {
                padding_alignment(rela.r_addend, rela.r_offset, input.len() as u64).ok_or_else(
                    || {
                        anyhow::anyhow!(
                            "{}: R_RISCV_ALIGN at {:#x} has invalid padding",
                            obj.name,
                            { rela.r_offset }
                        )
                    },
                )?
            };
            let end = sec_dels.map_or(rela.r_offset + n, |d| d.remap(rela.r_offset + n));
            if (job.addr + end) & (align - 1) != 0 {
                bail!(
                    "{}: R_RISCV_ALIGN at {:#x} does not align after relaxation: its \
                     section is less aligned than the padding asks",
                    obj.name,
                    { rela.r_offset }
                );
            }
            // The input's NOP run may mix `c.nop` and `nop`, so the prefix
            // relaxation kept can end inside an instruction. Write fresh
            // ones, as lld and mold do.
            if let Some(d) = sec_dels {
                let (start, end) = (d.remap(rela.r_offset) as usize, end as usize);
                if end - start < n as usize {
                    let mut at = start;
                    while at + 4 <= end {
                        write32(dst, at, NOP);
                        at += 4;
                    }
                    if at + 2 == end {
                        write16(dst, at, 0x0001); // c.nop
                    }
                }
            }
            continue;
        }
        let (mapped, deleted, rebased) = remapper
            .as_mut()
            .map_or((rela.r_offset, false, None), |cursor| {
                cursor.relocation(rela.r_offset)
            });
        let off = mapped as usize;
        // Every field is at most 8 bytes: only near the end does its width
        // matter.
        if dst.len() < off.saturating_add(8)
            && off
                .checked_add(width(rtype, deleted, || {
                    if sec_dels.is_some_and(|sd| sd.deleted_at(rela.r_offset + 2)) {
                        2
                    } else if sec_dels.is_some_and(|sd| sd.deleted_at(rela.r_offset + 4)) {
                        4
                    } else {
                        8
                    }
                }))
                .is_none_or(|end| end > dst.len())
        {
            bail!(
                "{}: relocation offset {:#x} is outside its {}-byte section",
                obj.name,
                { rela.r_offset },
                dst.len()
            );
        }
        if let Some(debug) = &debug_tombstones
            && let Some(value) = debug.value(obj, layout, resolution, job, rela.sym() as usize)
            && debug.write(rtype, dst, off, value)?
        {
            continue;
        }
        let p = (job.addr + mapped) as i64;
        let err = |what: &str| {
            anyhow::anyhow!(
                "{}: riscv relocation {} against `{}` {}",
                obj.name,
                rtype,
                obj.sym_display_name(SymbolId::from_u32(rela.sym()).index()),
                what
            )
        };
        // Low parts read the value from the paired high relocation (looked up
        // by the label symbol's original offset); everything else uses S + A.
        // A %hi part: lui/auipc add a sign-extended 32-bit value, which the
        // low part's own sign extension rounds by 0x800.
        let hi20 = |v: i64| -> Result<i64> {
            if rv64 && i32::try_from(v.wrapping_add(0x800)).is_err() {
                return Err(err(&format!(
                    "is out of range: {v:#x} does not fit a 32-bit %hi/%lo pair"
                )));
            }
            Ok(v)
        };
        let lo_value = || -> Result<i64> {
            let label = obj
                .symbols
                .get(rela.sym() as usize)
                .filter(|_| {
                    obj.sym_real_section(rela.sym() as usize)
                        .is_some_and(|section| section.index() == shndx)
                })
                .ok_or_else(|| err("has no matching PCREL_HI20 in this section"))?;
            hi.get(
                label
                    .st_value
                    .wrapping_add(if layout.lld { rela.r_addend as u64 } else { 0 }),
            )
            .map(|value| value.wrapping_add(rela.r_addend))
            .ok_or_else(|| err("has no matching PCREL_HI20"))
        };
        match rtype {
            R_RISCV_32 => {
                let v = sa(rela.sym(), rela.r_addend)?.wrapping_sub(tls_base(rela.sym()));
                put32::<BE>(&mut dst[off..], v as u32);
            }
            R_RISCV_64 => {
                let v = sa(rela.sym(), rela.r_addend)?.wrapping_sub(tls_base(rela.sym()));
                put64::<BE>(&mut dst[off..], v as u64);
            }
            // DTPREL uses the module's DTV bias; retain discarded tombstones.
            R_RISCV_TLS_DTPREL32 | R_RISCV_TLS_DTPREL64 => {
                let base = layout.tls_vaddr as i64 + 0x800;
                let value = sa(rela.sym(), rela.r_addend)?;
                let dtp = tls::dtp_base(layout, symbol_flags[rela.sym() as usize], base, 0);
                let v = value.wrapping_sub(dtp);
                if rtype == R_RISCV_TLS_DTPREL64 {
                    put64::<BE>(&mut dst[off..], v as u64);
                } else {
                    put32::<BE>(&mut dst[off..], v as u32);
                }
            }
            R_RISCV_32_PCREL | R_RISCV_PLT32 | R_RISCV_GOT32_PCREL => {
                let s = match rtype {
                    R_RISCV_PLT32 => call_target(rela.sym(), rela.r_addend)?,
                    R_RISCV_GOT32_PCREL => slot_of(rela.sym(), GotEntry::Addr)?,
                    _ => sym_val(rela.sym(), rela.r_addend)?,
                };
                let v = s.wrapping_add(rela.r_addend).wrapping_sub(p);
                if rv64 && i32::try_from(v).is_err() {
                    return Err(err(&format!(
                        "is out of range: {v:#x} does not fit a signed 32-bit offset"
                    )));
                }
                put32::<BE>(&mut dst[off..], v as u32);
            }
            // Absolute address split into lui/auipc (%hi) + addi/load/store
            // (%lo) — the medlow code model, for images that live low.
            // A `lui` the planner deleted is not here to write to: `off`
            // now names the instruction that moved up into its place.
            R_RISCV_HI20 if deleted => {}
            R_RISCV_HI20 => {
                let insn = set_hi20(read32(dst, off), hi20(sa(rela.sym(), rela.r_addend)?)?);
                write32(dst, off, insn);
            }
            // Low parts. A rebased one lost the high part that set up its
            // base register and now reads gp (or, for TPREL, tp) directly.
            // The planner decided that; its pair may be nowhere near it.
            R_RISCV_LO12_I | R_RISCV_LO12_S | R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S
            | R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S => {
                let (v, base) = match rtype {
                    R_RISCV_LO12_I | R_RISCV_LO12_S => {
                        let v = sa(rela.sym(), rela.r_addend)?;
                        (v.wrapping_sub(rebased.map_or(0, |_| gp)), "gp")
                    }
                    // A rebased pair's value was measured from gp already.
                    R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S => (lo_value()?, "gp"),
                    _ => (tpoff(rela.sym(), rela.r_addend)?, "tp"),
                };
                let mut insn = read32(dst, off);
                if let Some(reg) = rebased {
                    if !(-2048..2048).contains(&v) {
                        return Err(err(&format!("is out of {base} range after relaxation")));
                    }
                    insn = set_rs1(insn, reg);
                }
                let insn = if matches!(
                    rtype,
                    R_RISCV_LO12_I | R_RISCV_PCREL_LO12_I | R_RISCV_TPREL_LO12_I
                ) {
                    set_lo12_i(insn, v)
                } else {
                    set_lo12_s(insn, v)
                };
                write32(dst, off, insn);
            }
            // PC-relative pair (medany): auipc %pcrel_hi, then the low part
            // recovered from that same auipc's value.
            R_RISCV_PCREL_HI20 if deleted => {}
            R_RISCV_PCREL_HI20 => {
                let t = sa(rela.sym(), rela.r_addend)?;
                let insn = if lui_instead(t, p) {
                    // auipc rd -> lui rd
                    set_hi20((read32(dst, off) & !0x7f) | 0x37, t)
                } else {
                    set_hi20(read32(dst, off), hi20(t.wrapping_sub(p))?)
                };
                write32(dst, off, insn);
            }
            // auipc to a GOT slot: the address's, or for TLS initial-exec and
            // general-dynamic the TP offset's or tls_index's. The paired
            // PCREL_LO12 recovers this value from `hi` like any other.
            R_RISCV_GOT_HI20 | R_RISCV_TLS_GOT_HI20 | R_RISCV_TLS_GD_HI20 => {
                let kind = match rtype {
                    R_RISCV_GOT_HI20 => GotEntry::Addr,
                    R_RISCV_TLS_GOT_HI20 => GotEntry::TpOff,
                    _ => GotEntry::TlsIndex,
                };
                let v = slot_of(rela.sym(), kind)?
                    .wrapping_add(if layout.lld { rela.r_addend } else { 0 })
                    .wrapping_sub(p);
                let insn = set_hi20(read32(dst, off), hi20(v)?);
                write32(dst, off, insn);
            }
            // Calls: an auipc + jalr pair carrying one relocation. In a static
            // link CALL_PLT resolves straight to the target. When relaxation
            // removed the jalr (a deletion begins right after the auipc), the
            // pair collapsed to a single `jal rd, target` — rd taken from the
            // original jalr, target within ±1 MB by construction.
            R_RISCV_CALL | R_RISCV_CALL_PLT => {
                let v = relative_branch(
                    rela.sym(),
                    rela.r_addend,
                    call_target(rela.sym(), rela.r_addend)?.wrapping_add(rela.r_addend),
                    p,
                )?;
                if sec_dels.is_some_and(|sd| sd.deleted_at(rela.r_offset + 2)) {
                    if !fits_branch(v, 11) {
                        return Err(err("relaxed c.j target is out of range"));
                    }
                    write16(dst, off, set_rvc_jump(0xa001, v));
                } else if sec_dels.is_some_and(|sd| sd.deleted_at(rela.r_offset + 4)) {
                    // The planner measured this target on the unrelaxed
                    // layout, with the margin it can drift by held back;
                    // should it still be out of reach, refuse rather than
                    // write a jal to somewhere else.
                    if !(-(1 << 20)..(1 << 20)).contains(&v) {
                        return Err(err(
                            "was relaxed to a jal that cannot reach its target in the final \
                             layout (link with --no-relax)",
                        ));
                    }
                    let rd = (read32(input, rela.r_offset as usize + 4) >> 7) & 0x1f;
                    write32(dst, off, set_jal(0x6f | (rd << 7), v)); // jal rd, target
                } else if !pic
                    && v.wrapping_add(p) == 0
                    && i32::try_from(v.wrapping_add(0x800)).is_err()
                    && layout.undefined_weak(
                        obj,
                        resolution,
                        InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym())),
                    )
                {
                    // A call to an undefined weak function out of the
                    // auipc's reach: GNU ld's `jalr rd, 0(zero)`, which
                    // reaches 0 from anywhere.
                    write32(dst, off, set_hi20(read32(dst, off), 0));
                    let jalr = set_lo12_i(read32(dst, off + 4), 0);
                    write32(dst, off + 4, set_rs1(jalr, 0));
                } else {
                    let v = hi20(v)?;
                    write32(dst, off, set_hi20(read32(dst, off), v));
                    write32(dst, off + 4, set_lo12_i(read32(dst, off + 4), v));
                }
            }
            R_RISCV_BRANCH => {
                let v = relative_branch(
                    rela.sym(),
                    rela.r_addend,
                    if !layout.lld {
                        sym_val(rela.sym(), rela.r_addend)?
                    } else {
                        call_target(rela.sym(), rela.r_addend)?
                    }
                    .wrapping_add(rela.r_addend),
                    p,
                )?;
                if !fits_branch(v, 12) {
                    return Err(err("branch out of ±4KB range or not 2-byte aligned"));
                }
                write32(dst, off, set_branch(read32(dst, off), v));
            }
            R_RISCV_JAL => {
                let v = relative_branch(
                    rela.sym(),
                    rela.r_addend,
                    jump_target(rela.sym(), rela.r_addend)?.wrapping_add(rela.r_addend),
                    p,
                )?;
                if !fits_branch(v, 20) {
                    return Err(err("jump out of ±1MB range or not 2-byte aligned"));
                }
                write32(dst, off, set_jal(read32(dst, off), v));
            }
            R_RISCV_RVC_BRANCH => {
                let v = relative_branch(
                    rela.sym(),
                    rela.r_addend,
                    if !layout.lld {
                        sym_val(rela.sym(), rela.r_addend)?
                    } else {
                        call_target(rela.sym(), rela.r_addend)?
                    }
                    .wrapping_add(rela.r_addend),
                    p,
                )?;
                if !fits_branch(v, 8) {
                    return Err(err("compressed branch out of range or not 2-byte aligned"));
                }
                write16(dst, off, set_rvc_branch(read16(dst, off), v));
            }
            R_RISCV_RVC_JUMP => {
                let v = relative_branch(
                    rela.sym(),
                    rela.r_addend,
                    jump_target(rela.sym(), rela.r_addend)?.wrapping_add(rela.r_addend),
                    p,
                )?;
                if !fits_branch(v, 11) {
                    return Err(err("compressed jump out of range or not 2-byte aligned"));
                }
                write16(dst, off, set_rvc_jump(read16(dst, off), v));
            }
            // As GNU ld and lld: `c.lui rd, 0` is reserved, so a zero high
            // part becomes `c.li rd, 0`.
            R_RISCV_RVC_LUI => {
                let v = sa(rela.sym(), rela.r_addend)?.wrapping_add(0x800);
                let v = if rv64 { v } else { i64::from(v as i32) };
                if !(-32..32).contains(&(v >> 12)) {
                    return Err(err("is out of range for c.lui"));
                }
                let (insn, v) = (read16(dst, off), v as u32);
                let insn = if v >> 12 == 0 {
                    (insn & 0x0f83) | 0x4000
                } else {
                    (insn & 0xef83) | (((v >> 17) & 1) << 12) | (((v >> 12) & 0x1f) << 2)
                };
                write16(dst, off, insn);
            }
            // In-place arithmetic (debug frames, exception tables, label diffs).
            R_RISCV_ADD8 | R_RISCV_SUB8 | R_RISCV_SET6 | R_RISCV_SUB6 | R_RISCV_SET8 => {
                let v = sa(rela.sym(), rela.r_addend)? as i8;
                let cur = dst[off] as i8;
                dst[off] = match rtype {
                    R_RISCV_ADD8 => cur.wrapping_add(v) as u8,
                    R_RISCV_SUB8 => cur.wrapping_sub(v) as u8,
                    R_RISCV_SET8 => v as u8,
                    R_RISCV_SET6 => ((cur as u8) & 0xc0) | (v as u8 & 0x3f),
                    _ => ((cur as u8) & 0xc0) | ((cur as u8).wrapping_sub(v as u8) & 0x3f),
                };
            }
            R_RISCV_ADD16 | R_RISCV_SUB16 | R_RISCV_SET16 => {
                let v = sa(rela.sym(), rela.r_addend)? as u16;
                let cur = get16::<BE>(&dst[off..]);
                let out = match rtype {
                    R_RISCV_ADD16 => cur.wrapping_add(v),
                    R_RISCV_SUB16 => cur.wrapping_sub(v),
                    _ => v,
                };
                put16::<BE>(&mut dst[off..], out);
            }
            R_RISCV_ADD32 | R_RISCV_SUB32 | R_RISCV_SET32 => {
                let v = sa(rela.sym(), rela.r_addend)?;
                // LLD 23 checks SET32 as a signed field; GNU ld truncates.
                if rtype == R_RISCV_SET32 && layout.lld && i32::try_from(v).is_err() {
                    return Err(err(&format!("is out of range: {v:#x} is not in i32")));
                }
                let v = v as u32;
                let cur = get32::<BE>(&dst[off..]);
                let out = match rtype {
                    R_RISCV_ADD32 => cur.wrapping_add(v),
                    R_RISCV_SUB32 => cur.wrapping_sub(v),
                    _ => v,
                };
                put32::<BE>(&mut dst[off..], out);
            }
            R_RISCV_ADD64 | R_RISCV_SUB64 => {
                let v = sa(rela.sym(), rela.r_addend)? as u64;
                let cur = get64::<BE>(&dst[off..]);
                let out = if rtype == R_RISCV_ADD64 {
                    cur.wrapping_add(v)
                } else {
                    cur.wrapping_sub(v)
                };
                put64::<BE>(&mut dst[off..], out);
            }
            // ULEB128 label differences (`.gcc_except_table`): SET seeds S+A, a
            // later SUB subtracts, re-encoded in the assembler's bytes; a pair's
            // difference they cannot hold, or a negative one, is refused (GNU ld).
            R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128 => {
                if !layout.lld
                    && symbol_flags
                        .get(rela.sym() as usize)
                        .is_some_and(|f| f & bald_input_types::symbol_flags::DISCARDED != 0)
                {
                    continue;
                }
                let (cur, len) = read_uleb128(dst, off)?;
                let v = if unallocated && rela.sym() == 0 {
                    0
                } else {
                    sa(rela.sym(), rela.r_addend)? as u64
                };
                let out = if rtype == R_RISCV_SET_ULEB128 {
                    uleb_set = (off, v);
                    v
                } else {
                    (if uleb_set.0 == off { uleb_set.1 } else { cur }).wrapping_sub(v)
                };
                if !bald_binary_write::write_uleb128_fixed(&mut dst[off..off + len], out)
                    && rtype == R_RISCV_SUB_ULEB128
                {
                    return Err(err(&format!(
                        "is out of range: {out:#x} exceeds {len} bytes"
                    )));
                }
            }
            // TLS local-exec: TP-relative offset split like an absolute
            // address — unless relaxation removed the `lui`/`add` pair that
            // preceded this access, in which case the access names `tp`
            // itself and the offset is the whole address.
            R_RISCV_TPREL_HI20 => {
                // A relaxed sequence's `lui` is gone, and `off` names the live
                // instruction that moved up into its place: leave it be.
                if !layout.deletions.deleted_at(job.section, rela.r_offset) {
                    let v = hi20(tpoff(rela.sym(), rela.r_addend)?)?;
                    let insn = set_hi20(read32(dst, off), v);
                    write32(dst, off, insn);
                }
            }
            // TLS descriptors: kept in a shared library; in an executable
            // the auipc and load become NOPs and the addi/jalr pair loads
            // the TP offset (initial-exec) or builds it (local-exec), leaving
            // it in a0 for the `add a0, a0, tp` the compiler emitted after.
            R_RISCV_TLSDESC_HI20
            | R_RISCV_TLSDESC_LOAD_LO12
            | R_RISCV_TLSDESC_ADD_LO12
            | R_RISCV_TLSDESC_CALL => {
                let label = if rtype == R_RISCV_TLSDESC_HI20 {
                    p as u64
                } else {
                    sym_val(rela.sym(), 0)? as u64
                };
                let form = *descriptors
                    .get(&label)
                    .ok_or_else(|| err("has no matching TLSDESC_HI20"))?;
                let insn = read32(dst, off);
                let out = match (form, rtype) {
                    (TlsDescForm::Descriptor(v), R_RISCV_TLSDESC_HI20) => set_hi20(insn, hi20(v)?),
                    (
                        TlsDescForm::Descriptor(v),
                        R_RISCV_TLSDESC_LOAD_LO12 | R_RISCV_TLSDESC_ADD_LO12,
                    ) => set_lo12_i(insn, v),
                    (TlsDescForm::Descriptor(_), _) => insn,
                    (_, R_RISCV_TLSDESC_HI20 | R_RISCV_TLSDESC_LOAD_LO12) => NOP,
                    (TlsDescForm::InitialExec(slot), R_RISCV_TLSDESC_ADD_LO12) => {
                        initial_exec_base.insert(label, p);
                        set_hi20(0x0000_0517, hi20(slot.wrapping_sub(p))?) // auipc a0, %hi
                    }
                    (TlsDescForm::InitialExec(slot), _) => {
                        // ELF does not order relocation records. If the call
                        // precedes its ADD record, recover the actual ADD site;
                        // instruction scheduling may put it far before the call.
                        let base = if let Some(&base) = initial_exec_base.get(&label) {
                            base
                        } else {
                            recover_tlsdesc_bases(
                                obj,
                                shndx,
                                values,
                                symbol_flags,
                                &mut initial_exec_base,
                                |add| (job.addr + sec_dels.map_or(add, |d| d.remap(add))) as i64,
                            )?;
                            *initial_exec_base
                                .get(&label)
                                .ok_or_else(|| err("has no matching TLSDESC_ADD_LO12"))?
                        };
                        // ld a0, %lo(a0) — lw on RV32
                        let load = if layout.arch.is_32bit() {
                            0x0005_2503
                        } else {
                            0x0005_3503
                        };
                        set_lo12_i(load, slot.wrapping_sub(base))
                    }
                    (TlsDescForm::LocalExec(v), R_RISCV_TLSDESC_ADD_LO12) => {
                        let v = hi20(v)?;
                        if (-2048..2048).contains(&v) {
                            NOP
                        } else {
                            set_hi20(0x0000_0537, v) // lui a0, %hi
                        }
                    }
                    (TlsDescForm::LocalExec(v), _) => {
                        if (-2048..2048).contains(&v) {
                            set_lo12_i(0x0000_0513, v) // addi a0, zero, %lo
                        } else {
                            set_lo12_i(0x0005_0513, v) // addi a0, a0, %lo
                        }
                    }
                };
                write32(dst, off, out);
            }
            other => {
                return Err(bald_error::unsupported(
                    err(&format!("is unsupported (type {other})")).to_string(),
                ));
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod high_part_tests {
    use super::*;
    #[test]
    fn dense_and_sparse_highs_preserve_full_keys_and_last_values() {
        for keys in [
            [0, 4, 8],
            [1, 5, 9],
            [0, 4, 1 << 40],
            [u64::MAX - 9, u64::MAX - 5, u64::MAX - 1],
        ] {
            for rotation in 0..3 {
                let mut keys = keys;
                keys.rotate_left(rotation);
                let mut index = HighParts::default();
                let mut expected = FxHashMap::default();
                for (key, value) in keys.into_iter().zip([i64::MIN, 0, i64::MAX]) {
                    index.insert(key, value, || {
                        (
                            *keys.iter().min().unwrap(),
                            *keys.iter().max().unwrap(),
                            keys.len(),
                            keys.iter().all(|key| key.is_multiple_of(2)),
                        )
                    });
                    expected.insert(key, value);
                }
                index.insert(keys[0], 17, || panic!("reuse existing index"));
                expected.insert(keys[0], 17);
                for key in keys.into_iter().flat_map(|key| [key, key ^ 1]) {
                    assert_eq!(index.get(key), expected.get(&key).copied());
                }
                assert_eq!(
                    matches!(index, HighParts::Dense(_)),
                    keys.iter().all(|key| key.is_multiple_of(2))
                        && keys.iter().max().unwrap() - keys.iter().min().unwrap() < 100
                );
            }
        }
    }
    #[test]
    fn high_parts_preserve_overwrites_before_and_after_spilling() {
        let mut index = HighParts::default();
        assert_eq!(index.get(0), None);
        index.insert(0, 10, || panic!("one high needs no allocation"));
        index.insert(0, 20, || panic!("overwrite needs no allocation"));
        assert_eq!(index.get(0), Some(20));
        assert_eq!(index.get(4), None);
        index.insert(4, -30, || (0, 8, 3, true));
        index.insert(0, 40, || panic!("existing map must be reused"));
        index.insert(8, 50, || panic!("existing map must be reused"));
        assert_eq!(index.get(0), Some(40));
        assert_eq!(index.get(4), Some(-30));
        assert_eq!(index.get(8), Some(50));
        assert_eq!(index.get(12), None);
    }
}
