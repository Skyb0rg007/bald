//! LoongArch relocation application.
//!
//! A section is processed as one relocation stream, in offset order, because
//! relaxation rewrites instruction *pairs*: when the planner deleted the
//! first instruction of a `pcalau12i` pair, the relocation at that offset
//! now describes a `pcaddi` written over the instruction that moved into its
//! place, and the pair's low-part relocation is consumed with it. The
//! planner (bald-layout-relax-loongarch64) decides; this reads the decision
//! back from the deletions — "was a deletion placed exactly here" — the same
//! way mold reads its `r_deltas`.

use anyhow::{Result, bail};
use bald_binary_write::write_u32_le as write32;
use bald_elf_abi::Rela;
use bald_elf_loongarch::{
    ADDI_D, B, BL, PCADDI, R_LARCH_32, R_LARCH_32_PCREL, R_LARCH_64, R_LARCH_64_PCREL,
    R_LARCH_ABS_HI20, R_LARCH_ABS_LO12, R_LARCH_ABS64_HI12, R_LARCH_ABS64_LO20,
    R_LARCH_ADD_ULEB128, R_LARCH_ADD6, R_LARCH_ADD8, R_LARCH_ADD16, R_LARCH_ADD32, R_LARCH_ADD64,
    R_LARCH_ALIGN, R_LARCH_B16, R_LARCH_B21, R_LARCH_B26, R_LARCH_CALL36, R_LARCH_GOT_HI20,
    R_LARCH_GOT_LO12, R_LARCH_GOT_PC_HI20, R_LARCH_GOT_PC_LO12, R_LARCH_GOT_PCADD_HI20,
    R_LARCH_GOT64_HI12, R_LARCH_GOT64_LO20, R_LARCH_GOT64_PC_HI12, R_LARCH_GOT64_PC_LO20,
    R_LARCH_MARK_LA, R_LARCH_MARK_PCREL, R_LARCH_NONE, R_LARCH_PCADD_HI20, R_LARCH_PCADD_LO12,
    R_LARCH_PCALA_HI20, R_LARCH_PCALA_LO12, R_LARCH_PCALA64_HI12, R_LARCH_PCALA64_LO20,
    R_LARCH_PCREL20_S2, R_LARCH_RELAX, R_LARCH_SUB_ULEB128, R_LARCH_SUB6, R_LARCH_SUB8,
    R_LARCH_SUB16, R_LARCH_SUB32, R_LARCH_SUB64, R_LARCH_TLS_DESC_CALL, R_LARCH_TLS_DESC_LD,
    R_LARCH_TLS_DESC_PC_HI20, R_LARCH_TLS_DESC_PC_LO12, R_LARCH_TLS_DESC_PCREL20_S2,
    R_LARCH_TLS_DESC64_PC_HI12, R_LARCH_TLS_DESC64_PC_LO20, R_LARCH_TLS_DTPREL32,
    R_LARCH_TLS_DTPREL64, R_LARCH_TLS_GD_HI20, R_LARCH_TLS_GD_PC_HI20, R_LARCH_TLS_GD_PCADD_HI20,
    R_LARCH_TLS_GD_PCADD_LO12, R_LARCH_TLS_GD_PCREL20_S2, R_LARCH_TLS_IE_HI20, R_LARCH_TLS_IE_LO12,
    R_LARCH_TLS_IE_PC_HI20, R_LARCH_TLS_IE_PC_LO12, R_LARCH_TLS_IE_PCADD_HI20,
    R_LARCH_TLS_IE64_HI12, R_LARCH_TLS_IE64_LO20, R_LARCH_TLS_IE64_PC_HI12,
    R_LARCH_TLS_IE64_PC_LO20, R_LARCH_TLS_LD_HI20, R_LARCH_TLS_LD_PC_HI20,
    R_LARCH_TLS_LD_PCADD_HI20, R_LARCH_TLS_LD_PCREL20_S2, R_LARCH_TLS_LE_ADD_R,
    R_LARCH_TLS_LE_HI20, R_LARCH_TLS_LE_HI20_R, R_LARCH_TLS_LE_LO12, R_LARCH_TLS_LE_LO12_R,
    R_LARCH_TLS_LE64_HI12, R_LARCH_TLS_LE64_LO20, d5k16, d10k16, hi20, higher20, highest12,
    is_jirl, j20, k12, k16, rd, rtype_name, with_rj,
};
use bald_elf_types::{STT_GNU_IFUNC, STT_SECTION, STT_TLS};
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{GlobalId, InputSymbolId, ObjectFile, SymbolId};

use bald_output_apply_routing::tls;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_output_apply_util::read32;
use bald_reloc_records::Relocations;
use bald_reloc_scan_loongarch64::{REBASE_GOT_TO_ADDI, TlsDescForm, tlsdesc_form};
use bald_resolve_types::{Definition, Resolution};

#[inline(always)]
fn patch32(b: &mut [u8], o: usize, f: impl FnOnce(u32) -> u32) {
    let field = &mut b[o..o + 4];
    let v = f(u32::from_le_bytes(field.try_into().unwrap()));
    field.copy_from_slice(&v.to_le_bytes());
}

struct Calls<'a, 'layout, 'link> {
    first_global: usize,
    globals: &'a [GlobalId],
    resolution: &'a Resolution<'link>,
    layout: &'a RelocationLayout<'layout, 'link>,
    /// The low word is the symbol index; the sign bit marks a weak call
    /// with no definition or PLT destination.
    cached: (u64, Option<u64>),
}

impl Calls<'_, '_, '_> {
    #[inline(always)]
    fn address(&mut self, sym: usize, value: u64, addend: i64) -> u64 {
        if sym < self.first_global {
            return value;
        }
        if self.cached.0.wrapping_shl(1) != (sym as u64).wrapping_shl(1) {
            self.cached = (sym as u64, None);
            if let Some(dynamic) = self.layout.dynamic.as_ref() {
                let g = self.globals[sym - self.first_global];
                self.cached.1 = if dynamic.shared {
                    dynamic.preemptible_plt(self.layout.outsecs, g)
                } else if self.resolution.globals[g.index()].is_unbound_weak() {
                    dynamic.plt_addr(self.layout.outsecs, g)
                } else {
                    None
                };
            }
            if value.wrapping_sub_signed(addend) == 0
                && self.cached.1.is_none()
                && self.resolution.globals[self.globals[sym - self.first_global].index()]
                    .is_unbound_weak()
            {
                self.cached.0 |= 1 << 63;
            }
        }
        self.cached
            .1
            .map_or(value, |plt| plt.wrapping_add_signed(addend))
    }

    /// GNU ld measures a shared library's label difference naming its
    /// preemptible IFUNC to the IFUNC's PLT entry, which the scan made.
    #[cold]
    #[inline(never)]
    fn ifunc_plt(&mut self, sym: usize, sa: u64, a: i64) -> u64 {
        let g = self.globals[sym - self.first_global];
        if matches!(self.resolution.globals[g.index()].def, Definition::Section(r)
            if self.layout.files[r.file.index()].symbols[r.sym.index()].sym_type() == STT_GNU_IFUNC)
        {
            self.address(sym, sa, a)
        } else {
            sa
        }
    }

    #[inline(always)]
    fn undefined_weak(&self, sym: usize) -> bool {
        sym >= self.first_global && (self.cached.0 as i64) < 0
    }
}

#[inline]
fn fits(value: i64, bits: u32) -> bool {
    let half = 1i64 << (bits - 1);
    (-half..half).contains(&value)
}

/// Whether the rounded high part of `target` lies within the PCALA range.
#[inline]
fn pcala_reaches(target: u64, p: u64) -> bool {
    fits(
        (target.wrapping_add(0x800) & !0xfff).wrapping_sub(p & !0xfff) as i64,
        32,
    )
}

/// Whether the high part `relas[next - 1]` begins a 64-bit sequence, whose
/// `kind` relocation against the same symbol supplies the upper 32 bits:
/// the 20-bit high part is then truncated on purpose. A PC-relative
/// sequence's `lu32i.d` is 8 bytes after its `pcalau12i` (the psABI
/// computes it from `PC - 8`), whatever other relocations lie between; an
/// absolute one's may be scheduled anywhere before the next sequence.
#[inline(never)]
fn extended(relas: &Relocations<'_>, next: usize, kind: u32, sym: u32) -> bool {
    let rest = relas.get_range(next..).unwrap_or_default();
    let ours = |r: Rela| r.rtype() == kind && r.sym() == sym;
    if kind == R_LARCH_ABS64_LO20 {
        return rest
            .iter()
            .take_while(|r| !(r.rtype() == R_LARCH_ABS_HI20 && r.sym() == sym))
            .any(ours);
    }
    let at = relas.at(next - 1).r_offset + 8;
    rest.iter()
        .take_while(|r| r.r_offset <= at)
        .any(|r| r.r_offset == at && ours(r))
}

/// Whether the instruction after `relas[next - 1]`'s carries a `kind`
/// relocation against the same symbol.
#[cold]
fn followed_by(relas: &Relocations<'_>, next: usize, kind: u32) -> bool {
    let low = &relas.at(next - 1);
    let at = low.r_offset + 4;
    let rest = relas.get_range(next..).unwrap_or_default();
    rest.iter()
        .take_while(|r| r.r_offset <= at)
        .any(|r| r.r_offset == at && r.rtype() == kind && r.sym() == low.sym())
}

/// Whether a `pcalau12i` pair at `p` (its relocation just before
/// `relas[next]`) fails to reach `target`, unless a 64-bit sequence (or
/// LA32's wrapping address space) makes the truncated high part right. A
/// function, not a closure: one capturing the loop's state costs every
/// relocation its setup.
#[inline(never)]
fn far(la32: bool, target: u64, p: u64, relas: &Relocations<'_>, next: usize, kind: u32) -> bool {
    !la32 && !pcala_reaches(target, p) && !extended(relas, next, kind, relas.at(next - 1).sym())
}

/// The new low fixups name an anchor at the high instruction, including
/// its addend, rather than naming the target again. Build the index lazily:
/// ELF does not require relocation records to be sorted.
fn pcadd_high<'a>(
    obj: &ObjectFile<'_>,
    section: usize,
    relas: &'a Relocations<'a>,
    low: &Rela,
    pairs: &mut Option<std::collections::BTreeMap<u64, usize>>,
) -> Result<Rela> {
    let symbol = low.sym() as usize;
    if symbol >= obj.first_global
        || obj
            .sym_real_section(symbol)
            .is_none_or(|s| s.index() != section)
    {
        bail!(
            "{}: {} anchor must be local to its section",
            obj.name,
            rtype_name(low.rtype())
        );
    }
    let pairs = pairs.get_or_insert_with(|| {
        relas
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                (R_LARCH_PCADD_HI20..=R_LARCH_TLS_GD_PCADD_HI20).contains(&r.rtype())
                    && r.rtype() & 1 == 0
            })
            .map(|(i, r)| (r.r_offset, i))
            .collect()
    });
    let anchor = obj.symbols[symbol]
        .st_value
        .wrapping_add_signed(low.r_addend);
    let high = pairs.get(&anchor).map(|&i| relas.at(i));
    match high {
        Some(high) if high.rtype() + 1 == low.rtype() => Ok(high),
        _ => bail!(
            "{}: {} has no matching PCADD high relocation at {anchor:#x}",
            obj.name,
            rtype_name(low.rtype())
        ),
    }
}

/// Bytes a relocation's field takes at its offset, for the bounds check.
/// A relaxed `call36` lost its `pcaddu18i`: one word is left to rewrite.
fn width(rtype: u32, rebased: bool, removed: bool) -> usize {
    match rtype {
        R_LARCH_CALL36 if removed => 4,
        R_LARCH_ADD6 | R_LARCH_SUB6 | R_LARCH_ADD8 | R_LARCH_SUB8 => 1,
        // At least one byte; the decoder checks the rest.
        R_LARCH_ADD_ULEB128 | R_LARCH_SUB_ULEB128 => 1,
        R_LARCH_ADD16 | R_LARCH_SUB16 => 2,
        R_LARCH_64 | R_LARCH_ADD64 | R_LARCH_SUB64 | R_LARCH_64_PCREL | R_LARCH_TLS_DTPREL64
        | R_LARCH_CALL36 => 8,
        // The rebased GOT load rewrites the `ld.d` after it too.
        R_LARCH_GOT_PC_HI20 if rebased => 8,
        _ => 4,
    }
}

/// Decode the ULEB128 at `o`, returning its value and encoded byte length.
fn read_uleb128(b: &[u8], o: usize) -> Result<(u64, usize)> {
    let mut end = o;
    let value = bald_binary_read::leb128::read_uleb128(b, &mut end)
        .map_err(|_| anyhow::anyhow!("malformed LoongArch ULEB128 relocation field at {o:#x}"))?;
    Ok((value, end - o))
}

/// Apply every relocation of one input section. `merged` answers `S + A` for
/// a relocation against a section symbol of an SHF_MERGE section, whose
/// value depends on the addend.
pub fn apply_section<'link>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    input: &'link [u8],
    mut merged: impl FnMut(usize, i64) -> Result<u64>,
) -> Result<()> {
    let file = job.section.file();
    let shndx = job.section.section().index();
    let debug_tombstones = bald_output_debug_relocs::Tombstones::new(obj, layout, job);
    let relas = obj.relas_scratch(shndx)?;
    let relas = &relas.view();
    let values = &layout.values[file.index()];
    let symbol_flags = &layout.symbol_flags[file.index()];
    let tp = layout.tp_addr;
    let dtp = layout.tls_vaddr;
    let unallocated = obj.sections[shndx].sh_flags & bald_elf_types::SHF_ALLOC == 0;
    let dels = layout.deletions.section(job.section);
    let mut remapper = dels.map(|d| d.remapper());

    let interposable = |sym: usize| -> bool {
        layout.tls_loader_bound(
            obj,
            resolution,
            InputSymbolId::new(file, SymbolId::from_usize_unchecked(sym)),
        )
    };
    // The address of this symbol's GOT entry of one kind (allocated in scan).
    let slot = |sym: usize, kind: fn(GotTarget) -> GotEntry| -> Result<u64> {
        let id = InputSymbolId::new(file, SymbolId::from_usize_unchecked(sym));
        layout.got_slot(obj, resolution, id, kind)
    };
    // LoongArch names a GOT entry with the same relocations whether it holds
    // an address or a thread-local's tls_index; the symbol's type decides.
    let got_entry = |sym: usize| -> Result<u64> {
        if obj.symbols[sym].sym_type() == STT_TLS {
            slot(sym, GotEntry::TlsIndex)
        } else {
            slot(sym, GotEntry::Addr)
        }
    };

    let mut pcadd_pairs = None;
    let mut i = 0;
    let mut calls = Calls {
        first_global: obj.first_global,
        globals: resolution.file_globals[file.index()],
        resolution,
        layout,
        cached: (1 << 32, None),
    };
    while i < relas.len() {
        let site = &relas.at(i);
        i += 1;
        let rtype = site.rtype();
        let high;
        let rela = if (R_LARCH_PCADD_LO12..=R_LARCH_TLS_GD_PCADD_LO12).contains(&rtype)
            && rtype & 1 != 0
        {
            high = pcadd_high(obj, shndx, relas, site, &mut pcadd_pairs)?;
            &high
        } else {
            site
        };
        // Relaxation chose how much of this padding to keep on the unrelaxed
        // layout; that holds only while the section keeps its address modulo
        // the alignment asked for. Refuse rather than misalign.
        if rtype == R_LARCH_ALIGN && !layout.deletions.is_empty() {
            let alignment = if rela.sym() != 0 {
                1u64 << (rela.r_addend & 63)
            } else {
                (rela.r_addend as u64).wrapping_add(4)
            };
            let padded = rela.r_offset + alignment.saturating_sub(4);
            let end = dels.map_or(padded, |d| d.remap(padded));
            // Past a maximum skip (above the low byte) no padding is kept.
            let start = dels.map_or(rela.r_offset, |d| d.remap(rela.r_offset));
            let skip = job.addr.wrapping_add(start).wrapping_neg() & (alignment.max(1) - 1);
            let max_skip = if rela.sym() != 0 {
                rela.r_addend as u64 >> 8
            } else {
                0
            };
            if max_skip != 0 && skip > max_skip {
                if end != start {
                    bail!(
                        "{}: R_LARCH_ALIGN at {:#x} keeps padding past its maximum",
                        obj.name,
                        { rela.r_offset }
                    );
                }
            } else if !job.addr.wrapping_add(end).is_multiple_of(alignment.max(1)) {
                bail!(
                    "{}: R_LARCH_ALIGN at {:#x} does not align after relaxation: its \
                     section is less aligned than the padding asks",
                    obj.name,
                    { rela.r_offset }
                );
            }
        }
        if matches!(
            rtype,
            R_LARCH_NONE | R_LARCH_RELAX | R_LARCH_ALIGN | R_LARCH_MARK_LA | R_LARCH_MARK_PCREL
        ) {
            continue;
        }
        let sym = SymbolId::from_u32(rela.sym()).index();
        if sym >= values.len() {
            bail!("{}: relocation references bad symbol index {sym}", obj.name);
        }
        let (mapped, removed) = remapper
            .as_mut()
            .map_or((site.r_offset, false), |r| r.remap_deleted(site.r_offset));
        let rebased = dels.and_then(|d| d.rebased(rela.r_offset));
        let off = mapped as usize;
        let rebase_got = rebased == Some(REBASE_GOT_TO_ADDI);
        // Every field is at most 8 bytes: only near the end does its
        // width matter.
        if dst.len() < off.saturating_add(8)
            && off
                .checked_add(width(rtype, rebase_got, removed))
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
            && let Some(value) = debug.value(obj, layout, resolution, job, sym)
            && debug.write(rtype, dst, off, value)?
        {
            continue;
        }
        let p = job.addr.wrapping_add(mapped);
        let esym = &obj.symbols[sym];
        let weak_undef = || {
            layout.undefined_weak(
                obj,
                resolution,
                InputSymbolId::new(file, SymbolId::from_u32(rela.sym())),
            )
        };
        let err = |what: &str| {
            anyhow::anyhow!(
                "{}: {} against `{}` {what}",
                obj.name,
                rtype_name(rtype),
                obj.sym_display_name(sym)
            )
        };
        // Only locally bound weak TLS has no block. Loader-bound accesses
        // still need both halves patched to their allocated GOT slot.
        if esym.sym_type() == STT_TLS
            && matches!(
                rtype,
                R_LARCH_TLS_LE_HI20
                    | R_LARCH_TLS_LE_LO12
                    | R_LARCH_TLS_LE64_LO20
                    | R_LARCH_TLS_LE64_HI12
                    | R_LARCH_TLS_LE_HI20_R
                    | R_LARCH_TLS_LE_LO12_R
                    | R_LARCH_TLS_LE_ADD_R
            )
            && values[sym].get(layout.symbol_flags[file.index()][sym]) == Some(0)
            && weak_undef()
            && !layout.tls_loader_bound(
                obj,
                resolution,
                InputSymbolId::new(file, SymbolId::from_u32(rela.sym())),
            )
        {
            continue;
        }
        let (s, a) = if symbol_flags[sym] & bald_input_types::symbol_flags::DISCARDED != 0 {
            (
                bald_output_apply_routing::discarded::value(
                    job,
                    obj,
                    layout,
                    sym,
                    rela.r_offset,
                    rela.r_addend,
                )?,
                0,
            )
        } else if symbol_flags
            .get(sym)
            .is_some_and(|flags| flags & bald_input_types::symbol_flags::MERGE != 0)
        {
            (merged(sym, rela.r_addend)?, 0i64)
        } else {
            let Some(value) = values[sym].get(layout.symbol_flags[file.index()][sym]) else {
                return Err(err("is undefined"));
            };
            let mut a = rela.r_addend;
            // A section symbol plus an offset into a relaxed section names a
            // byte that moved; the offset has to move with it.
            if !layout.deletions.is_empty()
                && esym.sym_type() == STT_SECTION
                && let Some(section) = obj.sym_real_section(sym)
            {
                a = layout.deletions.remap_addend(
                    bald_input_types::InputSectionId::new(file, section),
                    esym.st_value,
                    a,
                    0,
                );
            }
            (value, a)
        };
        let mut sa = s.wrapping_add_signed(a);
        if layout.shared
            && sym >= obj.first_global
            && matches!(
                rtype,
                R_LARCH_ADD6
                    | R_LARCH_ADD8
                    | R_LARCH_ADD16
                    | R_LARCH_ADD32
                    | R_LARCH_ADD64
                    | R_LARCH_SUB6
                    | R_LARCH_SUB8
                    | R_LARCH_SUB16
                    | R_LARCH_SUB32
                    | R_LARCH_SUB64
            )
        {
            sa = calls.ifunc_plt(sym, sa, a);
        }
        // Only branches use the cached PLT address; address fields retain S.
        if matches!(
            rtype,
            R_LARCH_B16 | R_LARCH_B21 | R_LARCH_B26 | R_LARCH_CALL36
        ) {
            let target = calls.address(sym, sa, a);
            let d = target.wrapping_sub(p) as i64;
            let d = if obj.elf32 { i64::from(d as i32) } else { d };
            let in_range = match rtype {
                R_LARCH_B16 => fits(d, 18),
                R_LARCH_B21 => fits(d, 23),
                R_LARCH_CALL36 if !removed => {
                    (-(1i64 << 37) - 0x2_0000..(1i64 << 37) - 0x2_0000).contains(&d)
                }
                _ => fits(d, 28),
            };
            if !calls.undefined_weak(sym) && !in_range {
                return Err(err("is out of branch range"));
            }
            if d & 3 != 0 {
                return Err(err("targets a misaligned address"));
            }
            let low = (d >> 2) as u64;
            match rtype {
                R_LARCH_B16 => patch32(dst, off, |w| k16(w, low)),
                R_LARCH_B21 => patch32(dst, off, |w| d5k16(w, low)),
                R_LARCH_B26 => patch32(dst, off, |w| d10k16(w, low)),
                R_LARCH_CALL36 if removed => {
                    let Some(jirl) = input
                        .get(rela.r_offset as usize + 4..)
                        .and_then(|b| b.first_chunk::<4>())
                    else {
                        return Err(err("has out-of-bounds offset"));
                    };
                    let op = if rd(u32::from_le_bytes(*jirl)) == 0 {
                        B
                    } else {
                        BL
                    };
                    write32(dst, off, d10k16(op, low));
                }
                _ => {
                    patch32(dst, off, |w| {
                        j20(w, (d.wrapping_add(0x2_0000) >> 18) as u64)
                    });
                    patch32(dst, off + 4, |w| k16(w, low));
                }
            }
            continue;
        }
        let desc = || tlsdesc_form(layout.shared, interposable(sym));
        match rtype {
            R_LARCH_32 => {
                let sa = sa.wrapping_sub(tls::tls_base(layout, unallocated, symbol_flags[sym]));
                if !obj.elf32
                    && obj.sections[shndx].sh_flags & bald_elf_types::SHF_ALLOC != 0
                    && !(i64::from(i32::MIN)..=i64::from(u32::MAX)).contains(&(sa as i64))
                {
                    return Err(err("overflows its 32-bit address field"));
                }
                write32(dst, off, sa as u32);
            }
            R_LARCH_64 => {
                let sa = sa.wrapping_sub(tls::tls_base(layout, unallocated, symbol_flags[sym]));
                dst[off..off + 8].copy_from_slice(&sa.to_le_bytes());
            }
            R_LARCH_ABS_LO12 => patch32(dst, off, |w| k12(w, sa)),
            // `lu12i.w` sign-extends: without `lu32i.d`/`lu52i.d` after
            // it, the address must fit 32 bits signed.
            R_LARCH_ABS_HI20 => {
                if !layout.arch.is_32bit()
                    && !fits(sa as i64, 32)
                    && !extended(relas, i, R_LARCH_ABS64_LO20, rela.sym())
                {
                    return Err(err("is out of range"));
                }
                patch32(dst, off, |w| j20(w, sa >> 12));
            }
            R_LARCH_ABS64_LO20 => patch32(dst, off, |w| j20(w, sa >> 32)),
            R_LARCH_ABS64_HI12 => patch32(dst, off, |w| k12(w, sa >> 52)),
            // GNU ld accepts PCALA_LO12 on a `jirl`, whose immediate is 16
            // bits scaled by 4, and so does mold.
            R_LARCH_PCALA_LO12 => patch32(dst, off, |w| {
                if is_jirl(w) {
                    k16(w, ((((sa << 52) as i64) >> 52) >> 2) as u64)
                } else {
                    k12(w, sa)
                }
            }),
            // The planner deleted the `pcalau12i`: what sits here now is the
            // `addi.d`, which becomes a `pcaddi` into the same register, and
            // the pair's low part has nothing left to patch.
            R_LARCH_PCALA_HI20 | R_LARCH_GOT_PC_HI20 if removed => {
                let d = sa.wrapping_sub(p) as i64;
                if !fits(d, 22) || d & 3 != 0 {
                    return Err(err("was relaxed to pcaddi out of its range"));
                }
                write32(
                    dst,
                    off,
                    j20(PCADDI | rd(read32(dst, off)), (d >> 2) as u64),
                );
                i += 3;
            }
            R_LARCH_PCALA_HI20 => {
                if far(
                    layout.arch.is_32bit(),
                    sa,
                    p,
                    relas,
                    i,
                    R_LARCH_PCALA64_LO20,
                ) {
                    return Err(err("is out of range"));
                }
                patch32(dst, off, |w| j20(w, hi20(sa, p) as u64));
            }
            R_LARCH_PCALA64_LO20 => {
                patch32(dst, off, |w| j20(w, higher20(sa, p.wrapping_sub(8)) as u64))
            }
            R_LARCH_PCALA64_HI12 => patch32(dst, off, |w| {
                k12(w, highest12(sa, p.wrapping_sub(12)) as u64)
            }),
            // A GOT load of a link-time-constant address, too far for
            // `pcaddi`: the load becomes an `addi.d` of the address itself.
            R_LARCH_GOT_PC_HI20 if rebase_got && pcala_reaches(sa, p) => {
                let r = rd(read32(dst, off));
                patch32(dst, off, |w| j20(w, hi20(sa, p) as u64));
                write32(dst, off + 4, k12(ADDI_D | (r << 5) | r, sa));
                i += 3;
            }
            R_LARCH_PCADD_HI20..=R_LARCH_TLS_GD_PCADD_LO12 => {
                let target = match rela.rtype() {
                    R_LARCH_GOT_PCADD_HI20 => got_entry(sym)?.wrapping_add_signed(a),
                    R_LARCH_TLS_IE_PCADD_HI20 => {
                        if a != 0 {
                            return Err(err(
                                "initial-exec TLS GOT relocation requires a zero addend",
                            ));
                        }
                        slot(sym, GotEntry::TpOff)?
                    }
                    R_LARCH_TLS_LD_PCADD_HI20 => (layout.got_addr
                        + layout.got.offset_of(GotEntry::TlsLdIndex)?)
                    .wrapping_add_signed(a),
                    R_LARCH_TLS_GD_PCADD_HI20 => {
                        slot(sym, GotEntry::TlsIndex)?.wrapping_add_signed(a)
                    }
                    _ => sa,
                };
                let high_offset = dels.map_or(rela.r_offset, |d| d.remap(rela.r_offset));
                let delta = target.wrapping_sub(job.addr.wrapping_add(high_offset));
                let delta = if obj.elf32 {
                    delta as i32 as i64
                } else {
                    delta as i64
                };
                if !obj.elf32 && !fits(delta.wrapping_add(0x800), 32) {
                    return Err(err("is out of range"));
                }
                patch32(dst, off, |w| {
                    if rtype & 1 == 0 {
                        j20(w, (delta.wrapping_add(0x800) >> 12) as u64)
                    } else {
                        k12(w, delta as u64)
                    }
                });
            }
            R_LARCH_TLS_IE_PC_HI20
                if layout.lld
                    && layout.x86_relax
                    && !layout.shared
                    && !layout.tls_loader_bound(
                        obj,
                        resolution,
                        InputSymbolId::new(file, SymbolId::from_u32(rela.sym())),
                    )
                    && let Some(low) = bald_reloc_scan_loongarch64::tls_ie_low_index(
                        relas,
                        i - 1,
                        obj.section_bytes(shndx)?,
                    )
                    && let Ok(offset) = i32::try_from(if weak_undef() {
                        a
                    } else {
                        sa.wrapping_sub(tp) as i64
                    })
                    && off + 8 <= dst.len() =>
            {
                let offset = offset as u32;
                let register = rd(read32(dst, off));
                write32(
                    dst,
                    off,
                    if offset < 4096 {
                        0x0340_0000
                    } else {
                        j20(0x1400_0000 | register, u64::from(offset >> 12))
                    },
                );
                write32(
                    dst,
                    off + 4,
                    k12(
                        0x0380_0000 | (if offset < 4096 { 0 } else { register << 5 }) | register,
                        u64::from(offset),
                    ),
                );
                i = low + 1;
            }
            R_LARCH_GOT_PC_HI20
            | R_LARCH_GOT_PC_LO12
            | R_LARCH_GOT_LO12
            | R_LARCH_GOT64_PC_LO20
            | R_LARCH_GOT64_PC_HI12
            | R_LARCH_GOT_HI20
            | R_LARCH_GOT64_LO20
            | R_LARCH_GOT64_HI12
            | R_LARCH_TLS_IE_PC_HI20
            | R_LARCH_TLS_IE_PC_LO12
            | R_LARCH_TLS_IE64_PC_LO20
            | R_LARCH_TLS_IE64_PC_HI12
            | R_LARCH_TLS_IE_HI20
            | R_LARCH_TLS_IE_LO12
            | R_LARCH_TLS_IE64_LO20
            | R_LARCH_TLS_IE64_HI12 => {
                // GOT and initial-exec sequences encode the same slot address;
                // only the slot allocation and paired relocation kinds differ.
                let (g, high, upper) = match rtype {
                    R_LARCH_GOT_PC_HI20
                    | R_LARCH_GOT_PC_LO12
                    | R_LARCH_GOT_LO12
                    | R_LARCH_GOT64_PC_LO20
                    | R_LARCH_GOT64_PC_HI12
                    | R_LARCH_GOT_HI20
                    | R_LARCH_GOT64_LO20
                    | R_LARCH_GOT64_HI12 => {
                        (got_entry(sym)?, R_LARCH_GOT_PC_HI20, R_LARCH_GOT64_PC_LO20)
                    }
                    _ => {
                        if a != 0 {
                            return Err(err(
                                "initial-exec TLS GOT relocation requires a zero addend",
                            ));
                        }
                        (
                            slot(sym, GotEntry::TpOff)?,
                            R_LARCH_TLS_IE_PC_HI20,
                            R_LARCH_TLS_IE64_PC_LO20,
                        )
                    }
                };
                let g = g.wrapping_add_signed(a);
                if rtype == high && far(layout.arch.is_32bit(), g, p, relas, i, upper) {
                    return Err(err("is out of range"));
                }
                patch32(dst, off, |w| match rtype {
                    R_LARCH_GOT_PC_HI20 | R_LARCH_TLS_IE_PC_HI20 => j20(w, hi20(g, p) as u64),
                    R_LARCH_GOT64_PC_LO20 | R_LARCH_TLS_IE64_PC_LO20 => {
                        j20(w, higher20(g, p.wrapping_sub(8)) as u64)
                    }
                    R_LARCH_GOT64_PC_HI12 | R_LARCH_TLS_IE64_PC_HI12 => {
                        k12(w, highest12(g, p.wrapping_sub(12)) as u64)
                    }
                    R_LARCH_GOT_HI20 | R_LARCH_TLS_IE_HI20 => j20(w, g >> 12),
                    R_LARCH_GOT64_LO20 | R_LARCH_TLS_IE64_LO20 => j20(w, g >> 32),
                    R_LARCH_GOT64_HI12 | R_LARCH_TLS_IE64_HI12 => k12(w, g >> 52),
                    _ => k12(w, g),
                });
            }
            R_LARCH_TLS_LE_LO12 => patch32(dst, off, |w| k12(w, sa.wrapping_sub(tp))),
            R_LARCH_TLS_LE_HI20 => patch32(dst, off, |w| j20(w, sa.wrapping_sub(tp) >> 12)),
            R_LARCH_TLS_LE64_LO20 => patch32(dst, off, |w| j20(w, sa.wrapping_sub(tp) >> 32)),
            R_LARCH_TLS_LE64_HI12 => patch32(dst, off, |w| k12(w, sa.wrapping_sub(tp) >> 52)),
            R_LARCH_TLS_GD_PC_HI20 | R_LARCH_TLS_LD_PC_HI20 => {
                let g = slot(sym, GotEntry::TlsIndex)?.wrapping_add_signed(a);
                if far(
                    layout.arch.is_32bit(),
                    g,
                    p,
                    relas,
                    i,
                    R_LARCH_GOT64_PC_LO20,
                ) {
                    return Err(err("is out of range"));
                }
                patch32(dst, off, |w| j20(w, hi20(g, p) as u64));
            }
            R_LARCH_TLS_GD_HI20 | R_LARCH_TLS_LD_HI20 => {
                let g = slot(sym, GotEntry::TlsIndex)?.wrapping_add_signed(a);
                patch32(dst, off, |w| j20(w, g >> 12));
            }
            R_LARCH_TLS_GD_PCREL20_S2 | R_LARCH_TLS_LD_PCREL20_S2 | R_LARCH_PCREL20_S2 => {
                let target = if rtype == R_LARCH_PCREL20_S2 {
                    sa
                } else {
                    slot(sym, GotEntry::TlsIndex)?.wrapping_add_signed(a)
                };
                let d = target.wrapping_sub(p) as i64;
                if !fits(d, 22) || d & 3 != 0 {
                    return Err(err("is out of range"));
                }
                patch32(dst, off, |w| j20(w, (d >> 2) as u64));
            }
            R_LARCH_ADD6 => dst[off] = (dst[off] & 0xc0) | (dst[off].wrapping_add(sa as u8) & 0x3f),
            R_LARCH_SUB6 => dst[off] = (dst[off] & 0xc0) | (dst[off].wrapping_sub(sa as u8) & 0x3f),
            R_LARCH_ADD8 => dst[off] = dst[off].wrapping_add(sa as u8),
            R_LARCH_SUB8 => dst[off] = dst[off].wrapping_sub(sa as u8),
            R_LARCH_ADD16 | R_LARCH_SUB16 => {
                let cur = u16::from_le_bytes([dst[off], dst[off + 1]]);
                let v = if rtype == R_LARCH_ADD16 {
                    cur.wrapping_add(sa as u16)
                } else {
                    cur.wrapping_sub(sa as u16)
                };
                dst[off..off + 2].copy_from_slice(&v.to_le_bytes());
            }
            R_LARCH_ADD32 | R_LARCH_SUB32 => patch32(dst, off, |w| {
                if rtype == R_LARCH_ADD32 {
                    w.wrapping_add(sa as u32)
                } else {
                    w.wrapping_sub(sa as u32)
                }
            }),
            R_LARCH_ADD64 | R_LARCH_SUB64 => {
                let cur = u64::from_le_bytes(dst[off..off + 8].try_into()?);
                let v = if rtype == R_LARCH_ADD64 {
                    cur.wrapping_add(sa)
                } else {
                    cur.wrapping_sub(sa)
                };
                dst[off..off + 8].copy_from_slice(&v.to_le_bytes());
            }
            R_LARCH_ADD_ULEB128 | R_LARCH_SUB_ULEB128 => {
                let (cur, len) = read_uleb128(dst, off)?;
                let v = if rtype == R_LARCH_ADD_ULEB128 {
                    cur.wrapping_add(sa)
                } else {
                    cur.wrapping_sub(sa)
                };
                // Rewritten in the bytes the assembler reserved, as binutils does.
                bald_binary_write::write_uleb128_fixed(&mut dst[off..off + len], v);
            }
            R_LARCH_32_PCREL => {
                let d = sa.wrapping_sub(p) as i64;
                if !fits(d, 32) {
                    return Err(err("is out of range"));
                }
                write32(dst, off, d as u32);
            }
            R_LARCH_64_PCREL => {
                dst[off..off + 8].copy_from_slice(&sa.wrapping_sub(p).to_le_bytes())
            }
            // TLS descriptors: `pcalau12i`/`addi.d` build the descriptor's
            // address, `ld.d`/`jirl` call its resolver. Mold's rewrites, in
            // the slots the planner left: a kept descriptor may lose its
            // `pcalau12i` to a `pcaddi`; initial-exec loads the TP offset
            // from the GOT in the last two slots; local-exec builds it there
            // with `lu12i.w`/`addi.w`, or a lone `ori` when it is small.
            R_LARCH_TLS_DESC_PC_HI20 => {
                if desc() == TlsDescForm::Descriptor && !removed {
                    let g = slot(sym, GotEntry::TlsDesc)?.wrapping_add_signed(a);
                    patch32(dst, off, |w| j20(w, hi20(g, p) as u64));
                }
            }
            R_LARCH_TLS_DESC_PC_LO12 => {
                if desc() == TlsDescForm::Descriptor && !removed {
                    let g = slot(sym, GotEntry::TlsDesc)?.wrapping_add_signed(a);
                    let d = g.wrapping_sub(p) as i64;
                    if followed_by(relas, i, R_LARCH_TLS_DESC64_PC_LO20) {
                        // The extreme code model's `li.d` of the low part,
                        // which `lu32i.d`/`lu52i.d` extend: no `pcaddi`.
                        patch32(dst, off, |w| k12(w, g));
                    } else if fits(d, 22) {
                        let r = rd(read32(dst, off));
                        write32(dst, off, j20(PCADDI | r, (d >> 2) as u64));
                    } else if dels.is_some_and(|d| d.deleted_at(rela.r_offset.wrapping_sub(4))) {
                        // The `pcalau12i` is gone: only `pcaddi` can stand in.
                        return Err(err("was relaxed to pcaddi out of its range"));
                    } else {
                        patch32(dst, off, |w| k12(w, g));
                    }
                }
            }
            // lld's `pcaddi` form: the descriptor's address, or a `nop`
            // where the load and call slots take the rewritten sequence.
            R_LARCH_TLS_DESC_PCREL20_S2 => {
                let insn = if desc() == TlsDescForm::Descriptor {
                    let g = slot(sym, GotEntry::TlsDesc)?.wrapping_add_signed(a);
                    let d = g.wrapping_sub(p) as i64;
                    if !fits(d, 22) || d & 3 != 0 {
                        return Err(err("is out of range"));
                    }
                    j20(PCADDI | rd(read32(dst, off)), (d >> 2) as u64)
                } else {
                    0x0340_0000 // andi $zero, $zero, 0
                };
                write32(dst, off, insn);
            }
            // The extreme code model's upper halves of the descriptor's
            // offset. A relaxed sequence leaves them, and the `li.d` before
            // them, building 0: the `add.d` after them keeps `$a0`, which
            // the rewritten load and call slots then set.
            R_LARCH_TLS_DESC64_PC_LO20 | R_LARCH_TLS_DESC64_PC_HI12 => {
                if desc() == TlsDescForm::Descriptor {
                    let g = slot(sym, GotEntry::TlsDesc)?.wrapping_add_signed(a);
                    patch32(dst, off, |w| match rtype {
                        R_LARCH_TLS_DESC64_PC_LO20 => j20(w, higher20(g, p.wrapping_sub(8)) as u64),
                        _ => k12(w, highest12(g, p.wrapping_sub(12)) as u64),
                    });
                }
            }
            R_LARCH_TLS_DESC_LD => match desc() {
                TlsDescForm::Descriptor => {}
                // The call slot becomes the `ori` only for a small offset.
                _ if removed => {
                    if !(0..0x1000).contains(&(sa.wrapping_sub(tp) as i64)) {
                        return Err(err("was relaxed to an ori out of its range"));
                    }
                }
                TlsDescForm::InitialExec => {
                    let target = bald_reloc::got_target(
                        obj,
                        resolution,
                        InputSymbolId::new(file, SymbolId::from_usize_unchecked(sym)),
                    )?;
                    let g = layout.got_addr
                        + layout.got.tls_offset(
                            target,
                            GotEntry::TpOff,
                            a,
                            bald_got_types::tls::Addend::Reject,
                        )?;
                    write32(dst, off, j20(0x1a00_0004, hi20(g, p) as u64)); // pcalau12i $a0
                }
                TlsDescForm::LocalExec => {
                    let v = sa.wrapping_sub(tp).wrapping_add(0x800) >> 12;
                    write32(dst, off, j20(0x1400_0004, v)); // lu12i.w $a0
                }
            },
            R_LARCH_TLS_DESC_CALL => match desc() {
                TlsDescForm::Descriptor => {}
                TlsDescForm::InitialExec => {
                    let target = bald_reloc::got_target(
                        obj,
                        resolution,
                        InputSymbolId::new(file, SymbolId::from_usize_unchecked(sym)),
                    )?;
                    let g = layout.got_addr
                        + layout.got.tls_offset(
                            target,
                            GotEntry::TpOff,
                            a,
                            bald_got_types::tls::Addend::Reject,
                        )?;
                    // ld.d $a0, $a0 (ld.w on LA32)
                    let ld = if layout.arch.is_32bit() {
                        0x2880_0084
                    } else {
                        0x28c0_0084
                    };
                    write32(dst, off, k12(ld, g));
                }
                TlsDescForm::LocalExec => {
                    let v = sa.wrapping_sub(tp);
                    let op = if (v as i64) >= 0 && (v as i64) < 0x1000 {
                        0x0380_0004 // ori $a0, $zero
                    } else {
                        0x0280_0084 // addi.w $a0, $a0
                    };
                    write32(dst, off, k12(op, v));
                }
            },
            // Local-exec's `lu12i.w`/`add.d $tp`/`addi.d` triple: the first
            // two vanish when the variable is within 2 KiB of TP, and the
            // access then reads `$tp` itself.
            R_LARCH_TLS_LE_HI20_R | R_LARCH_TLS_LE_ADD_R if removed => {
                if !fits(sa.wrapping_sub(tp) as i64, 12) {
                    return Err(err("was relaxed away out of the thread pointer's reach"));
                }
            }
            R_LARCH_TLS_LE_HI20_R => {
                let v = sa.wrapping_sub(tp).wrapping_add(0x800) >> 12;
                patch32(dst, off, |w| j20(w, v));
            }
            R_LARCH_TLS_LE_ADD_R => {}
            R_LARCH_TLS_LE_LO12_R => {
                let v = sa.wrapping_sub(tp);
                patch32(dst, off, |w| {
                    let w = k12(w, v);
                    if fits(v as i64, 12) { with_rj(w, 2) } else { w }
                });
            }
            // A discarded variable's tombstone is written as is.
            R_LARCH_TLS_DTPREL32 | R_LARCH_TLS_DTPREL64 => {
                let v =
                    sa.wrapping_sub(tls::dtp_base(layout, symbol_flags[sym], dtp as i64, 0) as u64);
                if rtype == R_LARCH_TLS_DTPREL32 {
                    write32(dst, off, v as u32);
                } else {
                    dst[off..off + 8].copy_from_slice(&v.to_le_bytes());
                }
            }
            _ => {
                return Err(bald_error::unsupported(err("is not supported").to_string()));
            }
        }
    }
    Ok(())
}
