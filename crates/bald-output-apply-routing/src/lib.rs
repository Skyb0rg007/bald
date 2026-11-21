//! Rare per-relocation decisions the applier's hot loop defers to: where a call to an undefined weak symbol goes, whether an i386 GD/LD sequence
//! was relaxed, and whether a reference into a discarded section is allowed. Both run only on uncommon paths, so they live apart from the
//! loop they would otherwise crowd.
use bald_got_types::GotEntry;
pub mod discarded;
pub mod ppc64;
pub mod tls;
pub mod unapplied;
use bald_elf_types::Arch;
use bald_input_types::{GlobalId, InputSectionId, ObjectFile};
use bald_layout_placement::DROPPED;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_reloc_records::Relocations;
use bald_resolve_types::Resolution;
#[inline(always)]
pub fn aarch64_call_plt(
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    job: &Job,
    sym_idx: usize,
    cache: &mut (usize, Option<i64>),
) -> Option<i64> {
    if cache.0 != sym_idx {
        let global = resolution.file_globals[job.section.file().index()][sym_idx - obj.first_global];
        *cache =
            (sym_idx, layout.dynamic.as_ref()?.preemptible_plt(layout.outsecs, global).map(|address| address as i64));
    }
    cache.1
}
#[cold]
#[expect(clippy::wildcard_enum_match_arm)]
pub fn weak_call_plt(
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    job: &Job,
    sym_idx: usize,
    rtype: u32,
) -> Option<i64> {
    let dynamic = layout.dynamic.as_ref()?;
    let call = match layout.arch {
        Arch::X86_64 => rtype == bald_elf_types::R_X86_64_PLT32,
        Arch::X86 => rtype == bald_elf_types::R_386_PLT32,
        Arch::Arm | Arch::ArmBe => matches!(
            layout.arm.effective(rtype),
            bald_elf_arm::R_ARM_CALL
                | bald_elf_arm::R_ARM_JUMP24
                | bald_elf_arm::R_ARM_PLT32
                | bald_elf_arm::R_ARM_THM_CALL
                | bald_elf_arm::R_ARM_THM_JUMP24
                | bald_elf_arm::R_ARM_THM_JUMP19
                | bald_elf_arm::R_ARM_PREL31
        ),
        Arch::Sh4 | Arch::Sh4Be => bald_output_apply_sh4::is_call(rtype),
        Arch::M68k => bald_output_apply_m68k::is_call(rtype),
        Arch::S390x => rtype == bald_elf_s390x::R_390_PLT32DBL,
        Arch::Aarch64 | Arch::Aarch64Be => {
            matches!(
                rtype,
                bald_elf_types::R_AARCH64_CALL26
                    | bald_elf_types::R_AARCH64_PLT32
                    | bald_elf_types::R_AARCH64_JUMP26
                    | bald_elf_types::R_AARCH64_CONDBR19
                    | bald_elf_types::R_AARCH64_TSTBR14
            )
        }
        _ => false,
    };
    if !call {
        return None;
    }
    let index = sym_idx.checked_sub(obj.first_global)?;
    let global = *resolution.file_globals[job.section.file().index()].get(index)?;
    let resolved = &resolution.globals[global.index()];
    if !resolved.is_undefined_weak() && !matches!(resolved.def, bald_resolve_types::Definition::Dynamic { .. }) {
        return None;
    }
    dynamic.plt_addr(layout.outsecs, global).map(|address| address as i64)
}
#[cold]
pub fn undefined_weak(
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    job: &Job,
    sym_idx: usize,
) -> Option<GlobalId> {
    let global = resolution.file_globals[job.section.file().index()][sym_idx.checked_sub(obj.first_global)?];
    let global_ref = &resolution.globals[global.index()];
    global_ref.is_unbound_weak().then_some(global)
}
#[cold]
#[inline(never)]
pub fn plt_address(
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    job: &Job,
    sym_idx: usize,
) -> Option<i64> {
    let index = sym_idx.checked_sub(obj.first_global)?;
    let global = *resolution.file_globals[job.section.file().index()].get(index)?;
    Some(layout.dynamic.as_ref()?.plt_addr(layout.outsecs, global)? as i64)
}
/// A validated i386 TLS call and its executable or shared-IE rewrite.
#[cold]
pub fn i386_relaxed_tls(
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    job: &Job,
    relas: &Relocations<'_>,
    index: usize,
    src: &[u8],
) -> anyhow::Result<Option<bald_i386_tls::Relaxation>> {
    let rela = &relas.at(index);
    let Some(call) = bald_i386_tls::relaxable(src, relas, index, |symbol| {
        obj.symbols.get(symbol as usize).is_some_and(|symbol| {
            let name = obj.sym_name_tail(symbol);
            name.starts_with(b"___tls_get_addr\0") || name.starts_with(b"___tls_get_addr@")
        })
    }) else {
        return Ok(None);
    };
    let target =
        bald_input_types::InputSymbolId::new(job.section.file(), bald_input_types::SymbolId::from_u32(rela.sym()));
    let positive = if !layout.lld
        && rela.rtype() == bald_elf_types::R_386_TLS_GD
        && (layout.shared || layout.tls_loader_bound(obj, resolution, target))
    {
        let key = bald_reloc::got_target(obj, resolution, target)?;
        layout.got.get(&GotEntry::TpOff(key)).copied()
    } else {
        None
    };
    if layout.shared && positive.is_none() {
        return Ok(None);
    }
    if let Some(offset) = positive {
        return Ok(Some(bald_i386_tls::Relaxation {
            call,
            initial_exec: Some(layout.got_addr.wrapping_add(offset).wrapping_sub(layout.got_base) as i32),
            weak: false,
            positive: true,
        }));
    }
    if rela.rtype() == bald_elf_types::R_386_TLS_GD
        && layout.dynamic.is_some()
        && layout.tls_loader_bound(obj, resolution, target)
    {
        let slot = layout.got_slot(obj, resolution, target, GotEntry::NegTpOff)?;
        return Ok(Some(bald_i386_tls::Relaxation {
            call,
            initial_exec: Some(slot.wrapping_sub(layout.got_base) as i32),
            weak: false,
            positive: false,
        }));
    }
    Ok(Some(bald_i386_tls::Relaxation {
        call,
        initial_exec: None,
        weak: layout.undefined_weak(obj, resolution, target),
        positive: false,
    }))
}
/// it has no address. ld.bfd and lld refuse it rather than write 0. As in
/// lld, ppc's `.got2` and `.toc` may, and debug info is tombstoned instead.
#[cold]
#[inline(never)]
pub fn discarded_target(
    obj: &ObjectFile<'_>,
    shndx: usize,
    sym_idx: usize,
    offset: u64,
    recovered: bool,
) -> anyhow::Result<()> {
    let section = obj.section_name(&obj.sections[shndx]);
    let sym = &obj.symbols[sym_idx];
    if recovered
        || sym.binding() == bald_elf_types::STB_WEAK && sym_idx >= obj.first_global
        || sym_idx >= obj.first_global
            && !obj
                .sym_real_section(sym_idx)
                .is_some_and(|target| obj.sections[target.index()].sh_flags & bald_elf_types::SHF_EXCLUDE != 0)
        || matches!(section, b".got2" | b".toc")
        || opd_tombstone(obj, shndx)
    {
        return Ok(());
    }
    let what = match obj.sym_real_section(sym_idx) {
        Some(target) if sym.sym_type() == bald_elf_types::STT_SECTION => {
            obj.section_name(&obj.sections[target.index()])
        }
        _ => obj.sym_name(sym),
    };
    let report = format!(
        "relocation refers to a symbol in a discarded section: {}\n>>> defined in {}\n\
         >>> referenced by {}:({}+{offset:#x})",
        String::from_utf8_lossy(what),
        obj.name,
        obj.name,
        String::from_utf8_lossy(section),
    );
    Err(bald_error::implementation::message(report))
}
/// ELFv1 descriptor tables that could not be split retain zero code words
/// for losing COMDAT functions, like GNU's OPD editing. Ordinary references
/// to discarded code remain errors.
pub(crate) fn opd_tombstone(obj: &ObjectFile<'_>, section: usize) -> bool {
    obj.e_machine == bald_elf_types::EM_PPC64
        && obj.e_flags & bald_elf_ppc64_abi::EF_PPC64_ABI != 2
        && obj.section_name(&obj.sections[section]) == b".opd"
}
/// Where a debug reference into a discarded COMDAT copy of a section lands:
/// the same place in the kept copy, as GNU ld resolves it, rather than the
/// tombstone, which in `.debug_macro` is the first unit's offset. GNU ld
/// (`PRETEND`, `_bfd_elf_check_kept_section`) also follows a kept twin of
/// allocated code or data, so a discarded inline copy's DWARF still covers
/// the kept one; lld tombstones those, as it does without a twin.
#[cold]
pub fn kept_twin(obj: &ObjectFile<'_>, layout: &RelocationLayout<'_, '_>, job: &Job, sym_idx: usize) -> Option<u64> {
    let section = obj.sym_real_section(sym_idx)?;
    // Only PROGBITS members can be twin-map keys (allocated ones only for
    // GNU ld). Cached flags reject metadata without fetching a full header,
    // and avoid initializing a global map for a query that can never find
    // an entry.
    if obj.sec_class.get(section.index()).is_some_and(|class| (layout.lld && class.alloc()) || !class.copied()) {
        return None;
    }
    let twins = layout.debug_twins.get_or_init(|| {
        let placements = layout.placements;
        bald_comdat_twins::index::TwinIndex::new(layout.files, layout.lld, |fi, shndx| {
            placements[fi].get(shndx).is_none_or(|p| p.out_sec == DROPPED)
        })
    });
    let twin = twins.get(&InputSectionId::new(job.section.file(), section))?;
    let kept_size = layout.files[twin.file().index()].sections[twin.section().index()].sh_size;
    if !layout.lld && obj.sections[section.index()].sh_size != kept_size.saturating_sub(layout.deletions.total(*twin)) {
        // GNU compares the kept section after relaxation: unrelaxed debug
        // offsets must not spill beyond a shorter elected copy.
        return None;
    }
    let placement = layout.placements[twin.file().index()][twin.section().index()];
    let output = &layout.outsecs[placement.out_sec.output_section()?];
    Some(output.addr + placement.offset + obj.symbols[sym_idx].st_value)
}
/// A section writer's last discarded-symbol lookup, including a missing twin.
/// Borrow the context so cached values cannot be reused with another layout.
pub struct KeptTwinCache<'a, 'data, 'link> {
    obj: &'a ObjectFile<'link>,
    layout: &'a RelocationLayout<'data, 'link>,
    job: &'a Job,
    symbol: usize,
    value: Option<u64>,
}
impl<'a, 'data, 'link> KeptTwinCache<'a, 'data, 'link> {
    pub fn new(obj: &'a ObjectFile<'link>, layout: &'a RelocationLayout<'data, 'link>, job: &'a Job) -> Self {
        Self { obj, layout, job, symbol: usize::MAX, value: None }
    }
    #[inline]
    pub fn find(&mut self, symbol: usize, offset: u64) -> anyhow::Result<Option<u64>> {
        if self.symbol != symbol {
            let source = &self.obj.sections[self.job.section.section().index()];
            self.value = if !self.layout.lld && !discarded::gnu_ignored(self.obj.section_name(source)) {
                discarded::check(self.obj, self.job, self.layout, symbol, offset)?;
                None // GNU retains an error's null value, never a COMDAT twin.
            } else {
                kept_twin(self.obj, self.layout, self.job, symbol)
            };
            self.symbol = symbol;
        }
        Ok(self.value)
    }
}
/// The loader-filled address slot of a locally bound IFUNC whose GOT
/// references use its resolver result. Callers try ordinary GOT entries first.
#[cold]
pub fn ifunc_address_slot(
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    target: bald_input_types::InputSymbolId,
) -> anyhow::Result<Option<u64>> {
    let global = (target.sym.index() >= obj.first_global)
        .then(|| resolution.file_globals[target.file.index()][target.sym.index() - obj.first_global]);
    let Some(ifunc) = bald_reloc_scan::ifunc_target(obj, layout.global_flags, global, target) else {
        return Ok(None);
    };
    let canonical = layout.iplt.canonical.contains(&ifunc);
    if layout.lld && canonical
        || !bald_layout_ifunc_aliases::resolver_got_target(
            layout.iplt,
            ifunc,
            (layout.arch, layout.lld, layout.pie || layout.shared, canonical),
        )
    {
        return Ok(None);
    }
    let slot = layout
        .iplt
        .slots
        .get(&ifunc)
        .ok_or_else(|| anyhow::anyhow!("internal error: an IFUNC reference without an .iplt slot"))?;
    Ok(Some(layout.igot_addr.wrapping_add(slot.index() as u64 * layout.arch.word_size())))
}
/// The ordinary GOT offset, or an IFUNC resolver-result slot.
#[inline(always)]
pub fn got_addr_offset(
    obj: &ObjectFile,
    resolution: &Resolution,
    layout: &RelocationLayout<'_, '_>,
    target: bald_input_types::InputSymbolId,
) -> anyhow::Result<u64> {
    let sym_idx = target.sym.index();
    if sym_idx >= obj.first_global {
        let global = resolution.file_globals[target.file.index()][sym_idx - obj.first_global];
        if let Some(offset) = layout.got.global_addr_offset(global, layout.got_addr_off_global) {
            return Ok(offset);
        }
    }
    if (layout.pie || !layout.lld || !layout.iplt.keys.is_empty())
        && let Some(slot) = ifunc_address_slot(obj, resolution, layout, target)?
    {
        return Ok(slot.wrapping_sub(layout.got_addr));
    }
    let got_target = bald_reloc::got_target(obj, resolution, target)?;
    layout.got.offset_of(GotEntry::Addr(got_target))
}
/// LLD leaves an invalid direct import's field untouched under force output.
/// Called only on the existing zero-valued target path, after classification
/// already diagnosed the invalid direct reference and withheld its PLT/copy.
#[cold]
pub fn forced_import_field(
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    job: &Job,
    symbol: usize,
    rtype: u32,
) -> bool {
    layout.noinhibit_exec
        && layout.lld
        && layout.arch == bald_elf_types::Arch::X86_64
        && rtype == bald_elf_types::R_X86_64_PC32
        && symbol
            .checked_sub(obj.first_global)
            .and_then(|index| resolution.file_globals[job.section.file().index()].get(index))
            .is_some_and(|g| {
                matches!(resolution.globals[g.index()].def, bald_resolve_types::Definition::Dynamic { .. })
            })
}

#[cfg(test)]
mod whole_section_tests {
    #[test]
    fn total_deletions_match_full_section_remapping() {
        use bald_input_types::{FileId, InputSectionId, SectionId};
        use bald_layout_placement::{Deletions, SectionDels};

        let section = InputSectionId::new(FileId::from_u32(3), SectionId::from_u32(4));
        let mut deletions = Deletions::default();
        assert_eq!(deletions.remap_size(section, 0, 32), 32);
        for (ranges, expected) in [
            (vec![], 32),
            (vec![(0, 32)], 0),
            (vec![(4, 4), (12, 4), (28, 4)], 20),
            (vec![(0, 0), (16, 0), (28, 4)], 28),
        ] {
            deletions.insert(section, SectionDels::with_rebase(ranges, vec![(0, 1), (24, 2)]));
            let size = 32u64.saturating_sub(deletions.total(section));
            assert_eq!(size, expected);
            assert_eq!(size, deletions.remap_size(section, 0, 32));
        }
    }
}
