//! Layout field-grouping guard and placement-target identities.

use bald_comdat_twins::index::TwinIndex;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{GlobalId, InputSectionId, SectionRelocationId};
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, PlacementTarget};
use bald_layout_types::{
    DynStringOffset, DynamicPlt, IPLT_ENTRY_SIZE, IpltSlotId, Layout, LinkWarning, MetadataSection, PLT_ENTRY_SIZE,
    PltSections, PltSlotId, X86JumpFlip,
};
use rustc_hash::FxHashMap;

#[test]
#[cfg(target_pointer_width = "64")]
fn grouping_adds_at_most_two_words_to_the_flat_layout() {
    // The predecessor's 71 flat fields occupied 2,040 bytes. Link-warning collection and branch
    // optimizations added a Vec and two maps, the ICF-folded set became a bitmap, and GNU ld compatibility added
    // dynamic, TLS and target fields. Count those in the flat baseline so this guard
    // still measures grouping padding rather than subsequent phase state.
    const ORIGINAL_FLAT_LAYOUT_SIZE: usize = 2_040;
    const FLAT_LAYOUT_SIZE: usize = ORIGINAL_FLAT_LAYOUT_SIZE
        + std::mem::size_of::<Vec<LinkWarning<'static>>>()
        + std::mem::size_of::<FxHashMap<u64, u64>>() // branch_routes
        + 2 * std::mem::size_of::<FxHashMap<u64, u64>>() // veneer and branch routes' aliased sites
        + std::mem::size_of::<Vec<Vec<SectionRelocationId>>>() // jump_sites
        + std::mem::size_of::<FxHashMap<InputSectionId, X86JumpFlip>>()
        + std::mem::size_of::<(Vec<bald_aarch64_errata_types::Patch>, usize)>() // stubs, scalars
        + std::mem::size_of::<bald_folded_sections::FoldedSections>()
        + std::mem::size_of::<Option<MetadataSection<bald_sframe::Plan>>>() // sframe
        + 2 * std::mem::size_of::<Option<OutputSectionId>>() // preinit_array_sec, interp_phdr
        + 3 * std::mem::size_of::<u64>() // tls paddr, gnu_flags_1, arm_cpu_arch
        + 2 * std::mem::size_of::<bool>() // mark_plt, arm_v7a
        + std::mem::size_of::<bald_args_elf::CallNop>()
        + std::mem::size_of::<bald_args_elf::ArmOptions>()
        + std::mem::size_of::<usize>() // symtab.local_globals
        + std::mem::size_of::<Option<Vec<u64>>>() // relr
        // linker_contents, eh.base, eh.unsorted
        + std::mem::size_of::<(Vec<(OutputSectionId, u64, u64)>, u64, Vec<InputSectionId>)>()
        + 3 * std::mem::size_of::<bool>() // x86_relax, arm_m_profile, incremental
        + std::mem::size_of::<Option<OutputSectionId>>() // common_sec
        // debug_twins
        + std::mem::size_of::<std::sync::OnceLock<FxHashMap<InputSectionId, InputSectionId>>>()
        + 2 * std::mem::size_of::<bool>() // plt and iplt retpoline flags
        // dynamic.plt gained a reserved-but-empty state
        // image.gnu_stack (an Option where a size was) and dead_reloc rules
        + std::mem::size_of::<Option<u64>>()
        - std::mem::size_of::<u64>()
        + std::mem::size_of::<Vec<(String, u64)>>()
        + 3 * std::mem::size_of::<bool>() // target.lld, dynamic.lld, version readonly
        + 2 * std::mem::size_of::<u64>() // android_reloc_count, ppc64_toc
        + std::mem::size_of::<Option<String>>() // script assertion_failure
        + std::mem::size_of::<Vec<DynStringOffset>>()
        - std::mem::size_of::<Option<DynStringOffset>>() // version parent names
        + 2 * std::mem::size_of::<Option<GlobalId>>()
        - 2 * std::mem::size_of::<Option<OutputSectionId>>()
        - 2 * std::mem::size_of::<Option<Vec<u8>>>() // init/fini names became symbols
        + std::mem::size_of::<Option<Box<bald_got_types::GotAddends>>>()
        + std::mem::size_of::<Vec<(bald_input_types::DynamicSymbolId, bald_elf_abi::Sym)>>() // sparc_registers
        + std::mem::size_of::<DynamicPlt>()
        - std::mem::size_of::<Option<PltSections>>()
        - std::mem::size_of::<rustc_hash::FxHashSet<InputSectionId>>() // icf_folded
        + std::mem::size_of::<Vec<(Vec<u8>, usize)>>() // dynamic script_dso_definitions
        + std::mem::size_of::<u16>() // target.output_machine
        + std::mem::size_of::<Option<[bool; 3]>>() // dynamic.memtag
        // debug_twins became a per-file lazy COMDAT twin index
        + std::mem::size_of::<std::sync::OnceLock<TwinIndex<'static>>>()
        - std::mem::size_of::<std::sync::OnceLock<FxHashMap<InputSectionId, InputSectionId>>>()
        // Subsequent per-link state; per-input and per-relocation records remain unchanged.
        + std::mem::size_of::<rustc_hash::FxHashSet<GotTarget>>() // canonical IFUNC targets
        + 4 * std::mem::size_of::<Option<Box<()>>>() // authenticated GOT/data, AUTH_RELR, recovered sites
        + std::mem::size_of::<Option<usize>>() // deduplicated EH header count
        + 2 * std::mem::size_of::<Option<Box<()>>>() // synthetic PLT CFI and rewritten CIE plans
        + 7 * std::mem::size_of::<bool>() // EH check/omit, PLT Thumb/PAC, no-combreloc, Power10, paged
        + std::mem::size_of::<Option<bald_arm_attributes::Summary>>()
        // Input relocation ownership plus the later PT_PHDR and PGSTE switches.
        + std::mem::size_of::<(Option<Box<bald_layout_dynamic_inputs::Groups>>, bool, bool)>();
    assert!(
        std::mem::size_of::<Layout<'static>>() <= FLAT_LAYOUT_SIZE + 2 * std::mem::size_of::<usize>(),
        "Layout is {} bytes against a flat budget of {}",
        std::mem::size_of::<Layout<'static>>(),
        FLAT_LAYOUT_SIZE
    );
}

#[test]
fn only_real_targets_expose_output_section_ids() {
    let section = OutputSectionId::from_u32(17);
    let target = PlacementTarget::from(section);

    assert_eq!(target.output_section(), Some(section));
    assert_eq!(target.output_index(), 17);
    assert_eq!(DROPPED.output_section(), None);
    assert_eq!(EH_FRAME_SEC.output_section(), None);
    assert_eq!(MERGE_SEC.output_section(), None);
}

#[test]
fn dynamic_stub_slots_keep_distinct_zero_cost_identities() {
    let plt = PltSlotId::from_u32(3);
    let iplt = IpltSlotId::from_u32(5);

    assert_eq!(plt.byte_offset(PLT_ENTRY_SIZE), 48);
    assert_eq!(iplt.byte_offset(IPLT_ENTRY_SIZE), 80);
    assert_eq!(std::mem::size_of::<PltSlotId>(), 4);
    assert_eq!(std::mem::size_of::<IpltSlotId>(), 4);
}

#[test]
fn dynamic_stub_ids_reject_unrepresentable_values() {
    let overflow = u32::MAX as usize + 1;

    assert!(PltSlotId::try_from_usize(overflow).is_none());
    assert!(IpltSlotId::try_from_usize(overflow).is_none());
}

#[test]
fn global_got_offsets_report_niche_encoding_overflow() {
    let mut got = GotTable::new(bald_elf_types::Arch::X86_64);
    got.entries.push((GotEntry::Addr(GotTarget::Global(GlobalId::from_u32(0))), u32::MAX as u64));

    assert!(got.global_addr_offsets(1).is_none());
}
