//! Size the runtime loader's dynamic table.
use bald_elf_types::{DF_TEXTREL, SHF_ALLOC, SHF_WRITE, SHT_DYNAMIC};
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::OutSecs;
use bald_layout_types::DynamicMetadata;
#[expect(
    clippy::too_many_arguments,
    reason = "dynamic-table sizing keeps each independent count and policy explicit"
)]
pub fn configure_dynamic_table(
    metadata: &DynamicMetadata,
    outsecs: &mut OutSecs,
    symbols: (Option<OutputSectionId>, Option<OutputSectionId>),
    versions: (
        Option<OutputSectionId>,
        Option<OutputSectionId>,
        Option<OutputSectionId>,
    ),
    plt: bool,
    dynamic_reloc_count: u64,
    use_relr: bool,
    init_fini_tags: u64,
    relacount: u64,
    flags: (u64, bool),
    dt_flags_1: u64,
    word: u64,
    shared: bool,
    rodynamic: bool,
    spare_dynamic_tags: u64,
) -> (OutputSectionId, u64) {
    let (dt_flags, legacy) = (flags.0, flags.1 && !metadata.lld);
    let legacy_mask = if legacy {
        bald_elf_types::DF_BIND_NOW | bald_elf_types::DF_SYMBOLIC
    } else {
        0
    };
    let dyn_count = metadata.needed_off.len() as u64
        + 4
        + u64::from(!shared && !rodynamic)
        + u64::from(symbols.0.is_some())
        + u64::from(symbols.1.is_some())
        + u64::from(metadata.soname_off.is_some())
        + u64::from(metadata.runpath_off.is_some())
        + u64::from(metadata.audit_off.is_some())
        + u64::from(metadata.depaudit_off.is_some())
        + metadata.filter_offs.len() as u64
        + metadata.auxiliary_offs.len() as u64
        + init_fini_tags
        + if dynamic_reloc_count > 0 { 3 } else { 0 }
        + u64::from(relacount > 0)
        + if use_relr { 3 } else { 0 }
        + if plt { 4 } else { 0 }
        + u64::from(versions.0.is_some())
        + if versions.1.is_some() { 2 } else { 0 }
        + if versions.2.is_some() { 2 } else { 0 }
        + u64::from(dt_flags_1 != 0)
        + u64::from(dt_flags & !legacy_mask != 0)
        + u64::from(legacy && dt_flags & bald_elf_types::DF_BIND_NOW != 0)
        + u64::from(!metadata.lld && dt_flags & bald_elf_types::DF_SYMBOLIC != 0)
        + u64::from(dt_flags & DF_TEXTREL != 0)
        + 1
        + spare_dynamic_tags;
    // The writer reads a missing SHF_WRITE as "no DT_DEBUG", as mold does: the debugger's slot is a word it writes at run time.
    let flags = if rodynamic {
        SHF_ALLOC
    } else {
        SHF_ALLOC | SHF_WRITE
    };
    let dynamic = outsecs.get_payload_sec(b".dynamic", flags, SHT_DYNAMIC);
    let section = &mut outsecs.secs[dynamic];
    let payload_alignment = word;
    section.size = dyn_count * word * 2;
    section.set_generated_alignment(payload_alignment);
    (dynamic, dyn_count)
}
