//! Dynamic output discards suppress tables independently of relocation demand.
use bald_layout_merge_types::OutputSection;
use bald_layout_types::DynamicLayout;
use bald_script_sections::{Command, Place, Sections};

pub fn apply(script: Option<&Sections>, outputs: &mut [OutputSection], layout: &mut DynamicLayout) {
    let Some(script) =
        script.filter(|script| script.commands().iter().any(|command| matches!(command, Command::Discard(_))))
    else {
        return;
    };
    let tables = [
        Some(layout.dynsym_sec),
        Some(layout.dynstr_sec),
        Some(layout.dynamic_sec),
        layout.hash_sec,
        layout.gnu_hash_sec,
        layout.rela_dyn_sec,
        layout.relr_dyn_sec,
        layout.rela_plt_sec,
        layout.gnu_version_sec,
        layout.gnu_version_r_sec,
        layout.gnu_version_d_sec,
        layout.interp_sec,
    ];
    for id in tables.into_iter().flatten() {
        let section = &mut outputs[id];
        if (script.lld
            || layout.input_relocations.is_some()
            || !matches!(
                section.sh_type,
                bald_elf_types::SHT_REL | bald_elf_types::SHT_RELA | bald_elf_types::SHT_RELR
            ))
            && script.claim_linker_made(&section.name) == Some(Place::Discard)
        {
            section.size = 0;
            section.flags = 0;
            section.sh_type = bald_elf_types::SHT_NOBITS;
        }
    }
    for id in [
        &mut layout.hash_sec,
        &mut layout.gnu_hash_sec,
        &mut layout.rela_dyn_sec,
        &mut layout.relr_dyn_sec,
        &mut layout.rela_plt_sec,
        &mut layout.gnu_version_sec,
        &mut layout.gnu_version_r_sec,
        &mut layout.gnu_version_d_sec,
        &mut layout.interp_sec,
        &mut layout.interp_phdr,
    ] {
        if id.is_some_and(|id| outputs[id].size == 0 && outputs[id].flags == 0) {
            *id = None;
        }
    }
    if script.lld
        && layout.gnu_version_r_sec.is_none()
        && layout.gnu_version_d_sec.is_none()
        && let Some(id) = layout.gnu_version_sec.take()
    {
        outputs[id].size = 0;
        outputs[id].flags = 0;
        outputs[id].sh_type = bald_elf_types::SHT_NOBITS;
    }
    if layout.rela_dyn_sec.is_none() {
        layout.android_reloc_count = 0;
    }
}
