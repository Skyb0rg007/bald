//! Prove only the canonical branch destinations read by this section.
use bald_elf_types::{
    Arch, R_AARCH64_CALL26, R_AARCH64_JUMP26, R_X86_64_PLT32, SHF_ALLOC, SHF_EXECINSTR, STT_SECTION,
};
use bald_output_apply_merge::{MergeLayout, MergeState};
use bald_output_apply_routing::{kept_twin, undefined_weak, weak_call_plt};
use bald_output_apply_types::{Job, RelocationLayout};
use bald_relink_reuse::Key;
use bald_resolve_types::{Definition, Resolution};

pub fn key(l: RelocationLayout<'_, '_>, r: &Resolution<'_>, job: &Job) -> Option<[u8; 16]> {
    let mut key = Key::default();
    key.bytes(b"elf-branch-lookups-v2");
    if !matches!(l.arch, Arch::X86_64 | Arch::Aarch64 | Arch::Aarch64Be) {
        return Some(key.finish());
    }
    let file = job.section.file().index();
    let section = job.section.section().index();
    let obj = l.files.get(file)?;
    let flags = obj.sections.get(section)?.sh_flags;
    let merge_layout = MergeLayout {
        placements: l.placements,
        merge: l.merge,
        outsecs: l.outsecs,
    };
    let mut merge = MergeState::<false>::new(job, obj, &merge_layout);
    for rela in obj.relas_for(section).ok()? {
        if l.deletions
            .section(job.section)
            .is_some_and(|d| d.erased(rela.r_offset))
        {
            continue;
        }
        let (rtype, sym, mut addend) = match l
            .x86_jump_flips
            .get(&job.section)
            .filter(|f| f.offset == rela.r_offset)
        {
            Some(f) => (
                f.target_info as u32,
                (f.target_info >> 32) as usize,
                f.target_addend,
            ),
            None => (rela.rtype(), rela.sym() as usize, rela.r_addend),
        };
        let x86 = l.arch == Arch::X86_64;
        if !(if x86 {
            rtype == R_X86_64_PLT32
        } else {
            matches!(rtype, R_AARCH64_CALL26 | R_AARCH64_JUMP26)
        }) {
            continue;
        }
        key.word(rela.r_offset);
        // A missing route and an unrelated route table have identical effects.
        let Some(routes) = l.branch_routes else {
            key.optional(None);
            continue;
        };
        let symbol = obj.symbols.get(sym)?;
        let is_merge =
            *l.symbol_flags.get(file)?.get(sym)? & bald_input_types::symbol_flags::MERGE != 0;
        let mut value = l
            .values
            .get(file)?
            .get(sym)?
            .get(l.symbol_flags[file][sym])?;
        if x86
            && !is_merge
            && symbol.sym_type() == STT_SECTION
            && let Some(section) = obj.sym_real_section(sym)
        {
            addend = l.deletions.remap_addend(
                bald_input_types::InputSectionId::new(job.section.file(), section),
                symbol.st_value,
                addend,
                4,
            );
        }
        let global = sym
            .checked_sub(obj.first_global)
            .and_then(|i| r.file_globals.get(file)?.get(i))
            .copied();
        let discarded = obj
            .sym_real_section(sym)
            .and_then(|s| l.placements[file].get(s.index()))
            .is_some_and(|p| p.out_sec == bald_layout_placement::DROPPED)
            || global.is_some_and(|g| {
                matches!(r.globals[g.index()].def, Definition::DiscardedCommon { .. })
            });
        if value == 0 && !is_merge && discarded {
            // Allocated references must still produce their current diagnostic.
            if flags & SHF_ALLOC != 0 {
                return None;
            }
            value = kept_twin(obj, &l, job, sym)?;
        }
        if value == 0
            && !is_merge
            && flags & SHF_EXECINSTR != 0
            && let Some(plt) = weak_call_plt(obj, r, &l, job, sym, rtype)
        {
            value = plt as u64;
        }
        if is_merge {
            // SAFETY: this cache only receives its original immutable context;
            // is_merge proves this validated symbol's placement names a map.
            value = unsafe { merge.resolve(job, obj, &merge_layout, sym, addend) }.ok()?;
            addend = 0;
        }
        if let Some(dynamic) = l.dynamic.filter(|d| d.shared)
            && let Some(global) = global
            && let Some(plt) = dynamic.preemptible_plt(l.outsecs, global)
        {
            value = plt;
            if !x86 {
                addend = 0;
            }
        }
        if !x86 && value == 0 && undefined_weak(obj, r, job, sym).is_some() {
            // AArch64 returns the unresolved-weak instruction before routing.
            key.optional(None);
            continue;
        }
        // The applier threads the complete destination even for named
        // symbols: PLT32's addend includes the displacement field's -4 bias.
        let lookup = value
            .wrapping_add_signed(addend)
            .wrapping_add(if x86 { 4 } else { 0 });
        key.optional(routes.get(lookup));
    }
    Some(key.finish())
}
