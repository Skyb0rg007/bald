//! Conditional unwind dependencies and GNU global FDE roots.
use bald_elf_types::SHF_LINK_ORDER;
use bald_gc_pre::GcPre;
use bald_input_types::{FileId, FileRef, InputSectionId, SectionId, SymbolId};
use bald_parallel_write::prefetch_read;
use rayon::prelude::*;
/// One .eh_frame FDE's conditional edge: a live function keeps its LSDA
/// (and what the LSDA references) alive, but never the reverse.
pub struct Fde {
    pub func: InputSectionId,
    pub lsda_start: u32,
    pub lsda_len: u32,
}

pub struct ArmedFdeGroup {
    pub fdes: Vec<Fde>,
    pub lsdas: Vec<InputSectionId>,
}

#[derive(Default)]
pub struct ArmedFdes {
    pub groups: Vec<ArmedFdeGroup>,
    pub roots: Vec<InputSectionId>,
}

pub fn arm_fdes<F>(pre: &GcPre, files: &[FileRef], target_of: &F, lld: bool) -> ArmedFdes
where
    F: Fn(FileId, SymbolId) -> Option<InputSectionId> + Sync,
{
    if lld {
        arm_fdes_mode::<false, F>(pre, files, target_of)
    } else {
        arm_fdes_mode::<true, F>(pre, files, target_of)
    }
}
fn arm_fdes_mode<const GNU: bool, F>(pre: &GcPre, files: &[FileRef], target_of: &F) -> ArmedFdes
where
    F: Fn(FileId, SymbolId) -> Option<InputSectionId> + Sync,
{
    let roots = std::sync::Mutex::new(Vec::new());
    let arm_group = |file: FileId, fdes: &[(SymbolId, &[SymbolId])]| {
        let mut out = ArmedFdeGroup {
            fdes: Vec::with_capacity(fdes.len()),
            lsdas: Vec::new(),
        };
        let mut group_roots = Vec::new();
        let symbols = files
            .get(file.index())
            .map_or(&[][..], |object| object.symbols);
        for (index, &(func_sym, lsda_syms)) in fdes.iter().enumerate() {
            // The function symbol eight FDEs ahead: its section index is
            // the first, scattered, load `target_of` takes.
            if let Some(&(ahead, _)) = fdes.get(index + 8)
                && let Some(symbol) = symbols.get(ahead.index())
            {
                prefetch_read(symbol);
            }
            let Some(func) = target_of(file, func_sym) else {
                continue;
            };
            if GNU && func_sym.index() >= files[file.index()].first_global {
                group_roots.push(func);
            }
            let start = out.lsdas.len();
            out.lsdas
                .extend(lsda_syms.iter().filter_map(|&sym| target_of(file, sym)));
            out.fdes.push(Fde {
                func,
                lsda_start: start as u32,
                lsda_len: (out.lsdas.len() - start) as u32,
            });
        }
        if GNU && !group_roots.is_empty() {
            roots.lock().unwrap().extend(group_roots);
        }
        out
    };
    let groups: Vec<ArmedFdeGroup> = pre
        .fde_groups
        .par_iter()
        .map(|&group| {
            arm_group(
                group.file(),
                &pre.fdes[group.file().index()][group.start()..group.end()],
            )
        })
        .collect();
    ArmedFdes {
        groups,
        roots: roots.into_inner().unwrap(),
    }
}

/// SHF_LINK_ORDER sections (`__patchable_function_entries`, 32-bit ARM's
/// `.ARM.exidx`) hang off the section they describe the way an LSDA hangs
/// off an FDE: a live section keeps its dependents (and what they refer
/// to) alive, and a dependent alone keeps nothing — as in lld, whose
/// `__start_`/`__stop_` roots skip them too.
pub fn link_order_edges(files: &[FileRef]) -> Vec<ArmedFdeGroup> {
    const SHT_ARM_EXIDX: u32 = 0x7000_0001;
    files
        .par_iter()
        .enumerate()
        // The parse noted which files have any; old ARM objects may leave
        // `.ARM.exidx` without the flag.
        .filter(|(_, obj)| obj.may_have_link_order || obj.e_machine == bald_elf_types::EM_ARM)
        .filter_map(|(fi, obj)| {
            let file = FileId::from_usize_unchecked(fi);
            let mut group = ArmedFdeGroup {
                fdes: Vec::new(),
                lsdas: Vec::new(),
            };
            for (index, section) in obj.sections.iter().enumerate() {
                // The dense class answers for the (many) unallocated
                // sections without their headers.
                if obj
                    .sec_class
                    .get(index)
                    .is_some_and(|class| !class.gc_source())
                {
                    continue;
                }
                let link = section.sh_link as usize;
                let dependent =
                    section.sh_flags & SHF_LINK_ORDER != 0 || section.sh_type == SHT_ARM_EXIDX;
                if !dependent || link == 0 || link >= obj.sections.len() {
                    continue;
                }
                let func = InputSectionId::new(file, SectionId::from_usize_unchecked(link));
                // Consecutive dependents of one section activate together. One
                // trigger avoids repeating the same liveness test and allocation.
                if let Some(last) = group.fdes.last_mut()
                    && last.func == func
                {
                    last.lsda_len += 1;
                } else {
                    group.fdes.push(Fde {
                        func,
                        lsda_start: group.lsdas.len() as u32,
                        lsda_len: 1,
                    });
                }
                group.lsdas.push(InputSectionId::new(
                    file,
                    SectionId::from_usize_unchecked(index),
                ));
            }
            (!group.fdes.is_empty()).then_some(group)
        })
        .collect()
}
