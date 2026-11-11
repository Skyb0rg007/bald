//! Conditional unwind dependencies and LLD data roots.
use bald_elf_types::{SHF_EXECINSTR, SHF_GROUP, SHF_LINK_ORDER};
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
    /// Each with the file whose unwind records keep it.
    pub roots: Vec<(FileId, InputSectionId)>,
}

pub fn arm_fdes<F>(pre: &GcPre, files: &[FileRef], target_of: &F, lld: bool) -> ArmedFdes
where
    F: Fn(FileId, SymbolId) -> Option<InputSectionId> + Sync,
{
    if lld { arm_fdes_mode::<false, F>(pre, files, target_of) } else { arm_fdes_mode::<true, F>(pre, files, target_of) }
}
fn arm_fdes_mode<const GNU: bool, F>(pre: &GcPre, files: &[FileRef], target_of: &F) -> ArmedFdes
where
    F: Fn(FileId, SymbolId) -> Option<InputSectionId> + Sync,
{
    let roots = std::sync::Mutex::new(Vec::new());
    let arm_group = |file: FileId, fdes: &[(SymbolId, &[SymbolId])]| {
        let mut out = ArmedFdeGroup { fdes: Vec::with_capacity(fdes.len()), lsdas: Vec::new() };
        let mut group_roots = Vec::new();
        let symbols = files.get(file.index()).map_or(&[][..], |object| object.symbols);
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
            let start = out.lsdas.len();
            out.lsdas.extend(lsda_syms.iter().filter_map(|&sym| target_of(file, sym)));
            if !GNU {
                group_roots.extend(out.lsdas[start..].iter().copied().filter(|section| {
                    files[section.file().index()].sections[section.section().index()].sh_flags
                        & (SHF_EXECINSTR | SHF_GROUP | SHF_LINK_ORDER)
                        == 0
                }));
            }
            out.fdes.push(Fde { func, lsda_start: start as u32, lsda_len: (out.lsdas.len() - start) as u32 });
        }
        if !group_roots.is_empty() {
            roots.lock().unwrap().extend(group_roots.into_iter().map(|section| (file, section)));
        }
        out
    };
    let groups: Vec<ArmedFdeGroup> = pre
        .fde_groups
        .par_iter()
        .map(|&group| arm_group(group.file(), &pre.fdes[group.file().index()][group.start()..group.end()]))
        .collect();
    ArmedFdes { groups, roots: roots.into_inner().unwrap() }
}

/// SHF_LINK_ORDER sections (`__patchable_function_entries`, 32-bit ARM's
/// `.ARM.exidx`) hang off the section they describe the way an LSDA hangs
/// off an FDE: a live section keeps its dependents (and what they refer
/// to) alive, and a dependent alone keeps nothing — as in lld, whose
/// `__start_`/`__stop_` roots skip them too.
pub fn append_link_order_edges(files: &[FileRef], out: &mut Vec<ArmedFdeGroup>) {
    if let [object] = files {
        if let Some(group) = link_order_group(0, object) {
            out.push(group);
        }
    } else {
        out.par_extend(files.par_iter().enumerate().filter_map(|(file, &object)| link_order_group(file, object)));
    }
}

fn link_order_group(fi: usize, obj: FileRef<'_>) -> Option<ArmedFdeGroup> {
    const SHT_ARM_EXIDX: u32 = 0x7000_0001;
    if !obj.may_have_link_order && obj.e_machine != bald_elf_types::EM_ARM {
        return None;
    }
    let file = FileId::from_usize_unchecked(fi);
    // A bounded hint avoids a second section walk and the first
    // few vector growth steps without reserving for unrelated sections.
    let dependents = if obj.may_have_link_order { obj.sections.len().min(16) } else { 0 };
    let mut group = ArmedFdeGroup { fdes: Vec::with_capacity(dependents), lsdas: Vec::with_capacity(dependents) };
    // Off ARM, a dependent is a link-order section, which parse listed.
    let listed = obj.e_machine != bald_elf_types::EM_ARM && !obj.link_order_sections.is_empty();
    let candidates: Box<dyn Iterator<Item = usize>> = if listed {
        Box::new(obj.link_order_sections.iter().map(|&index| index as usize))
    } else {
        Box::new(0..obj.sections.len())
    };
    for index in candidates {
        let section = &obj.sections[index];
        let dependent = section.sh_flags & SHF_LINK_ORDER != 0 || section.sh_type == SHT_ARM_EXIDX;
        if !dependent {
            continue;
        }
        let link = section.sh_link as usize;
        if link == 0 || link >= obj.sections.len() {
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
            group.fdes.push(Fde { func, lsda_start: group.lsdas.len() as u32, lsda_len: 1 });
        }
        group.lsdas.push(InputSectionId::new(file, SectionId::from_usize_unchecked(index)));
    }
    (!group.fdes.is_empty()).then_some(group)
}

/// Conditional dependents of live functions; dead sources need no LSDA walk.
/// Each with the live section it depends on.
pub fn live_dependents<'a>(
    group: &'a ArmedFdeGroup,
    live: impl Fn(InputSectionId) -> bool + 'a,
) -> impl Iterator<Item = (InputSectionId, InputSectionId)> + 'a {
    group.fdes.iter().filter(move |fde| live(fde.func)).flat_map(move |fde| {
        let start = fde.lsda_start as usize;
        group.lsdas[start..start + fde.lsda_len as usize].iter().map(move |&dependent| (fde.func, dependent))
    })
}

/// Expand a serial group's newly activated sources immediately. The flag
/// retains another fixpoint round even when a source has no ordinary edges.
pub fn expand_live_dependents(
    group: &ArmedFdeGroup,
    live: impl Fn(InputSectionId) -> bool,
    mark: impl Fn(InputSectionId, InputSectionId) -> bool,
    mut expand: impl FnMut(InputSectionId, &mut Vec<InputSectionId>),
) -> (Vec<InputSectionId>, bool) {
    let mut found = Vec::new();
    let mut changed = false;
    for (source, target) in live_dependents(group, live) {
        if mark(source, target) {
            changed = true;
            expand(target, &mut found);
        }
    }
    (found, changed)
}
