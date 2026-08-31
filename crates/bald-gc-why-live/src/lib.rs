//! Post-mark ELF section-liveness diagnostics.

use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf::SHF_ALLOC;
use bald_gc_pre::{SHF_GNU_RETAIN, is_pinned};
use bald_input_types::{FileRef, InputSectionId, InputSymbolId};
use bald_resolve_types::{Definition, Resolution};

/// `--why-live=<glob>`: the chain of references that kept a symbol in the
/// output.
///
/// Answered after the mark, from the relocations of the sections that
/// survived it, rather than by recording a predecessor during the hot mark.
pub struct LiveChain {
    /// The symbol the pattern matched.
    pub symbol: Vec<u8>,
    /// The matched symbol's section. Keeping it separate makes an empty live
    /// chain unrepresentable.
    pub section: InputSectionId,
    /// Each referrer in turn, ending at a root when this is non-empty.
    pub referrers: Vec<InputSectionId>,
    /// Why the last step is live at all, when that can be named.
    pub root_reason: &'static str,
}

pub fn why_live(
    files: &[FileRef],
    resolution: &Resolution,
    discarded: &[Option<Vec<bool>>],
    entry: &str,
    patterns: &[String],
) -> Result<Vec<LiveChain>> {
    let live = |section: InputSectionId| -> bool {
        discarded
            .get(section.file().index())
            .and_then(|m| m.as_ref())
            .and_then(|m| m.get(section.section().index()))
            .is_none_or(|dead| !*dead)
    };
    // Reverse edges over the live graph only: who still references each
    // section. One pass over the relocations that survived.
    let mut referrers: FxHashMap<InputSectionId, Vec<InputSectionId>> = FxHashMap::default();
    let target_of = |fi: usize, obj: &FileRef, sym: usize| -> Option<InputSectionId> {
        let r = if sym >= obj.first_global {
            let gidx = *resolution
                .file_globals
                .get(fi)?
                .get(sym - obj.first_global)?;
            match resolution.globals.get(gidx.index())?.def {
                Definition::Section(r) => r,
                _ => return None,
            }
        } else {
            InputSymbolId::from_usize_unchecked(fi, sym)
        };
        let shndx = files[r.file.index()].sym_real_shndx(r.sym.index())?;
        Some(InputSectionId::from_u32(r.file.get(), shndx))
    };
    for (fi, obj) in files.iter().enumerate() {
        for si in 0..obj.sections.len() {
            let source = InputSectionId::from_usize_unchecked(fi, si);
            if obj.sections[si].sh_flags & SHF_ALLOC == 0 || !live(source) {
                continue;
            }
            for rela in obj.relas_for(si)? {
                let Some(target) = target_of(
                    fi,
                    obj,
                    bald_input_types::SymbolId::from_u32(rela.sym()).index(),
                ) else {
                    continue;
                };
                if target == source || !live(target) {
                    continue;
                }
                let list = referrers.entry(target).or_default();
                if !list.contains(&source) {
                    list.push(source);
                }
            }
        }
    }

    let entry_section = resolution
        .lookup(entry.as_bytes())
        .and_then(|g| match g.def {
            Definition::Section(r) => files[r.file.index()]
                .sym_real_shndx(r.sym.index())
                .map(|s| InputSectionId::from_u32(r.file.get(), s)),
            _ => None,
        });
    let patterns: Vec<bald_version_script::Pattern> = patterns
        .iter()
        .map(|p| bald_version_script::Pattern::parse(p))
        .collect();
    let mut out = Vec::new();
    for global in &resolution.globals {
        if !patterns.iter().any(|p| p.matches(global.name)) {
            continue;
        }
        let Definition::Section(r) = global.def else {
            continue;
        };
        let Some(shndx) = files[r.file.index()].sym_real_shndx(r.sym.index()) else {
            continue;
        };
        let section = InputSectionId::from_u32(r.file.get(), shndx);
        if !live(section) {
            continue;
        }
        // Walk back to a section nothing live references. The first referrer
        // is enough — any one chain answers why the symbol is present — and
        // `seen` keeps ordinary mutual-recursion cycles finite.
        let mut chain_referrers = Vec::new();
        let mut last = section;
        let mut seen: FxHashSet<InputSectionId> = FxHashSet::default();
        seen.insert(section);
        while let Some(next) = referrers
            .get(&last)
            .and_then(|list| list.iter().find(|s| !seen.contains(s)))
            .copied()
        {
            seen.insert(next);
            chain_referrers.push(next);
            last = next;
        }
        let root = last;
        let obj = &files[root.file().index()];
        let shdr = &obj.sections[root.section().index()];
        let root_reason = if Some(root) == entry_section {
            "the entry point"
        } else if shdr.sh_flags & SHF_GNU_RETAIN != 0 {
            "retained (SHF_GNU_RETAIN)"
        } else if is_pinned(obj.section_name(shdr), shdr) {
            "a section garbage collection never removes"
        } else {
            "a root of the link"
        };
        out.push(LiveChain {
            symbol: global.name.to_vec(),
            section,
            referrers: chain_referrers,
            root_reason,
        });
    }
    out.sort_by(|a, b| a.symbol.cmp(&b.symbol));
    Ok(out)
}
