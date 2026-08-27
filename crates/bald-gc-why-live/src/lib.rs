//! Post-mark ELF section-liveness diagnostics.

use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf::SHF_ALLOC;
use bald_gc_pre::{SHF_GNU_RETAIN, is_pinned};
use bald_input_types::{FileId, FileRef, SymbolId};
use bald_resolve_types::{Definition, Resolution};

/// `--why-live=<glob>`: the chain of references that kept a symbol in the
/// output.
///
/// Answered after the mark, from the relocations of the sections that
/// survived it, rather than by recording a predecessor during the hot mark.
pub struct LiveChain {
    /// The symbol the pattern matched.
    pub symbol: Vec<u8>,
    /// Its section, then each referrer in turn, ending at a root.
    pub steps: Vec<(u32, u32)>,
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
    let live = |f: u32, s: u32| -> bool {
        discarded
            .get(f as usize)
            .and_then(|m| m.as_ref())
            .and_then(|m| m.get(s as usize))
            .is_none_or(|dead| !*dead)
    };
    // Reverse edges over the live graph only: who still references each
    // section. One pass over the relocations that survived.
    let mut referrers: FxHashMap<(u32, u32), Vec<(u32, u32)>> = FxHashMap::default();
    let target_of = |fi: usize, obj: &FileRef, sym: usize| -> Option<(u32, u32)> {
        let r = if sym >= obj.first_global {
            let gidx = *resolution
                .file_globals
                .get(fi)?
                .get(sym - obj.first_global)?;
            match resolution.globals.get(gidx as usize)?.def {
                Definition::Section(r) => r,
                _ => return None,
            }
        } else {
            bald_resolve_types::SymRef {
                file: FileId::from_usize(fi),
                sym: SymbolId::from_usize(sym),
            }
        };
        let shndx = files[r.file.index()].sym_real_shndx(r.sym.index())?;
        Some((r.file.get(), shndx))
    };
    for (fi, obj) in files.iter().enumerate() {
        for si in 0..obj.sections.len() {
            if obj.sections[si].sh_flags & SHF_ALLOC == 0 || !live(fi as u32, si as u32) {
                continue;
            }
            for rela in obj.relas_for(si)? {
                let Some(target) = target_of(fi, obj, rela.sym() as usize) else {
                    continue;
                };
                if target == (fi as u32, si as u32) || !live(target.0, target.1) {
                    continue;
                }
                let list = referrers.entry(target).or_default();
                if !list.contains(&(fi as u32, si as u32)) {
                    list.push((fi as u32, si as u32));
                }
            }
        }
    }

    let entry_section = resolution
        .lookup(entry.as_bytes())
        .and_then(|g| match g.def {
            Definition::Section(r) => files[r.file.index()]
                .sym_real_shndx(r.sym.index())
                .map(|s| (r.file.get(), s)),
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
        if !live(r.file.get(), shndx) {
            continue;
        }
        // Walk back to a section nothing live references. The first referrer
        // is enough — any one chain answers why the symbol is present — and
        // `seen` keeps ordinary mutual-recursion cycles finite.
        let mut steps = vec![(r.file.get(), shndx)];
        let mut seen: FxHashSet<(u32, u32)> = FxHashSet::default();
        seen.insert((r.file.get(), shndx));
        loop {
            let last = *steps.last().expect("a chain starts with its symbol");
            let Some(next) = referrers
                .get(&last)
                .and_then(|list| list.iter().find(|s| !seen.contains(s)))
                .copied()
            else {
                break;
            };
            seen.insert(next);
            steps.push(next);
        }
        let root = *steps.last().expect("a chain starts with its symbol");
        let obj = &files[root.0 as usize];
        let shdr = &obj.sections[root.1 as usize];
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
            steps,
            root_reason,
        });
    }
    out.sort_by(|a, b| a.symbol.cmp(&b.symbol));
    Ok(out)
}
