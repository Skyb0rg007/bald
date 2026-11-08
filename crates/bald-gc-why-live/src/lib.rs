//! Post-mark ELF section-liveness diagnostics.

use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf_types::SHF_ALLOC;
use bald_input_types::{FileRef, InputSectionId, InputSymbolId, SymbolId};
use bald_resolve_types::{Definition, Resolution};
use bald_section_class::{SHF_GNU_RETAIN, is_pinned_for};
use bald_symbol_pattern::Pattern;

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
    entry: &[u8],
    patterns: &[String],
    lld: bool,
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
            let gidx = *resolution.file_globals.get(fi)?.get(sym - obj.first_global)?;
            match resolution.globals.get(gidx.index())?.def {
                Definition::Section(r) => r,
                Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => return None,
            }
        } else {
            InputSymbolId::from_usize_unchecked(fi, sym)
        };
        let shndx = files[r.file.index()].sym_real_section(r.sym.index())?;
        Some(InputSectionId::new(r.file, shndx))
    };
    let mut add_reference = |source, target| {
        if target != source && live(source) && live(target) {
            let list = referrers.entry(target).or_default();
            if !list.contains(&source) {
                list.push(source);
            }
        }
    };
    for (fi, obj) in files.iter().enumerate() {
        for si in 0..obj.sections.len() {
            let source = InputSectionId::from_usize_unchecked(fi, si);
            // Only allocated, live sections can carry retaining edges.
            if obj.sections[si].sh_flags & SHF_ALLOC == 0 || !live(source) {
                continue;
            }
            let name = obj.section_name(&obj.sections[si]);
            if name == b".sframe" {
                // Descriptive unwind records have no reachability edges.
                continue;
            }
            if name == b".eh_frame" || name.starts_with(b".eh_frame.") {
                let mut scratch = Vec::new();
                let relas = obj.relas_for(si)?.in_offset_order(&mut scratch);
                let mut cursor = 0;
                for record in bald_eh_frame_read::records_in(obj.section_bytes(si)?, obj.big_endian) {
                    let Ok(bald_eh_frame_read::Entry::Record(record)) = record else { break };
                    if record.format() != bald_eh_frame_read::Format::Dwarf32 {
                        break;
                    }
                    while cursor < relas.len() && relas.at(cursor).r_offset < record.offset() as u64 {
                        cursor += 1;
                    }
                    let start = cursor;
                    while cursor < relas.len() && relas.at(cursor).r_offset < record.end() as u64 {
                        cursor += 1;
                    }
                    let mut edges = relas.slice(start..cursor).iter();
                    let from = if record.is_cie() {
                        // GC roots personality references from CIEs directly.
                        source
                    } else {
                        // A live function keeps its FDE's LSDA, never the reverse.
                        let Some(first) = edges.next() else { continue };
                        let Some(function) = target_of(fi, obj, first.sym() as usize) else { continue };
                        function
                    };
                    for rela in edges {
                        if let Some(target) = target_of(fi, obj, rela.sym() as usize) {
                            add_reference(from, target);
                        }
                    }
                }
                continue;
            }
            for rela in obj.relas_for(si)? {
                let Some(target) = target_of(fi, obj, SymbolId::from_u32(rela.sym()).index()) else {
                    continue;
                };
                add_reference(source, target);
            }
        }
    }

    let entry_section = resolution.lookup(entry).and_then(|g| match g.def {
        Definition::Section(r) => {
            files[r.file.index()].sym_real_section(r.sym.index()).map(|s| InputSectionId::new(r.file, s))
        }
        Definition::Common { .. }
        | Definition::LinkerDefined
        | Definition::Absolute { .. }
        | Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::Dynamic { .. }
        | Definition::DiscardedCommon { .. } => None,
    });
    let forced: FxHashSet<_> = resolution
        .globals
        .iter()
        .filter_map(|global| {
            if global.strong_ref != Some(bald_resolve_types::StrongReference::Forced) {
                return None;
            }
            let Definition::Section(origin) = global.def else { return None };
            files[origin.file.index()]
                .sym_real_section(origin.sym.index())
                .map(|section| InputSectionId::new(origin.file, section))
        })
        .collect();
    let known_root = |section: InputSectionId| {
        let object = files[section.file().index()];
        let header = &object.sections[section.section().index()];
        if Some(section) == entry_section {
            Some("the entry point")
        } else if forced.contains(&section) {
            Some("an undefined command line flag")
        } else if header.sh_flags & SHF_GNU_RETAIN != 0 {
            Some("retained (SHF_GNU_RETAIN)")
        } else if is_pinned_for(object.section_name(header), header, lld) {
            Some("a section garbage collection never removes")
        } else {
            None
        }
    };
    let patterns: Vec<Pattern> = patterns.iter().map(|p| Pattern::parse(p)).collect();
    let mut out = Vec::new();
    let globals = resolution.globals.iter().filter_map(|global| {
        let Definition::Section(origin) = global.def else { return None };
        Some((global.name, origin))
    });
    let locals = files.iter().enumerate().flat_map(|(fi, object)| {
        object.symbols[..object.first_global].iter().enumerate().filter_map(move |(si, symbol)| {
            let name = object.sym_name(symbol);
            (!name.is_empty() && symbol.sym_type() != bald_elf_types::STT_SECTION)
                .then_some((name, InputSymbolId::from_usize_unchecked(fi, si)))
        })
    });
    for (name, origin) in globals.chain(locals) {
        if !patterns.iter().any(|p| p.matches(name)) {
            continue;
        }
        let Some(shndx) = files[origin.file.index()].sym_real_section(origin.sym.index()) else { continue };
        let section = InputSectionId::new(origin.file, shndx);
        if !live(section) {
            continue;
        }
        // Walk back, breadth first, to the nearest section nothing live
        // references: any one chain answers why the symbol is present, but
        // following only first referrers can end inside a cycle (a section
        // whose referrers are all on the chain already), which is no root.
        // Without such a section (a cycle kept by an export), the walk ends
        // where the breadth-first search did.
        let mut parent: FxHashMap<InputSectionId, InputSectionId> = FxHashMap::default();
        let mut queue = std::collections::VecDeque::from([section]);
        let mut seen: FxHashSet<InputSectionId> = FxHashSet::default();
        seen.insert(section);
        let mut last = section;
        while let Some(at) = queue.pop_front() {
            last = at;
            if known_root(at).is_some() {
                break;
            }
            let Some(list) = referrers.get(&at) else {
                break;
            };
            for &next in list {
                if seen.insert(next) {
                    parent.insert(next, at);
                    queue.push_back(next);
                }
            }
        }
        let root = last;
        let mut chain_referrers = Vec::new();
        let mut at = root;
        while at != section {
            chain_referrers.push(at);
            at = parent[&at];
        }
        chain_referrers.reverse();
        let root_reason = known_root(root).unwrap_or("a root of the link");
        out.push(LiveChain { symbol: name.to_vec(), section, referrers: chain_referrers, root_reason });
    }
    out.sort_by(|a, b| a.symbol.cmp(&b.symbol));
    Ok(out)
}
