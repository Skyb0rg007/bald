//! Stable explicit Mach-O section priorities, including qualified names.
#![forbid(unsafe_code)]
use bald_macho_ids::{AtomId, InputSectionId};
use bald_macho_input::MachoObject;
use bald_symbol_pattern::bytes::BytePattern;
use rustc_hash::FxHashMap;

pub fn order(order_file: Option<&[BytePattern]>, objects: &[MachoObject]) -> (Vec<AtomId>, usize) {
    let files = objects.iter().any(|object| object.layout_order != 0).then(|| {
        let mut files: Vec<_> = (0..objects.len()).collect();
        files.sort_by_key(|&index| (objects[index].layout_order, index));
        files
    });
    let default = || {
        if let Some(files) = &files {
            return files
                .iter()
                .flat_map(|&object| {
                    (0..objects[object].sections.len())
                        .map(move |section| AtomId::from_indices_unchecked(object, section))
                })
                .collect();
        }
        objects
            .iter()
            .enumerate()
            .flat_map(|(object, input)| {
                (0..input.sections.len()).map(move |section| AtomId::from_indices_unchecked(object, section))
            })
            .collect()
    };
    let Some(order) = order_file else {
        return (default(), 0);
    };
    if order.is_empty() {
        return (default(), 0);
    }
    let mut rank: FxHashMap<&[u8], usize> = FxHashMap::with_capacity_and_hasher(order.len(), Default::default());
    let mut qualified: FxHashMap<(&[u8], &[u8]), usize> = FxHashMap::default();
    for (index, record) in order.iter().enumerate() {
        let line = record.as_bytes();
        let qualifier = if line.contains(&b':') {
            [b".o:".as_slice(), b".o):".as_slice()]
                .into_iter()
                .find_map(|end| line.windows(end.len()).position(|part| part == end).map(|at| at + end.len() - 1))
        } else {
            None
        };
        if let Some(colon) = qualifier {
            let name = bald_symbol_pattern::bytes::trim_list_space(&line[colon + 1..]);
            qualified.entry((&line[..colon], name)).or_insert(index);
        } else {
            rank.entry(line).or_insert(index);
        }
    }
    let mut ranked = Vec::new();
    let mut rest = Vec::new();
    let reordered = files.is_some();
    for object_index in files.unwrap_or_else(|| (0..objects.len()).collect()) {
        let object = &objects[object_index];
        // LLVM uses an object basename, or archive-basename(member-basename).
        // Paths written into a qualifier deliberately do not match that key.
        let object_key = if qualified.is_empty() {
            std::borrow::Cow::Borrowed("")
        } else if object.name.ends_with(')')
            && let Some((archive, member)) = object.name.rsplit_once('(')
        {
            std::borrow::Cow::Owned(format!(
                "{}({}",
                archive.rsplit('/').next().unwrap_or(archive),
                member.rsplit('/').next().unwrap_or(member)
            ))
        } else {
            std::borrow::Cow::Borrowed(object.name.rsplit('/').next().unwrap_or(&object.name))
        };
        let mut best: FxHashMap<InputSectionId, usize> = FxHashMap::default();
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_defined_sect() {
                continue;
            }
            let name = object.sym_name(symbol);
            let listed = rank.get(name).copied();
            let constrained =
                if qualified.is_empty() { None } else { qualified.get(&(object_key.as_bytes(), name)).copied() };
            if let Some(symbol_rank) = listed.into_iter().chain(constrained).min() {
                let section = object.sym_sect[symbol_index];
                let current = best.entry(section).or_insert(symbol_rank);
                *current = (*current).min(symbol_rank);
            }
        }
        let mut sparse = (best.len() <= 32).then(|| {
            let mut entries: Vec<_> = best.iter().map(|(&section, &rank)| (section, rank)).collect();
            entries.sort_unstable_by_key(|entry| entry.0);
            entries.into_iter().peekable()
        });
        for section in 0..object.sections.len() {
            let selected = if let Some(entries) = &mut sparse {
                if entries.peek().is_some_and(|entry| entry.0.index() == section) {
                    entries.next().map(|entry| entry.1)
                } else {
                    None
                }
            } else {
                best.get(&InputSectionId::from_usize_unchecked(section)).copied()
            };
            match selected {
                Some(section_rank) => {
                    ranked.push((section_rank, AtomId::from_indices_unchecked(object_index, section)))
                }
                None => rest.push(AtomId::from_indices_unchecked(object_index, section)),
            }
        }
    }
    if reordered {
        ranked.sort_unstable_by_key(|&(rank, atom)| (rank, objects[atom.object().index()].layout_order, atom));
    } else {
        ranked.sort_unstable();
    }
    let prefix = ranked.len();
    (ranked.into_iter().map(|(_, atom)| atom).chain(rest).collect(), prefix)
}
