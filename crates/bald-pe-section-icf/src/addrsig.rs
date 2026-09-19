//! Address-significance constraints for safe COMDAT folding.
use anyhow::{Context, Result, ensure};
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL;
use rustc_hash::{FxHashMap, FxHashSet};

use super::IcfOptions;

pub fn keep_unique(objects: &[CoffObject<'_>], options: IcfOptions<'_>) -> Result<Vec<Vec<bool>>> {
    let mut unique: Vec<_> = objects
        .iter()
        .map(|o| vec![false; o.sections.len()])
        .collect();
    let mut significant = FxHashSet::default();
    let mut definitions: FxHashMap<_, Vec<_>> = FxHashMap::default();
    let mut section_names: Vec<Vec<Vec<&[u8]>>> = objects
        .iter()
        .map(|o| vec![Vec::new(); o.sections.len()])
        .collect();
    let mut aliases: FxHashMap<_, Vec<_>> = FxHashMap::default();
    for (from, to) in bald_coff::alternate_names(objects)? {
        aliases.entry(from).or_default().push(to);
    }
    for (oi, object) in objects.iter().enumerate() {
        ensure!(
            object
                .symbols
                .iter()
                .all(|symbol| symbol.section_number as i64 <= object.sections.len() as i64),
            "{}: COFF symbol names a missing section during safe ICF",
            object.name
        );
        let mut mark = |index: usize| {
            let symbol = &object.symbols[index];
            if symbol.section_number > 0 {
                unique[oi][symbol.section_number as usize - 1] = true;
            }
            if matches!(
                symbol.storage_class,
                IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_WEAK_EXTERNAL
            ) {
                significant.insert(object.symbol_name(symbol));
            }
        };
        let mut has_table = false;
        for (si, section) in object.sections.iter().enumerate() {
            if object.section_name_at(si) != b".llvm_addrsig" {
                continue;
            }
            has_table = true;
            let data = object.section_data(section);
            let mut position = 0;
            while position < data.len() {
                let index =
                    bald_binary_read::leb128::read_uleb128(data, &mut position).map_err(|error| {
                        anyhow::anyhow!("{}: invalid .llvm_addrsig: {error:?}", object.name)
                    })?;
                ensure!(
                    index < object.symbols.len() as u64,
                    "{}: invalid symbol index {index} in .llvm_addrsig",
                    object.name
                );
                mark(index as usize);
            }
        }
        if !has_table {
            // Without compiler evidence, references in this object can observe
            // addresses of definitions in any other object as well as its own.
            for index in 0..object.symbols.len() {
                mark(index);
            }
        }
        for (index, symbol) in object.symbols.iter().enumerate() {
            let name = object.symbol_name(symbol);
            if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number > 0 {
                let si = symbol.section_number as usize - 1;
                definitions.entry(name).or_default().push((oi, si));
                section_names[oi][si].push(name);
                if (options.export_all && options.filter.allows(&object.name, name))
                    || unique[oi][si]
                {
                    significant.insert(name);
                }
            }
            if let Some(fallback) =
                object.weak_fallback_index(bald_coff_types::SymbolId::from_usize_unchecked(index))
            {
                let fallback = object
                    .symbols
                    .get(fallback.index())
                    .context("COFF weak alias names a missing symbol")?;
                let target = object.symbol_name(fallback);
                aliases.entry(name).or_default().push(target);
                if fallback.section_number > 0 && fallback.storage_class != IMAGE_SYM_CLASS_EXTERNAL
                {
                    definitions
                        .entry(target)
                        .or_default()
                        .push((oi, fallback.section_number as usize - 1));
                }
            }
        }
    }
    let exports = bald_pe_write_plan::collect_exports(objects, options.exports)?;
    for export in &exports {
        if !export.forwarder {
            significant.insert(export.target.as_bytes());
        }
    }
    let mut work: Vec<_> = significant.iter().copied().collect();
    while let Some(name) = work.pop() {
        let mut add = |name| {
            if significant.insert(name) {
                work.push(name);
            }
        };
        if let Some(targets) = aliases.get(name) {
            // Protect all fallback candidates conservatively, including those
            // hidden by a strong definition or another weak alias.
            for &target in targets {
                add(target);
            }
        }
        if let Some(sections) = definitions.get(name) {
            for &(oi, si) in sections {
                if !unique[oi][si] {
                    unique[oi][si] = true;
                    // Local aliases inside a discarded COMDAT must also keep
                    // the selected definition's address distinct.
                    for &alias in &section_names[oi][si] {
                        add(alias);
                    }
                }
            }
        }
    }
    Ok(unique)
}
