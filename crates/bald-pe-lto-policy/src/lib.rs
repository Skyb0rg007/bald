//! Definition-order and pre-codegen unresolved checks for PE bitcode.
use anyhow::{Result, bail};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_LNK_COMDAT, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Default)]
pub struct Selection {
    losers: FxHashMap<usize, Vec<usize>>,
    pub rejected: Vec<(usize, Vec<u8>)>,
    pub ir_winners: FxHashSet<Vec<u8>>,
    pub warnings: Vec<String>,
}
impl Selection {
    pub fn apply(&self, object: &mut CoffObject<'_>) -> Result<()> {
        if let Some(losers) = self.losers.get(&(object.data.as_ptr() as usize)) {
            let mut discarded = vec![false; object.sections.len()];
            for &index in losers {
                let symbol = &mut object.symbols[index];
                let section = symbol.section_number.wrapping_sub(1) as usize;
                if object.sections.get(section).is_some_and(|s| s.characteristics & IMAGE_SCN_LNK_COMDAT != 0) {
                    // Keep the valid leader and its key. Discard its entire
                    // contribution instead of making the COMDAT malformed.
                    discarded[section] = true;
                } else {
                    symbol.section_number = 0;
                    symbol.value = 0;
                }
            }
            if discarded.iter().any(|&discard| discard) {
                let original = CoffObject::parse(object.name.clone(), object.data)?;
                let roles = bald_pe_comdat::comdat_info(&original)?;
                let mut children = vec![Vec::new(); object.sections.len()];
                for (section, role) in roles.iter().enumerate() {
                    if let Some(bald_pe_comdat::Comdat::Associative { parent }) = role {
                        children[parent.index()].push(section);
                    }
                }
                let mut queue: Vec<_> = discarded.iter().enumerate().filter_map(|(i, &d)| d.then_some(i)).collect();
                while let Some(parent) = queue.pop() {
                    for &child in &children[parent] {
                        if !discarded[child] {
                            discarded[child] = true;
                            queue.push(child);
                        }
                    }
                }
                object.selected_comdats.resize(object.sections.len(), None);
                for (selected, discard) in object.selected_comdats.iter_mut().zip(discarded) {
                    if discard {
                        *selected = Some(false);
                    }
                }
            }
        }
        Ok(())
    }
}
/// Each strong IR name records whether it is a regular, rather than weak COMDAT, definition.
pub fn select(
    objects: &[&CoffObject<'_>],
    modules: &FxHashMap<usize, (usize, FxHashMap<Vec<u8>, bool>)>,
) -> Result<Selection> {
    let mut selection = Selection::default();
    let mut winners = FxHashMap::<Vec<u8>, (Option<usize>, &CoffObject<'_>, usize)>::default();
    for object in objects {
        let address = object.data.as_ptr() as usize;
        let ir = modules.get(&address);
        for (index, symbol) in object.symbols.iter().enumerate() {
            if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || symbol.section_number <= 0 {
                continue;
            }
            let name = object.symbol_name(symbol);
            if ir.is_some_and(|(_, strong)| !strong.contains_key(name)) {
                continue;
            }
            let module = ir.map(|(module, _)| *module);
            if let Some((first, first_object, first_index)) = winners.get_mut(name) {
                if module.is_none() && first.is_none() {
                    continue;
                }
                selection.warnings.push(format!(
                    "duplicate symbol: {} in {} and {}",
                    String::from_utf8_lossy(name),
                    first_object.name,
                    object.name
                ));
                let first_section = first_object.symbols[*first_index].section_number.wrapping_sub(1) as usize;
                if first.is_none()
                    && ir.is_some_and(|(_, strong)| strong.get(name) == Some(&true))
                    && first_object
                        .sections
                        .get(first_section)
                        .is_some_and(|s| s.characteristics & IMAGE_SCN_LNK_COMDAT != 0)
                {
                    // A native COMDAT is replaceable by a regular IR definition,
                    // even if its object appeared first on the command line.
                    selection.losers.entry(first_object.data.as_ptr() as usize).or_default().push(*first_index);
                    selection.ir_winners.insert(name.to_vec());
                    *first = module;
                    *first_object = object;
                    *first_index = index;
                } else if let Some(module) = module {
                    selection.rejected.push((module, [b"\0".as_slice(), name].concat()));
                } else {
                    selection.losers.entry(address).or_default().push(index);
                }
            } else {
                if module.is_some() {
                    selection.ir_winners.insert(name.to_vec());
                }
                winners.insert(name.to_vec(), (module, object, index));
            }
        }
    }
    Ok(selection)
}

/// LLD diagnoses strong IR undefineds before dead-code elimination. Native
/// inputs and aliases/imports participate even if their sections will be GC'd.
pub fn undefined(
    objects: &[&CoffObject<'_>],
    summaries: &FxHashSet<usize>,
    imports: &[bald_coff_archive::ShortImport],
    weak_undefined: &FxHashSet<&[u8]>,
) -> Result<()> {
    undefined_with_weak(objects, summaries, imports, weak_undefined)
}
/// Weak IR declarations remain optional even when another IR module has a
/// plain undefined declaration, as in lld-link's merged symbol table.
pub fn undefined_with_weak(
    objects: &[&CoffObject<'_>],
    summaries: &FxHashSet<usize>,
    imports: &[bald_coff_archive::ShortImport],
    weak_undefined: &FxHashSet<&[u8]>,
) -> Result<()> {
    let mut defined: FxHashSet<Vec<u8>> = objects
        .iter()
        .flat_map(|object| {
            object
                .symbols
                .iter()
                .filter(|s| {
                    (s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && (s.section_number != 0 || s.value != 0))
                        || s.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
                })
                .map(|s| object.symbol_name(s).to_vec())
        })
        .collect();
    for import in imports {
        defined.insert(import.name.to_vec());
        defined.insert([b"__imp_".as_slice(), &import.name].concat());
    }
    let aliases = bald_coff::alternate_names(objects.iter().copied())?;
    loop {
        let before = defined.len();
        for &(from, to) in &aliases {
            if defined.contains(to) {
                defined.insert(from.to_vec());
            }
        }
        if before == defined.len() {
            break;
        }
    }
    let mut seen = FxHashSet::default();
    for object in objects {
        if !summaries.contains(&(object.data.as_ptr() as usize)) {
            continue;
        }
        for symbol in &object.symbols {
            if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || symbol.section_number != 0 || symbol.value != 0 {
                continue;
            }
            let name = object.symbol_name(symbol);
            if defined.contains(name)
                || weak_undefined.contains(name)
                || name.strip_prefix(b"__imp_").is_some_and(|local| defined.contains(local))
                || synthetic(name)
                || !seen.insert(name)
            {
                continue;
            }
            let message = format!("undefined symbol `{}` referenced by {}", String::from_utf8_lossy(name), object.name);
            bail!("{message}");
        }
    }
    Ok(())
}
fn synthetic(name: &[u8]) -> bool {
    let name = name.strip_prefix(b"__imp_").unwrap_or(name);
    matches!(
        name,
        b"__ImageBase"
            | b"___ImageBase"
            | b"__image_base__"
            | b"__guard_fids_count"
            | b"__guard_fids_table"
            | b"__guard_flags"
            | b"__guard_iat_count"
            | b"__guard_iat_table"
            | b"__guard_longjmp_count"
            | b"__guard_longjmp_table"
            | b"__guard_eh_cont_table"
            | b"__guard_eh_cont_count"
            | b"__enclave_config"
            | b"__CTOR_LIST__"
            | b"___CTOR_LIST__"
            | b"__DTOR_LIST__"
            | b"___DTOR_LIST__"
            | b"__RUNTIME_PSEUDO_RELOC_LIST__"
            | b"___RUNTIME_PSEUDO_RELOC_LIST__"
            | b"__RUNTIME_PSEUDO_RELOC_LIST_END__"
            | b"___RUNTIME_PSEUDO_RELOC_LIST_END__"
    )
}
