//! lld-link's local imports (link.exe's LNK4217): a reference to `__imp_X`
//! that nothing else resolves, where the link itself defines X, resolves to
//! a pointer in `.rdata` holding X's address, with a base relocation, and
//! each object (or `/INCLUDE`) naming it is warned of.

use anyhow::{Context, Result};
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_coff_types::{IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_error::implementation::integer_context as int_context;
use bald_pe_image_layout::symbols::{ImportAddresses, Symbols, import_addresses};
use bald_pe_resolve_target::{RelocTargetContext, resolve_name};
use bald_pe_write_plan::{Def, IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW};
use bald_pe_write_prepare::Prepared;
use bald_pe_write_prepare::reserve_rdata;
use bald_pe_write_types::OutputSectionId;
use rayon::iter::{IndexedParallelIterator as _, IntoParallelRefIterator as _, ParallelIterator as _};
use rustc_hash::FxHashSet;

/// The pointers reserved: each `__imp_X` with its offset in `out`.
pub struct LocalImports<'a> {
    out: Option<OutputSectionId>,
    slots: Vec<(&'a [u8], u64)>,
}

type Names<'a> = Vec<&'a [u8]>;

/// Each undefined `__imp_X` an `/INCLUDE` or an input's symbol table names,
/// that no import, alias or definition supplies while the link defines X
/// (or X is an alias). lld-link makes such a pointer for every one, before
/// it collects unreferenced sections.
fn local_imports<'a>(objects: &'a [CoffObject<'a>], prepared: &Prepared<'a>, imports: &[ShortImport]) -> Vec<&'a [u8]> {
    let slots = import_addresses(prepared).slots;
    let imported: FxHashSet<&[u8]> =
        (imports.iter().map(|import| import.name.as_slice())).chain(slots.keys().map(|s| s.as_slice())).collect();
    let aliased = |name: &[u8]| {
        prepared.coff_weak_by_source.contains_key(name) || prepared.alternate_by_source.contains_key(name)
    };
    let local =
        |name: &[u8]| name.strip_prefix(b"__imp_").is_some_and(|target| !aliased(name) && !imported.contains(target));
    // Every undefined reference is read: per object in parallel, then merged
    // in input order.
    let undefined: Vec<Vec<&[u8]>> = (objects.par_iter())
        .map(|object| {
            (object.symbols.iter())
                .filter(|symbol| {
                    symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number == 0 && symbol.value == 0
                })
                .map(|symbol| object.symbol_name(symbol))
                .filter(|&name| local(name))
                .collect()
        })
        .collect();
    let mut seen = FxHashSet::default();
    let mut candidates: Vec<&[u8]> = (prepared.forced_symbols.iter().copied().filter(|&name| local(name)))
        .chain(undefined.into_iter().flatten())
        .filter(|&name| seen.insert(name))
        .collect();
    if candidates.is_empty() {
        return candidates;
    }
    // Which of the candidates and their targets the inputs define.
    let wanted: FxHashSet<&[u8]> = (candidates.iter()).flat_map(|&name| [name, &name[b"__imp_".len()..]]).collect();
    let mut defined: FxHashSet<&[u8]> = FxHashSet::default();
    // The names lld-link's symbol table holds as undefined references; only
    // such a name can take its `/ALTERNATENAME`.
    let mut referenced: FxHashSet<&[u8]> = (prepared.forced_symbols.iter().copied())
        .chain(
            (prepared.export_requests.iter())
                .filter(|request| !request.forwarder)
                .map(|request| request.target.as_slice()),
        )
        .collect();
    // (referenced, defined) names of each object, in parallel.
    let found: Vec<(Names<'a>, Names<'a>)> = (objects.par_iter().enumerate())
        .map(|(oi, object)| {
            let (mut referenced, mut defined) = (Vec::new(), Vec::new());
            for symbol in &object.symbols {
                if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
                    continue;
                }
                let name = object.symbol_name(symbol);
                if !wanted.contains(name) {
                    continue;
                }
                let live = match symbol.section_number {
                    0 if symbol.value == 0 => {
                        referenced.push(name);
                        false
                    }
                    IMAGE_SYM_ABSOLUTE => true,
                    // A common symbol (its value is its size).
                    0 => true,
                    // lld-link resolves `__imp_X` before /OPT:REF, so a
                    // definition GC later collects still supplies it (rustc
                    // defines its own `__imp_` pointers in NODUPLICATES
                    // COMDATs). X itself must survive: the pointer needs it.
                    number if number > 0 => {
                        (prepared.placements[oi]).get(number as usize - 1).is_some_and(|placement| {
                            if name.starts_with(b"__imp_") { !placement.discarded() } else { !placement.dropped }
                        })
                    }
                    _ => false,
                };
                if live {
                    defined.push(name);
                }
            }
            (referenced, defined)
        })
        .collect();
    for (more_referenced, more_defined) in found {
        referenced.extend(more_referenced);
        defined.extend(more_defined);
    }
    candidates.retain(|&name| {
        let target = &name[b"__imp_".len()..];
        let alias = prepared.coff_weak_by_source.contains_key(target)
            || (prepared.alternate_by_source.contains_key(target) && referenced.contains(target));
        let synthetic = matches!(
            target,
            b"__ImageBase"
                | b"___ImageBase"
                | b"__image_base__"
                | b"__CTOR_LIST__"
                | b"___CTOR_LIST__"
                | b"__DTOR_LIST__"
                | b"___DTOR_LIST__"
                | b"__RUNTIME_PSEUDO_RELOC_LIST__"
                | b"___RUNTIME_PSEUDO_RELOC_LIST__"
                | b"__RUNTIME_PSEUDO_RELOC_LIST_END__"
                | b"___RUNTIME_PSEUDO_RELOC_LIST_END__"
                | b"__guard_flags"
                | b"__guard_fids_table"
                | b"__guard_fids_count"
                | b"__guard_iat_table"
                | b"__guard_iat_count"
                | b"__guard_longjmp_table"
                | b"__guard_longjmp_count"
                | b"__guard_eh_cont_table"
                | b"__guard_eh_cont_count"
                | b"__enclave_config"
        );
        !defined.contains(name) && (defined.contains(target) || alias || synthetic)
    });
    candidates
}

/// Reserve the pointers of an lld-link-style link (`lld_link`); a
/// GNU-style one leaves `__imp_X` undefined, as GNU ld does.
pub fn reserve<'a>(
    objects: &'a [CoffObject<'a>],
    prepared: &mut Prepared<'a>,
    imports: &[ShortImport],
    lld_link: bool,
) -> Result<LocalImports<'a>> {
    let names = if lld_link { local_imports(objects, prepared, imports) } else { Vec::new() };
    if names.is_empty() {
        return Ok(LocalImports { out: None, slots: Vec::new() });
    }
    // An `/INCLUDE` of one is satisfied, as one of an import is.
    for &name in &names {
        if prepared.forced_symbols.contains(&name) {
            prepared.forced_imports.insert(name);
        }
    }
    let width: u64 = if prepared.i386 { 4 } else { 8 };
    // `.rdata` offsets are 4-aligned; room to align the pointers to 8.
    let (out, offset) = reserve_rdata(prepared, width * names.len() as u64 + width - 4)?;
    let first = offset.next_multiple_of(width);
    let slots = (names.into_iter().enumerate()).map(|(index, name)| (name, first + index as u64 * width)).collect();
    Ok(LocalImports { out: Some(out), slots })
}

impl<'a> LocalImports<'a> {
    /// Define each `__imp_X` as its pointer, and warn of each as lld-link
    /// does: for each `/INCLUDE` of it, then for each input naming it.
    pub fn resolve(
        &self,
        objects: &[CoffObject<'_>],
        prepared: &Prepared<'_>,
        symbols: &mut Symbols<'a>,
        warnings: &mut Vec<bald_pe_warning::Warning>,
    ) {
        let Some(out) = self.out else {
            return;
        };
        let rva = prepared.outsecs[out.index()].rva;
        let names: FxHashSet<&[u8]> = self.slots.iter().map(|&(name, _)| name).collect();
        let warn = |warnings: &mut Vec<bald_pe_warning::Warning>, file: &str, name: &[u8]| {
            let target = &name[b"__imp_".len()..];
            // lld-link names an alias's target, and a common's object.
            let source = (symbols.definitions.get(target)).and_then(|definition| definition.source());
            let (target, definer) = match source {
                Some((object, symbol)) => {
                    let object = &objects[object];
                    let symbol = &object.symbols[symbol];
                    (object.symbol_name(symbol), object.name.as_str())
                }
                None => (
                    target,
                    common_definer(objects, target).map_or("<internal>", |object| objects[object].name.as_str()),
                ),
            };
            warnings.push(bald_pe_warning::Warning::LocalImport {
                file: file.to_owned(),
                symbol: String::from_utf8_lossy(target).into_owned(),
                definer: definer.to_owned(),
            });
        };
        for &name in prepared.forced_symbols.iter().filter(|name| names.contains(*name)) {
            warn(warnings, "<root>", name);
        }
        for object in objects {
            let mut warned = FxHashSet::default();
            for symbol in &object.symbols {
                let name = object.symbol_name(symbol);
                if symbol.section_number == 0
                    && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                    && names.contains(name)
                    && warned.insert(name)
                {
                    warn(warnings, &object.name, name);
                }
            }
        }
        if prepared.debug_plan.as_ref().is_some_and(|debug| debug.has_pdb()) {
            symbols.local_import_publics.extend(self.slots.iter().map(|&(name, _)| name));
        }
        for &(name, offset) in &self.slots {
            symbols.replace_definition(name, Def::synthetic(rva + offset, out));
        }
    }

    /// Write each pointer, X's address, and return its base relocation.
    pub fn write(
        &self,
        file: &mut [u8],
        prepared: &Prepared<'_>,
        symbols: &Symbols<'_>,
        imports: &ImportAddresses,
        image_base: u64,
    ) -> Result<Vec<(u64, u16)>> {
        let Some(out) = self.out else {
            return Ok(Vec::new());
        };
        let context = RelocTargetContext {
            objects: &[],
            absolutes: &symbols.absolutes,
            unresolved: &symbols.unresolved,
            definitions: &symbols.definitions,
            alternate_names: &prepared.alternate_by_source,
            coff_weak: &prepared.coff_weak_by_source,
            local_rvas: &[],
            placements: &[],
            import_slot_rvas: &imports.slots,
            thunk_rvas: &imports.thunks,
        };
        let section = &prepared.outsecs[out.index()];
        let mut base_relocations = Vec::with_capacity(self.slots.len());
        for &(name, offset) in &self.slots {
            let target = &name[b"__imp_".len()..];
            let Ok(target) = resolve_name(target, &context, || None) else {
                return Err(bald_error::resolution(format!("undefined symbol `{}`", String::from_utf8_lossy(name))));
            };
            let address = if target.absolute { target.rva } else { image_base + target.rva };
            let at = usize::try_from(section.file_off + offset)?;
            let (bytes, kind) = if prepared.i386 {
                let address = u32::try_from(address).map_err(|e| int_context(e, "i386 address exceeds 32 bits"))?;
                (address.to_le_bytes().to_vec(), IMAGE_REL_BASED_HIGHLOW)
            } else {
                (address.to_le_bytes().to_vec(), IMAGE_REL_BASED_DIR64)
            };
            file.get_mut(at..at + bytes.len())
                .context("local import pointer lies outside the image")?
                .copy_from_slice(&bytes);
            // lld-link relocates every pointer, an absolute value's too.
            base_relocations.push((section.rva + offset, kind));
        }
        Ok(base_relocations)
    }
}

/// The object whose common symbol `name` the link keeps, as lld-link
/// does: the first of the largest.
fn common_definer(objects: &[CoffObject<'_>], name: &[u8]) -> Option<usize> {
    let mut best: Option<(u32, usize)> = None;
    for (oi, object) in objects.iter().enumerate() {
        for symbol in &object.symbols {
            if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                && symbol.section_number == 0
                && symbol.value != 0
                && object.symbol_name(symbol) == name
                && best.is_none_or(|(size, _)| symbol.value > size)
            {
                best = Some((symbol.value, oi));
            }
        }
    }
    best.map(|(_, oi)| oi)
}
