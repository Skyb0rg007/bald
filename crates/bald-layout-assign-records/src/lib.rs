//! The `.symtab` records of an image's globals, adjusted after they are
//! built: kept by `--retain-symbols-file`, typed and placed as script
//! assignments, defined at the copies a large COPY table placed, sized 0
//! for `--defsym` aliases and localized by a version script.

use bald_elf_abi::Sym;
use bald_elf_types::{SHN_ABS, SHN_UNDEF, STB_GLOBAL, STB_LOCAL, STT_FUNC, STT_GNU_IFUNC, STT_TLS};
use bald_got_types::GotTarget;
use bald_input_types::GlobalId;
use bald_layout_assign_values::{GlobalRecords, GlobalResolveContext};
use bald_layout_placement::symbol_section;
use bald_layout_types::CopyRelocation;
use bald_resolve_types::{Definition, Resolution, ScriptSection};
use rustc_hash::FxHashSet;

/// Global `index`'s record, if it has one.
fn record_mut<'r>(records: &'r mut GlobalRecords<'_>, index: usize) -> Option<&'r mut Sym> {
    match records {
        GlobalRecords::General(records) => records
            .get_mut(index)
            .and_then(Option::as_mut)
            .map(|record| &mut record.symbol),
        GlobalRecords::Fast(records) => records
            .get_mut(index)
            .and_then(Option::as_mut)
            .map(|record| &mut record.symbol),
    }
}

#[inline]
fn filter_slice<T>(records: &mut [Option<T>], keep: impl Fn(usize, &T) -> bool) {
    for (index, record) in records.iter_mut().enumerate() {
        if record.as_ref().is_some_and(|record| !keep(index, record)) {
            *record = None;
        }
    }
}

pub fn filter_global_records(
    records: &mut GlobalRecords<'_>,
    retain: &FxHashSet<&[u8]>,
    needed: &[bool],
) {
    // Undefined ones too: the file lists the imports .symtab keeps, as in
    // lld and Mold.
    match records {
        GlobalRecords::General(records) => filter_slice(records, |index, record| {
            retain.contains(record.name) || needed.get(index).copied().unwrap_or(false)
        }),
        GlobalRecords::Fast(records) => filter_slice(records, |index, record| {
            retain.contains(record.name) || needed.get(index).copied().unwrap_or(false)
        }),
    }
}

/// Give the `.symtab` records of script assignments outside SECTIONS the
/// type and section the reference linker gives them (see
/// `Resolution::script_symbols`); .dynsym reads the same table.
pub fn script_symbol_records(
    records: &mut GlobalRecords<'_>,
    resolution: &Resolution<'_>,
    context: &GlobalResolveContext<'_, '_>,
) {
    for symbol in &resolution.script_symbols {
        let record = record_mut(records, symbol.global.index());
        let Some(record) = record.filter(|record| record.st_shndx != SHN_UNDEF) else {
            continue;
        };
        let sym_type = if symbol.sym_type == STT_GNU_IFUNC
            && context
                .layout()
                .synthetic
                .iplt
                .slots
                .contains_key(&GotTarget::global(symbol.global))
        {
            STT_FUNC
        } else {
            symbol.sym_type
        };
        record.st_info = (record.st_info & 0xf0) | sym_type;
        if symbol.sym_type == STT_GNU_IFUNC && sym_type == STT_FUNC {
            if let Some(shndx) = context.section_of_value(record.st_value) {
                (record.st_shndx, record.st_name) = symbol_section(shndx);
            }
            continue;
        }
        // A thread-local's value is its offset in the TLS segment, as for
        // the thread-local it names.
        if symbol.sym_type == STT_TLS {
            record.st_value = record.st_value.wrapping_sub(context.tls_vaddr());
        }
        match symbol.section {
            ScriptSection::Evaluated => {}
            // `st_name` carries the extended section index until the
            // records are written (see `symbol_section`).
            ScriptSection::Absolute => (record.st_shndx, record.st_name) = (SHN_ABS, 0),
            ScriptSection::RelativeTo(global) => {
                // The evaluated record already names the TLS output. Its base's
                // numeric value is a TLS offset, outside the VMA interval index.
                if resolution.globals[global.index()].tls != 0 {
                    continue;
                }
                let value = resolution.globals[global.index()].value.resolved_value();
                if let Some(shndx) = context.section_of_value(value) {
                    (record.st_shndx, record.st_name) = symbol_section(shndx);
                }
            }
        }
    }
}

/// Define in `.symtab` the imports a large COPY table placed, which the
/// resolver left undefined (see `assign_bulk_copies`), as their copies are
/// in `.dynsym`.
pub fn bulk_copy_records(
    records: &mut GlobalRecords<'_>,
    resolution: &Resolution<'_>,
    context: &GlobalResolveContext<'_, '_>,
    copies: &[CopyRelocation],
) {
    let Some(dynamic) = &context.layout().synthetic.dyn_info else {
        return;
    };
    let outsecs = &context.layout().sections.outsecs;
    for copy in copies.iter().rev() {
        let Definition::Dynamic { size, .. } = resolution.globals[copy.global.index()].def else {
            continue;
        };
        if dynamic.plt_addr(outsecs, copy.global).is_some() {
            continue;
        }
        let record = record_mut(records, copy.global.index());
        if let Some(record) = record
            && let Some(shndx) = context.section_of_value(copy.address)
        {
            (record.st_shndx, record.st_name) = symbol_section(shndx);
            record.st_value = copy.address;
            record.st_size = dynamic
                .metadata
                .dynsym_undef_overrides
                .get(&copy.global)
                .map_or(size, |&(_, size)| size);
        }
    }
}

/// A `--defsym` alias is a GLOBAL symbol of size 0 in `.symtab`, as in
/// ld.bfd and lld, even when its target is weak or GNU-unique. Version-script
/// localization is applied afterward.
pub fn alias_records(records: &mut GlobalRecords<'_>, aliases: &[GlobalId]) {
    for alias in aliases {
        let symbol = record_mut(records, alias.index());
        if let Some(symbol) = symbol {
            symbol.st_size = 0;
            symbol.st_info = (STB_GLOBAL << 4) | (symbol.st_info & 0xf);
        }
        // The alias borrows its target's definition, but its size is fixed.
        // Recording that origin would redirect the target's size repairs here.
        if let GlobalRecords::General(records) = records
            && let Some(Some(record)) = records.get_mut(alias.index())
        {
            record.origin = None;
        }
    }
}

/// Mark the definitions the version script localizes `STB_LOCAL`.
pub fn localize_script_records(
    records: &mut GlobalRecords<'_>,
    resolution: &bald_resolve_types::Resolution<'_>,
    script: &bald_version_script::VersionScript,
) {
    use rayon::prelude::*;
    let globals = &resolution.globals;
    let localize = |index: usize, symbol: &mut Sym, name: &[u8]| {
        if !symbol.is_undef()
            && !resolution
                .inherited_version_nodes
                .as_ref()
                .is_some_and(|nodes| {
                    nodes
                        .nodes
                        .binary_search(&GlobalId::from_usize_unchecked(index))
                        .is_ok()
                })
            && !(script.lld
                && matches!(globals[index].def, Definition::LinkerDefined)
                && bald_resolve_types::start_stop_suffix(name).is_some())
            && !matches!(
                globals[index].def,
                Definition::Absolute {
                    version_name: true,
                    ..
                }
            )
            && script
                .classify_global(globals, index, name, false)
                .is_none()
        {
            symbol.st_info = (STB_LOCAL << 4) | (symbol.st_info & 0xf);
        }
    };
    match records {
        GlobalRecords::General(records) => {
            (records.par_iter_mut().enumerate()).for_each(|(index, record)| {
                if let Some(record) = record {
                    localize(index, &mut record.symbol, record.name);
                }
            })
        }
        GlobalRecords::Fast(records) => {
            (records.par_iter_mut().enumerate()).for_each(|(index, record)| {
                if let Some(record) = record {
                    localize(index, &mut record.symbol, record.name);
                }
            })
        }
    }
}

/// LLD's canonical IFUNC is a function symbol naming its IPLT stub.
pub fn canonical_ifunc_records(
    records: &mut GlobalRecords<'_>,
    resolution: &Resolution<'_>,
    context: &GlobalResolveContext<'_, '_>,
) {
    let dynamic = context.layout().synthetic.dyn_info.as_ref().filter(|info| {
        !info.metadata.lld
            && !info.metadata.shared
            && info.layout.dt_flags_1 & bald_elf_types::DF_1_PIE == 0
    });
    let canonical = dynamic
        .into_iter()
        .flat_map(|info| info.metadata.dynsyms.iter().copied().map(GotTarget::global));
    for target in context
        .layout()
        .synthetic
        .iplt
        .canonical
        .iter()
        .copied()
        .chain(canonical)
    {
        if let GotTarget::Global(global) = target
            && let Some(record) = record_mut(records, global.index())
            && record.sym_type() == STT_GNU_IFUNC
        {
            let value = resolution.globals[global.index()].value.resolved_value();
            if !context.layout().synthetic.iplt.canonical.contains(&target)
                && value == record.st_value
            {
                continue;
            }
            record.st_info = (record.st_info & 0xf0) | STT_FUNC;
            record.st_value = value;
            if let Some(section) = context.section_of_value(record.st_value) {
                (record.st_shndx, record.st_name) = symbol_section(section);
            }
        }
    }
}

/// Final .symtab spelling and binding; dynamic version tables keep versions.
#[inline]
pub fn symtab_record(mut symbol: Sym, name: &[u8], local: bool, lld: bool) -> (Sym, &[u8]) {
    if local {
        symbol.st_info = (STB_LOCAL << 4) | (symbol.st_info & 0xf);
    }
    let name = if lld && symbol.st_shndx != SHN_UNDEF {
        &name[..name
            .iter()
            .position(|&byte| byte == b'@')
            .unwrap_or(name.len())]
    } else {
        name
    };
    (symbol, name)
}

/// GNU static symbol tables spell imported definitions with their bound version.
pub fn imported_version_names<'link>(
    records: &mut GlobalRecords<'link>,
    dynamic: &bald_layout_types::DynInfo,
    storage: &'link bald_input_storage::LinkStorage,
) {
    let metadata = &dynamic.metadata;
    if metadata.lld || metadata.verneeds.is_empty() {
        return;
    }
    let count = metadata
        .verneeds
        .iter()
        .flat_map(|need| &need.auxes)
        .map(|aux| usize::from(aux.index) + 1)
        .max()
        .unwrap_or(0);
    let mut versions = vec![None; count];
    for auxiliary in metadata.verneeds.iter().flat_map(|need| &need.auxes) {
        let tail = &metadata.dynstr[auxiliary.name.index()..];
        let size = tail
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(tail.len());
        versions[usize::from(auxiliary.index)] = Some(&tail[..size]);
    }
    let suffix_bytes: usize = metadata
        .versym
        .iter()
        .filter_map(|version| {
            versions
                .get(usize::from(version & 0x7fff))
                .copied()
                .flatten()
        })
        .map(|version| version.len() + 1)
        .sum();
    storage.with_arena(|arena| {
        // Every bare base spelling is already present in dynstr. Packing
        // suffixes here avoids a separate arena reservation for each name.
        let mut remaining = arena.alloc(metadata.dynstr.len() + suffix_bytes);
        for (index, global) in metadata.dynsyms.iter().enumerate() {
            let version = metadata.versym.get(index + 1).copied().unwrap_or(0) & 0x7fff;
            let Some(Some(version)) = versions.get(usize::from(version)) else {
                continue;
            };
            let name = match records {
                GlobalRecords::General(records) => records
                    .get_mut(global.index())
                    .and_then(Option::as_mut)
                    .map(|record| &mut record.name),
                GlobalRecords::Fast(records) => records
                    .get_mut(global.index())
                    .and_then(Option::as_mut)
                    .map(|record| &mut record.name),
            };
            let Some(name) = name.filter(|name| !name.contains(&b'@')) else {
                continue;
            };
            let length = name.len() + 1 + version.len();
            let (bytes, rest) = remaining.split_at_mut(length);
            remaining = rest;
            *name = {
                bytes[..name.len()].copy_from_slice(name);
                bytes[name.len()] = b'@';
                bytes[name.len() + 1..].copy_from_slice(version);
                &*bytes
            };
        }
    });
}

/// Finalize the symbol records while assignment still owns the prepared layout.
pub fn finish_records<'link>(
    records: &mut GlobalRecords<'link>,
    resolution: &Resolution<'link>,
    context: &GlobalResolveContext<'_, 'link>,
) {
    if !resolution.script_symbols.is_empty() {
        script_symbol_records(records, resolution, context);
    }
    if !context.layout().synthetic.iplt.keys.is_empty() {
        canonical_ifunc_records(records, resolution, context);
    }
}
