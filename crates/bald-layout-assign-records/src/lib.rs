//! The `.symtab` records of an image's globals, adjusted after they are
//! built: kept by `--retain-symbols-file`, typed and placed as script
//! assignments, defined at the copies a large COPY table placed, sized 0
//! for `--defsym` aliases and localized by a version script.

pub mod order;

use bald_elf_abi::Sym;
use bald_elf_types::{SHN_ABS, SHN_UNDEF, STB_GLOBAL, STB_LOCAL, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STT_TLS};
use bald_got_types::GotTarget;
use bald_input_storage::LinkStorage;
use bald_input_types::GlobalId;
use bald_layout_assign_values::{GlobalRecords, GlobalResolveContext};
use bald_layout_placement::symbol_section;
use bald_layout_types::{CopyRelocation, SymChunk};
use bald_resolve_types::{Definition, Resolution, ScriptSection};
use rustc_hash::FxHashSet;

/// Global `index`'s record, if it has one.
fn record_mut<'r>(records: &'r mut GlobalRecords<'_>, index: usize) -> Option<&'r mut Sym> {
    match records {
        GlobalRecords::General(records) => {
            records.get_mut(index).and_then(Option::as_mut).map(|record| &mut record.symbol)
        }
        GlobalRecords::Fast(records) => {
            records.get_mut(index).and_then(Option::as_mut).map(|record| &mut record.symbol)
        }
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

pub fn filter_global_records(records: &mut GlobalRecords<'_>, retain: &FxHashSet<&[u8]>, needed: &[bool]) {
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
pub(crate) fn script_symbol_records(
    records: &mut GlobalRecords<'_>,
    resolution: &Resolution<'_>,
    context: &GlobalResolveContext<'_, '_>,
) {
    for symbol in &resolution.script_symbols {
        // A zero-sized target can share its address with another section's
        // end. Borrow its actual record's owner before numeric fallback.
        let relative_section = match symbol.section {
            ScriptSection::RelativeTo(global) => record_mut(records, global.index())
                .filter(|record| record.st_shndx != SHN_UNDEF)
                .map(|record| (record.st_shndx, record.st_name)),
            ScriptSection::Evaluated | ScriptSection::Absolute => None,
        };
        let record = record_mut(records, symbol.global.index());
        let Some(record) = record.filter(|record| record.st_shndx != SHN_UNDEF) else {
            continue;
        };
        let resolver = (symbol.sym_type == STT_GNU_IFUNC)
            .then(|| context.script_ifunc_resolver(resolution.globals[symbol.global.index()].name()))
            .flatten();
        if let Some(value) = resolver {
            record.st_value = value;
            if let Some(section) = context.section_of_value(value) {
                (record.st_shndx, record.st_name) = symbol_section(section);
            }
        }
        let sym_type = if symbol.sym_type == STT_GNU_IFUNC
            && resolver.is_none()
            && context.layout().synthetic.iplt.slots.contains_key(&GotTarget::global(symbol.global))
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
                if let Some(section) = relative_section {
                    (record.st_shndx, record.st_name) = section;
                } else {
                    let value = resolution.globals[global.index()].value.resolved_value();
                    if let Some(shndx) = context.section_of_value(value) {
                        (record.st_shndx, record.st_name) = symbol_section(shndx);
                    }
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
            if !dynamic.metadata.lld {
                record.st_info = (record.st_info & 15) | (if copy.weak { STB_WEAK } else { STB_GLOBAL } << 4);
            }
            record.st_size = dynamic.metadata.dynsym_undef_overrides.get(&copy.global).map_or(size, |&(_, size)| size);
        }
    }
}

/// A `--defsym` alias is a GLOBAL symbol of size 0 in `.symtab`, as in
/// ld.bfd and lld, even when its target is weak or GNU-unique. Version-script
/// localization is applied afterward. GNU preserves displaced DSO metadata.
pub fn alias_records(records: &mut GlobalRecords<'_>, resolution: &Resolution<'_>, lld: bool) {
    for alias in &resolution.defsym_aliases {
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
    if !lld {
        for (&id, definition) in &resolution.original_script_defs {
            if let bald_resolve_types::Definition::Dynamic { sym_type, size, .. } = *definition
                && let Some(symbol) = record_mut(records, id.index())
            {
                symbol.st_size = size;
                symbol.st_info = (symbol.st_info & 0xf0) | sym_type;
            }
        }
    }
}

/// Mark the definitions the version script localizes `STB_LOCAL`.
pub(crate) fn localize_script_records(
    records: &mut GlobalRecords<'_>,
    files: &[bald_input_types::FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
    script: &bald_version_script::VersionScript,
    (cached_classes_current, hidden_local): (bool, bool),
) {
    use rayon::prelude::*;
    let globals = &resolution.globals;
    // Parse classified each defined global by its name; a definition in an
    // object without versioned names is spelled exactly as its global.
    let parsed = |index: usize, name: &[u8]| {
        if !cached_classes_current {
            return None;
        }
        let Definition::Section(origin) = globals[index].def else {
            return None;
        };
        let file = &files[origin.file.index()];
        let at = origin.sym.index().checked_sub(file.first_global)?;
        // Aliases borrow another global's definition, not its name class.
        // The dense input map proves identity without reading the strtab.
        if resolution.file_globals[origin.file.index()].get(at)?.index() != index
            || file.gsym_meta.get(at)?.len as usize != name.len()
        {
            return None;
        }
        let code = file.version_codes.get(at).copied().filter(|_| !file.versioned_globals)?;
        bald_version_script::VersionScript::decode_class(code)
    };
    let classify = |index: usize, name: &[u8]| match parsed(index, name) {
        Some(class) => {
            debug_assert_eq!(class, script.classify_global(globals, index, name, false));
            class
        }
        None => script.classify_global(globals, index, name, false),
    };
    let localize = |index: usize, symbol: &mut Sym, name: &[u8]| {
        // Compaction already makes every hidden or internal record local
        // when `hidden_local` holds, so classifying its name is wasted.
        if hidden_local && matches!(symbol.st_other & 3, 1 | 2) {
            return;
        }
        if !symbol.is_undef()
            && !resolution
                .inherited_version_nodes
                .as_ref()
                .is_some_and(|nodes| nodes.nodes.binary_search(&GlobalId::from_usize_unchecked(index)).is_ok())
            && !(script.lld
                && matches!(globals[index].def, Definition::LinkerDefined)
                && bald_resolve_types::start_stop_suffix(name).is_some())
            && !matches!(globals[index].def, Definition::Absolute { version_name: true, .. })
            && classify(index, name).is_none()
        {
            symbol.st_info = (STB_LOCAL << 4) | (symbol.st_info & 0xf);
        }
    };
    match records {
        GlobalRecords::General(records) => (records.par_iter_mut().enumerate()).for_each(|(index, record)| {
            if let Some(record) = record {
                localize(index, &mut record.symbol, record.name);
            }
        }),
        GlobalRecords::Fast(records) => (records.par_iter_mut().enumerate()).for_each(|(index, record)| {
            if let Some(record) = record {
                localize(index, &mut record.symbol, record.name);
            }
        }),
    }
}

/// LLD's canonical IFUNC is a function symbol naming its IPLT stub.
pub(crate) fn canonical_ifunc_records(
    records: &mut GlobalRecords<'_>,
    resolution: &Resolution<'_>,
    context: &GlobalResolveContext<'_, '_>,
) {
    let dynamic = context.layout().synthetic.dyn_info.as_ref().filter(|info| {
        !info.metadata.lld && !info.metadata.shared && info.layout.dt_flags_1 & bald_elf_types::DF_1_PIE == 0
    });
    let canonical = dynamic.into_iter().flat_map(|info| info.metadata.dynsyms.iter().copied().map(GotTarget::global));
    for target in context.layout().synthetic.iplt.canonical.iter().copied().filter(|_| context.lld()).chain(canonical) {
        if let GotTarget::Global(global) = target
            && let Some(record) = record_mut(records, global.index())
            && (record.sym_type() == STT_GNU_IFUNC || (context.lld() && record.sym_type() == STT_FUNC))
        {
            let value = resolution.globals[global.index()].value.resolved_value();
            if !context.layout().synthetic.iplt.canonical.contains(&target) && value == record.st_value {
                continue;
            }
            record.st_info = (record.st_info & 0xf0) | STT_FUNC;
            record.st_size = 0;
            record.st_value = value;
            if let Some(section) = context.section_of_value(record.st_value) {
                (record.st_shndx, record.st_name) = symbol_section(section);
            }
        }
    }
}

/// Final .symtab spelling and binding; dynamic version tables keep versions.
#[inline]
pub fn symtab_record(symbol: Sym, name: &[u8], local: bool, lld: bool) -> (Sym, &[u8]) {
    symtab_record_unless(symbol, name, local, lld, || false)
}

/// GNU keeps hidden definitions global unless dynamic exports localize them.
#[inline]
pub fn symtab_local(symbol: &Sym, name: &[u8], lld: bool, localize_hidden: bool) -> bool {
    if !lld && !localize_hidden && symbol.binding() != STB_LOCAL && name != b"_GLOBAL_OFFSET_TABLE_" {
        false
    } else {
        bald_layout_symbol_range::is_local_record(symbol, name)
    }
}

/// BFD clears ELF visibility when a definition is made local.
#[inline]
pub fn symtab_visibility(mut symbol: Sym, lld: bool, local: bool) -> Sym {
    if !lld && local {
        symbol.st_other &= !3;
    }
    symbol
}

/// Preserve a synthetic literal name; ask its identity only after finding `@`.
#[inline]
pub fn symtab_record_unless(
    mut symbol: Sym,
    name: &[u8],
    local: bool,
    lld: bool,
    keep_name: impl FnOnce() -> bool,
) -> (Sym, &[u8]) {
    if local {
        symbol.st_info = (STB_LOCAL << 4) | (symbol.st_info & 0xf);
    }
    // LLD truncates every versioned name, an import's included.
    let name = if lld
        && let Some(at) = bald_byte_search::find(b'@', name)
        && !keep_name()
    {
        &name[..at]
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
    match records {
        GlobalRecords::General(records) => version_names_for(records, metadata, storage, |record| &mut record.name),
        GlobalRecords::Fast(records) => version_names_for(records, metadata, storage, |record| &mut record.name),
    }
}

fn version_names_for<'link, T>(
    records: &mut [Option<T>],
    metadata: &bald_layout_types::DynamicMetadata,
    storage: &'link bald_input_storage::LinkStorage,
    mut record_name: impl for<'r> FnMut(&'r mut T) -> &'r mut &'link [u8],
) {
    if records.is_empty() {
        return;
    }
    // Version builders assign dense indices; resizing also covers sparse
    // indices without a separate maximum-index walk on the common path.
    let count = metadata.verdefs.len() + metadata.verneeds.iter().map(|need| need.auxes.len()).sum::<usize>() + 2;
    let mut versions = vec![None; count];
    for auxiliary in metadata.verneeds.iter().flat_map(|need| &need.auxes) {
        let tail = &metadata.dynstr[auxiliary.name.index()..];
        let size = spelling_delimiter(0, tail).unwrap_or(tail.len());
        let index = usize::from(auxiliary.index);
        if index >= versions.len() {
            versions.resize(index + 1, None);
        }
        versions[index] = Some(&tail[..size]);
    }
    storage.with_arena(|arena| {
        // Fill bounded chunks without a preliminary symbol/version walk.
        // Skewed version lengths cannot inflate an upper-bound reservation.
        let mut remaining = arena.alloc(4096);
        for (global, &version) in metadata.dynsyms.iter().zip(metadata.versym.iter().skip(1)) {
            let version = version & 0x7fff;
            let Some(Some(version)) = versions.get(usize::from(version)) else {
                continue;
            };
            let name = records.get_mut(global.index()).and_then(Option::as_mut).map(&mut record_name);
            let Some(name) = name.filter(|name| spelling_delimiter(b'@', name).is_none()) else {
                continue;
            };
            let length = name
                .len()
                .checked_add(1)
                .and_then(|length| length.checked_add(version.len()))
                .expect("symbol spelling exceeds address space");
            if remaining.len() < length {
                remaining = arena.alloc(length.max(4096));
            }
            let (bytes, rest) = remaining.split_at_mut(length);
            remaining = rest;
            *name = {
                let (base, suffix) = bytes.split_at_mut(name.len());
                copy_spelling(base, name);
                let (separator, suffix) = suffix.split_first_mut().expect("symbol version has a separator");
                *separator = b'@';
                copy_spelling(suffix, version);
                &*bytes
            };
        }
    });
}

// Identifiers usually end within eight bytes; avoid dispatching a tiny search.
#[inline]
fn spelling_delimiter(needle: u8, bytes: &[u8]) -> Option<usize> {
    let prefix = bytes.len().min(8);
    bytes[..prefix]
        .iter()
        .position(|&byte| byte == needle)
        .or_else(|| bald_byte_search::find(needle, &bytes[prefix..]).map(|at| prefix + at))
}

// Tiny symbol/version identifiers need no out-of-line dynamic-length memcpy.
#[inline]
fn copy_spelling(destination: &mut [u8], source: &[u8]) {
    let length = source.len();
    assert_eq!(destination.len(), length);
    match length {
        0 => {}
        1 => destination[0] = source[0],
        2 => destination.copy_from_slice(source),
        3 => {
            destination[..2].copy_from_slice(&source[..2]);
            destination[2] = source[2];
        }
        4 => destination.copy_from_slice(source),
        5..=8 => {
            destination[..4].copy_from_slice(&source[..4]);
            destination[length - 4..].copy_from_slice(&source[length - 4..]);
        }
        _ => destination.copy_from_slice(source),
    }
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
    if !context.lld()
        && let Some(dynamic) = &context.layout().synthetic.dyn_info
    {
        for (&id, &(kind, size)) in &dynamic.metadata.dynsym_undef_overrides {
            if matches!(resolution.globals[id.index()].def, Definition::Section(_))
                && let Some(record) = record_mut(records, id.index())
            {
                record.st_info = (record.st_info & 0xf0) | kind as u8;
                if record.st_size == 0 {
                    record.st_size = size;
                }
            }
        }
    }
    if !context.layout().synthetic.iplt.keys.is_empty() {
        canonical_ifunc_records(records, resolution, context);
    }
}

/// Metadata anchors exist even without a reference in an input object.
pub fn metadata_locals(
    context: &GlobalResolveContext<'_, '_>,
    resolution: &Resolution<'_>,
    indices: &[u32],
    want_got: bool,
) -> Vec<(Sym, &'static [u8])> {
    let layout = context.layout();
    let dynamic = layout.synthetic.dyn_info.as_ref().map(|d| d.layout.dynamic_sec);
    let got = want_got
        .then(|| {
            layout.synthetic.got_sec.or_else(|| {
                layout
                    .synthetic
                    .dyn_info
                    .as_ref()
                    .and_then(|d| d.layout.plt.entries().map(|p| p.got).or(d.layout.plt.reserved()))
            })
        })
        .flatten();
    let mut records = Vec::new();
    for (name, section, value) in [
        (b"_DYNAMIC".as_slice(), dynamic, dynamic.map(|s| layout.sections.outsecs[s].addr).unwrap_or(0)),
        (b"_GLOBAL_OFFSET_TABLE_".as_slice(), got, layout.synthetic.got_base),
        (
            b"__GNU_EH_FRAME_HDR".as_slice(),
            (!context.lld()).then_some(layout.synthetic.eh_hdr_sec).flatten(),
            layout.synthetic.eh_hdr_sec.map_or(0, |section| layout.sections.outsecs[section].addr),
        ),
        (
            b"_PROCEDURE_LINKAGE_TABLE_".as_slice(),
            (!context.lld()
                && layout.synthetic.dyn_info.as_ref().is_some_and(|info| info.metadata.arch.gnu_plt_symbol()))
            .then(|| layout.synthetic.dyn_info.as_ref().and_then(|info| info.layout.plt.entries().map(|p| p.code)))
            .flatten(),
            layout
                .synthetic
                .dyn_info
                .as_ref()
                .and_then(|info| info.layout.plt.entries())
                .map_or(0, |p| layout.sections.outsecs[p.code].addr),
        ),
    ] {
        let Some(section) = section else { continue };
        if resolution.lookup(name).is_some() {
            continue;
        }
        let (shndx, extra) = symbol_section(indices[section.index()]);
        records.push((
            Sym {
                st_name: extra,
                st_info: if context.lld() || name == b"__GNU_EH_FRAME_HDR" { 0 } else { bald_elf_types::STT_OBJECT },
                st_other: if context.lld() { 2 } else { 0 },
                st_shndx: shndx,
                st_value: value,
                st_size: 0,
            },
            name,
        ));
    }
    records
}

/// Archive exclusion changes binding, while the symbol retains merged visibility.
pub fn localize_excluded_records(records: &mut GlobalRecords<'_>, resolution: &Resolution<'_>) {
    let Some(visibility) = &resolution.excluded_visibility else { return };
    let restore = |symbol: &mut Sym, visibility| {
        symbol.st_info = (STB_LOCAL << 4) | (symbol.st_info & 15);
        symbol.st_other = (symbol.st_other & !3) | visibility;
    };
    match records {
        GlobalRecords::General(records) => {
            for &(id, visibility) in visibility.iter() {
                if let Some(Some(record)) = records.get_mut(id.index()) {
                    restore(&mut record.symbol, visibility);
                }
            }
        }
        GlobalRecords::Fast(records) => {
            for &(id, visibility) in visibility.iter() {
                if let Some(Some(record)) = records.get_mut(id.index()) {
                    restore(&mut record.symbol, visibility);
                }
            }
        }
    }
}

/// GNU localizes hidden definitions requested for dynamic export individually.
pub fn localize_export_records(
    records: &mut GlobalRecords<'_>,
    files: &[bald_input_types::FileRef<'_>],
    resolution: &Resolution<'_>,
    (script, list): (Option<&bald_version_script::VersionScript>, Option<&bald_version_script::DynamicList>),
    (lld, dynamic, hidden_calls): (bool, bool, bool),
    cached_classes_current: bool,
) {
    if (lld || dynamic)
        && let Some(script) = script
    {
        // LLD symbol tables make hidden/internal records local by visibility
        // alone; only GNU hidden-call nomination reads their binding first.
        let hidden_local = lld && !hidden_calls;
        localize_script_records(records, files, resolution, script, (cached_classes_current, hidden_local));
    }
    if !lld
        && dynamic
        && let Some(list) = list
    {
        let localize = |symbol: &mut Sym, name: &[u8]| {
            if !symbol.is_undef()
                && matches!(symbol.st_other & 3, 1 | 2)
                && list.matches(name, matches!(symbol.sym_type(), bald_elf_types::STT_OBJECT | STT_TLS))
            {
                symbol.st_info = (STB_LOCAL << 4) | (symbol.st_info & 15);
            }
        };
        match records {
            GlobalRecords::General(records) => {
                for record in records.iter_mut().flatten() {
                    localize(&mut record.symbol, record.name);
                }
            }
            GlobalRecords::Fast(records) => {
                for record in records.iter_mut().flatten() {
                    localize(&mut record.symbol, record.name);
                }
            }
        }
    }
}

pub fn claim_veneers<'link>(
    storage: &'link LinkStorage,
    globals: &mut [(Sym, &'link [u8])],
    locals: &mut SymChunk<'link>,
    indices: &mut &'link [u32],
    emit_relocs: bool,
) {
    let veneers: rustc_hash::FxHashMap<&[u8], Sym> = locals
        .iter()
        .filter(|(sym, name)| sym.st_info & 0xf == 2 && !name.starts_with(b"$"))
        .map(|&(sym, name)| (name, sym))
        .collect();
    let mut claimed = FxHashSet::default();
    for (sym, name) in globals.iter_mut() {
        if let Some(veneer) = veneers.get(name) {
            sym.st_value = veneer.st_value;
            sym.st_shndx = veneer.st_shndx;
            sym.st_name = veneer.st_name;
            sym.st_size = veneer.st_size;
            claimed.insert(*name);
        }
    }
    if emit_relocs || claimed.is_empty() {
        return;
    }
    let keep: Vec<bool> = locals.iter().map(|(_, name)| !claimed.contains(name)).collect();
    let kept: Vec<(Sym, &'link [u8])> =
        locals.iter().zip(&keep).filter_map(|(local, &keep)| keep.then_some(*local)).collect();
    // SAFETY: metadata teardown drops owned containers without reading borrowed input.
    *locals = unsafe { storage.retain_borrowed(kept) }.as_slice();
    if !indices.is_empty() {
        let kept: Vec<u32> = indices.iter().zip(&keep).filter_map(|(&index, &keep)| keep.then_some(index)).collect();
        *indices = storage.retain(kept).as_slice();
    }
}

pub fn ordered_records<'a, T: Copy + Send + Sync>(
    records: &'a [Option<T>],
    indices: &[usize],
) -> std::borrow::Cow<'a, [Option<T>]> {
    use rayon::prelude::*;
    if indices.is_empty() {
        std::borrow::Cow::Borrowed(records)
    } else {
        std::borrow::Cow::Owned(indices.par_iter().with_min_len(4096).map(|&i| records[i]).collect())
    }
}

/// Serial mention ordering avoids worker overhead on small links.
#[inline]
pub(crate) fn first_mentions(resolution: &Resolution<'_>) -> Vec<usize> {
    let mut seen = vec![false; resolution.globals.len()];
    let mut ordered = Vec::with_capacity(seen.len());
    for id in resolution.file_globals.iter().flat_map(|ids| ids.iter()) {
        if !std::mem::replace(&mut seen[id.index()], true) {
            ordered.push(id.index());
        }
    }
    ordered.extend((0..seen.len()).filter(|&i| !seen[i]));
    ordered
}

/// Preserve the precomputed first-mention ranks when available.
#[inline]
pub(crate) fn ranked_mentions(resolution: &Resolution<'_>) -> Vec<usize> {
    let ranks = &resolution.lld_symbol_ranks;
    if ranks.len() >= 1 << 16 {
        use rayon::prelude::*;
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        // Millions of globals: invert in parallel. Each rank's last index
        // wins, as in the serial loop below: one more than it, or 0.
        let len = resolution.globals.len();
        let slots: Vec<AtomicUsize> = (0..len).into_par_iter().map(|_| AtomicUsize::new(0)).collect();
        ranks.par_iter().enumerate().filter(|&(_, &rank)| rank < len).for_each(|(index, &rank)| {
            slots[rank].fetch_max(index + 1, Relaxed);
        });
        let mut ordered: Vec<usize> =
            slots.into_par_iter().map(AtomicUsize::into_inner).filter(|&at| at != 0).map(|at| at - 1).collect();
        ordered.par_extend(ranks.par_iter().enumerate().filter(|&(_, &rank)| rank >= len).map(|(index, _)| index));
        return ordered;
    }
    let mut ordered = vec![usize::MAX; resolution.globals.len()];
    let mut tail = Vec::new();
    for (index, &rank) in resolution.lld_symbol_ranks.iter().enumerate() {
        if rank < ordered.len() {
            ordered[rank] = index;
        } else {
            tail.push(index);
        }
    }
    ordered.retain(|&index| index != usize::MAX);
    ordered.extend(tail);
    ordered
}

/// Apply sparse GNU PIE call facts while records still use global identities.
pub fn localize_call_records(
    records: &mut GlobalRecords<'_>,
    calls: Option<&mut Vec<(GlobalId, bald_input_types::InputSymbolId, bool)>>,
    fixed: bool,
) {
    let Some(calls) = calls else { return };
    // Snapshot nomination before any duplicate caller makes the record local.
    for (id, _, forced) in calls.iter_mut() {
        *forced = fixed || record_mut(records, id.index()).is_some_and(|symbol| symbol.binding() == STB_LOCAL);
    }
    for (id, _, _) in calls.iter() {
        if let Some(symbol) = record_mut(records, id.index())
            && !symbol.is_undef()
            && matches!(symbol.st_other & 3, 1 | 2)
        {
            symbol.st_info = (STB_LOCAL << 4) | (symbol.st_info & 15);
        }
    }
}
