use anyhow::{Result, bail};
use bald_arithmetic::align_up_pow2 as align_up;
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_UNDEFINED,
    SymbolId,
};
use bald_pe_names::names::NameMap;
use bald_pe_section_plan::SectionPlan;
use bald_pe_write_plan::OutSec;
use bald_pe_write_types::OutputSectionId;
use rustc_hash::{FxHashMap, FxHashSet};
pub struct SymbolPlan<'a> {
    pub defined: NameMap<'a, ()>,
    pub absolute_names: FxHashSet<&'a [u8]>,
    pub directive_aliases: Vec<(&'a [u8], &'a [u8])>,
    pub alternate_by_source: FxHashMap<&'a [u8], &'a [u8]>,
    pub weak_aliases: Vec<(&'a [u8], &'a [u8])>,
    pub local_weak: Vec<bald_pe_weak::Alias<'a>>,
    pub coff_weak_by_source: FxHashMap<&'a [u8], &'a [u8]>,
    pub ctor_list_out: Option<OutputSectionId>,
    pub dtor_list_out: Option<OutputSectionId>,
    pub common_place: FxHashMap<&'a [u8], u64>,
    pub common_out: Option<OutputSectionId>,
    /// Each common symbol's (offset, size) in `common_out`.
    pub common_spans: Vec<(u64, u64)>,
}
/// What lld-link's symbol table holds besides the objects' own symbols
/// when it applies `/ALTERNATENAME` (see [`one_hop_alternate_names`]).
#[derive(Clone, Copy)]
pub struct OneHop<'r> {
    /// Names lld-link adds as undefined references: the entry point and
    /// the local export targets.
    pub roots: &'r [&'r [u8]],
    /// The selected import-library members, whose names an import library
    /// holds as lazy symbols.
    pub imports: &'r [ShortImport],
}
/// `one_hop`: apply `/ALTERNATENAME` as lld-link does (see
/// [`one_hop_alternate_names`]) rather than following every chain.
/// `stdcall`: select the driver's common alignment and MinGW list policy.
pub fn plan<'a>(
    objects: &'a [CoffObject<'a>],
    script: Option<&'a bald_script_sections::Sections>,
    sections: &mut SectionPlan<'a>,
    one_hop: Option<OneHop<'_>>,
    stdcall: bald_pe_write_types::StdcallExports,
    (prefer_nonzero_weak, mingw_driver, leading_underscore): (bool, bool, bool),
) -> Result<SymbolPlan<'a>> {
    let bald_pe_symbol_declarations::Definitions {
        mut defined,
        ctor: references_ctor_list,
        dtor: references_dtor_list,
        absolutes: absolute_names,
        header_refs,
    } = bald_pe_symbol_declarations::collect(
        objects,
        &sections.placements,
        |oi, si, name| sections.comdats[oi][si].is_some_and(|role| role.replaces_name(name)),
        !stdcall.msvc || stdcall.mingw,
        mingw_driver,
        leading_underscore,
    );
    if let Some(script) = script {
        for command in script.commands() {
            match command {
                bald_script_sections::Command::Assign(a) if !a.is_dot() && !a.provide => {
                    defined.insert(a.name.as_bytes(), ());
                }
                bald_script_sections::Command::Output(output) => {
                    for body in &output.body {
                        if let bald_script_sections::SecCommand::Assign(a) = body
                            && !a.is_dot()
                            && !a.provide
                        {
                            defined.insert(a.name.as_bytes(), ());
                        }
                    }
                }
                bald_script_sections::Command::Assign(_)
                | bald_script_sections::Command::Discard(_)
                | bald_script_sections::Command::Assert(..) => {}
            }
        }
    }
    let mut directive_aliases = bald_coff::alternate_names(objects)?;
    let mut choices = bald_pe_weak::Selection::default();
    for (oi, object) in objects.iter().enumerate() {
        for index in 0..object.symbols.len() {
            if let Some(alias) = bald_pe_weak::Alias::at(object, oi, index)? {
                choices.insert::<true>(objects, alias, prefer_nonzero_weak);
            }
        }
    }
    let weak_aliases = choices.ordered;
    let local_weak = choices.local;
    let coff_weak_by_source = choices.names;
    // GNU/MinGW runtime lists need sentinels even when empty; i386 uses decorated 4-byte lists.
    let i386 = objects
        .iter()
        .any(|object| object.header.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386);
    let (ctor, dtor): (&'static [u8], &'static [u8]) = if i386 {
        (b"___CTOR_LIST__", b"___DTOR_LIST__")
    } else {
        (b"__CTOR_LIST__", b"__DTOR_LIST__")
    };
    let width = if i386 { 4 } else { 8 };
    // MinGW's lists are linker-defined, ahead of libgcc's .bss fallbacks.
    // MSVC links retain explicit definitions; GNU scripts supply the lists.
    let linker_lists = stdcall.msvc && stdcall.mingw;
    let ctor_needed = !script.is_some_and(|s| s.commands().iter().filter_map(bald_script_sections::Command::output).any(|o| o.body.iter().any(|b| matches!(b, bald_script_sections::SecCommand::Assign(a) if a.name.as_bytes()==ctor))))
        && (!stdcall.msvc || stdcall.mingw)
        && (references_ctor_list || linker_lists && defined.contains_key(ctor));
    let dtor_needed = !script.is_some_and(|s| s.commands().iter().filter_map(bald_script_sections::Command::output).any(|o| o.body.iter().any(|b| matches!(b, bald_script_sections::SecCommand::Assign(a) if a.name.as_bytes()==dtor))))
        && (!stdcall.msvc || stdcall.mingw)
        && (references_dtor_list || linker_lists && defined.contains_key(dtor));
    let ctor_list_out = (ctor_needed
        && (linker_lists
            || !stdcall.msvc
            || !(defined.contains_key(ctor) || absolute_names.contains(ctor))))
    .then(|| synthesize_runtime_list(sections, &mut defined, b".ctors", ctor, width))
    .flatten();
    let dtor_list_out = (dtor_needed
        && (linker_lists
            || !stdcall.msvc
            || !(defined.contains_key(dtor) || absolute_names.contains(dtor))))
    .then(|| synthesize_runtime_list(sections, &mut defined, b".dtors", dtor, width))
    .flatten();
    let (common_place, common_out, common_spans) = allocate_commons(
        objects,
        sections,
        &mut defined,
        script.and_then(bald_script_sections::Sections::common_place),
        if stdcall.msvc { 32 } else { 16 },
    )?;
    if let Some(one_hop) = one_hop {
        one_hop_alternate_names(
            objects,
            &mut directive_aliases,
            (&defined, &coff_weak_by_source),
            one_hop,
        );
    }
    if header_refs & 1 != 0 {
        directive_aliases.push((b"__image_base__", b"__ImageBase"));
    }
    if i386 || header_refs & 2 != 0 {
        directive_aliases.push((b"___ImageBase", b"__ImageBase"));
    }
    // BFD supplies both C-prefix spellings of the runtime lists.
    if !stdcall.msvc {
        if ctor_list_out.is_some() {
            directive_aliases.push((
                if i386 {
                    b"__CTOR_LIST__"
                } else {
                    b"___CTOR_LIST__"
                },
                ctor,
            ));
        }
        if dtor_list_out.is_some() {
            directive_aliases.push((
                if i386 {
                    b"__DTOR_LIST__"
                } else {
                    b"___DTOR_LIST__"
                },
                dtor,
            ));
        }
    }
    let alternate_by_source = directive_aliases.iter().copied().collect();
    Ok(SymbolPlan {
        defined,
        absolute_names,
        directive_aliases,
        alternate_by_source,
        weak_aliases,
        local_weak,
        coff_weak_by_source,
        ctor_list_out,
        dtor_list_out,
        common_place,
        common_out,
        common_spans,
    })
}
/// An IMPORT_OBJECT_CONST member (a `.def` file's `CONSTANT` export)
/// defines its bare name as the address slot, like `__imp_` (lld-link's
/// DefinedImportData for both): the bare name of each such import nothing
/// else defines is an alias of its `__imp_` name. Such members are rare,
/// and these few names live as long as the link.
pub fn constant_import_aliases<'a>(
    imports: &[ShortImport],
    defined: &NameMap<'a, ()>,
    alternate_by_source: &mut FxHashMap<&'a [u8], &'a [u8]>,
) {
    for import in imports {
        if import.import_type != bald_coff_archive::IMPORT_TYPE_CONST
            || defined.contains_key(import.name.as_slice())
        {
            continue;
        }
        let name: &'a [u8] = Box::leak(import.name.as_slice().into());
        let slot: &'a [u8] = Box::leak([b"__imp_", name].concat().into_boxed_slice());
        alternate_by_source.insert(name, slot);
    }
}
/// lld-link 23 applies the `/ALTERNATENAME:from=to` pairs in byte order of
/// `from`, giving an undefined `from` its fallback only when `to` is by then
/// in the symbol table as something other than a bare undefined name, and
/// repeats the pass only after one loads an archive member. So a chain `a=b`,
/// `b=c` leaves `a` undefined unless `b` is referenced and sorts first, or
/// applying `b=c` pulled `c` from an archive. Only a `to` that is itself an
/// alias source tells this from following the chain; drop such pairs that
/// lld-link would leave unapplied, and the pairs from a name an import
/// library supplies.
fn one_hop_alternate_names<'a>(
    objects: &'a [CoffObject<'a>],
    aliases: &mut Vec<(&'a [u8], &'a [u8])>,
    (defined, coff_weak): (&NameMap<'a, ()>, &FxHashMap<&'a [u8], &'a [u8]>),
    one_hop: OneHop<'_>,
) {
    if aliases.is_empty() {
        return;
    }
    // An import library's names are lazy symbols, like a member's: one
    // that is referenced loads, and no alias of it applies.
    // A data import defines only its `__imp_` name.
    let imported: FxHashSet<Vec<u8>> = (one_hop.imports.iter())
        .flat_map(|import| {
            let name = import.name.as_slice();
            let code = import.import_type == bald_coff_archive::IMPORT_TYPE_CODE;
            [
                code.then(|| name.to_vec()),
                Some([b"__imp_", name].concat()),
            ]
        })
        .flatten()
        .collect();
    aliases.retain(|&(from, _)| !imported.contains(from));
    let sources: FxHashSet<&[u8]> = aliases.iter().map(|&(from, _)| from).collect();
    if !aliases.iter().any(|(_, to)| sources.contains(to)) {
        return;
    }
    let mut table = LazyTable::new(objects);
    for name in one_hop.roots.iter().chain(coff_weak.values()) {
        table.refer(name);
    }
    table.settle();
    let resolves = |name: &[u8]| {
        defined.contains_key(name) || coff_weak.contains_key(name) || imported.contains(name)
    };
    let mut ordered = aliases.clone();
    ordered.sort_unstable();
    let mut applied: FxHashSet<&[u8]> = FxHashSet::default();
    loop {
        for &(from, to) in &ordered {
            if applied.contains(from) || resolves(from) || !table.referenced.contains(from) {
                continue;
            }
            if !sources.contains(to) || resolves(to) || applied.contains(to) {
                applied.insert(from);
                table.refer(to);
            }
        }
        // A lazy target is now referenced, and its member loads.
        if !table.settle() {
            break;
        }
    }
    aliases.retain(|&(from, to)| applied.contains(from) || !sources.contains(to) || resolves(to));
}
/// The names lld-link's symbol table holds as undefined references, and
/// which archive members it has loaded: the members Bald loaded that
/// define a referenced name.
struct LazyTable<'o, 'a> {
    objects: &'o [CoffObject<'a>],
    referenced: FxHashSet<&'o [u8]>,
    /// The member first defining each name a loaded member defines.
    definer: FxHashMap<&'o [u8], usize>,
    loaded: Vec<bool>,
    pending: Vec<&'o [u8]>,
}
impl<'o, 'a> LazyTable<'o, 'a> {
    fn new(objects: &'o [CoffObject<'a>]) -> Self {
        let mut table = Self {
            objects,
            referenced: FxHashSet::default(),
            definer: FxHashMap::default(),
            loaded: vec![false; objects.len()],
            pending: Vec::new(),
        };
        for (oi, object) in objects.iter().enumerate() {
            if object.name.ends_with(')') && object.name.contains('(') {
                for symbol in &object.symbols {
                    if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (symbol.section_number != IMAGE_SYM_UNDEFINED || symbol.value != 0)
                    {
                        table
                            .definer
                            .entry(object.symbol_name(symbol))
                            .or_insert(oi);
                    }
                }
            } else {
                table.load(oi);
            }
        }
        table
    }
    fn refer(&mut self, name: &'o [u8]) {
        if self.referenced.insert(name) {
            self.pending.push(name);
        }
    }
    /// Load `oi`, whose undefined names become references.
    fn load(&mut self, oi: usize) {
        self.loaded[oi] = true;
        let object = &self.objects[oi];
        for symbol in &object.symbols {
            if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                && symbol.section_number == IMAGE_SYM_UNDEFINED
                && symbol.value == 0
            {
                self.refer(object.symbol_name(symbol));
            }
        }
        for name in object.directive_values(b"include") {
            self.refer(name);
        }
    }
    /// Load the members the new references pull; whether any loaded.
    fn settle(&mut self) -> bool {
        let mut any = false;
        while let Some(name) = self.pending.pop() {
            if let Some(&oi) = self.definer.get(name)
                && !self.loaded[oi]
            {
                self.load(oi);
                any = true;
            }
        }
        any
    }
}
/// lld-link's duplicate weak definitions, without `/lld-allow-duplicate-weak`
/// (outside its MinGW mode): a name two objects give weak definitions
/// (weak externals) with different fallbacks, and no strong definition, is
/// a duplicate symbol, as GCC's `.weak.<name>.<other>` fallbacks make it.
pub fn duplicate_weak_definitions(
    objects: &[CoffObject<'_>],
    defined: &NameMap<'_, ()>,
    absolute_names: &FxHashSet<&[u8]>,
) -> Vec<String> {
    #[derive(PartialEq)]
    enum Target<'a> {
        External(&'a [u8]),
        Local(*const bald_coff_types::Symbol),
    }
    let mut first = FxHashMap::default();
    let mut absolute = FxHashSet::default();
    let mut duplicates = Vec::new();
    for object in objects {
        // COFF reads all ordinary definitions before applying this object's
        // weak auxiliary records, irrespective of their symbol-table order.
        if !absolute_names.is_empty() {
            absolute.extend(
                object
                    .symbols
                    .iter()
                    .filter(|symbol| {
                        symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                            && symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
                    })
                    .map(|symbol| object.symbol_name(symbol)),
            );
        }
        for (index, symbol) in object.symbols.iter().enumerate() {
            if symbol.storage_class != bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL {
                continue;
            }
            let Some((id, search)) = object.weak_external(SymbolId::from_usize_unchecked(index))
            else {
                continue;
            };
            if search == bald_coff_types::IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY {
                continue;
            }
            let Some(fallback) = object.symbols.get(id.index()) else {
                continue;
            };
            let target = if fallback.storage_class == IMAGE_SYM_CLASS_EXTERNAL {
                Target::External(object.symbol_name(fallback))
            } else {
                Target::Local(fallback as *const _)
            };
            let name = object.symbol_name(symbol);
            match first.get(name) {
                None => _ = first.insert(name, target),
                Some(previous)
                    if *previous != target
                        && !defined.contains_key(name)
                        && !absolute.contains(name) =>
                {
                    duplicates.push(format!(
                        "duplicate symbol: {}\n>>> defined at {}",
                        String::from_utf8_lossy(name),
                        object.name
                    ))
                }
                Some(_) => {}
            }
        }
    }
    duplicates
}
fn synthesize_runtime_list<'a>(
    sections: &mut SectionPlan<'a>,
    defined: &mut NameMap<'a, ()>,
    section_name: &'static [u8],
    symbol_name: &'static [u8],
    width: u64,
) -> Option<OutputSectionId> {
    // As in GNU ld's script, the linker's list takes precedence over an
    // input's definition (libgcc's `_ctors.o` defines one in `.bss`).
    let index = output_section(
        sections,
        section_name,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        8,
        true,
    );
    // Referencing GNU's list symbol requests a single sentinel-terminated
    // array. Coalesce its input variants explicitly, rather than synthesizing
    // an empty canonical array alongside the actual read-only contributions.
    for source in 0..sections.outsecs.len() {
        if source == index.index() || sections.outsecs[source].name != section_name {
            continue;
        }
        let source_size = sections.outsecs[source].size;
        if source_size == 0 {
            continue;
        }
        let source_align = sections.outsecs[source].align;
        let target = &mut sections.outsecs[index.index()];
        let base = align_up(target.size, source_align);
        target.size = base + source_size;
        target.align = target.align.max(source_align);
        target.has_raw = true;
        target.initialized_size = None;
        for placements in &mut sections.placements {
            for placement in placements {
                if !placement.dropped && placement.out.index() == source {
                    placement.out = index;
                    placement.off += base;
                }
            }
        }
        sections.outsecs[source].size = 0;
        sections.outsecs[source].has_raw = false;
    }
    for object_placements in &mut sections.placements {
        for placement in object_placements {
            if !placement.dropped && placement.out == index {
                placement.off += width;
            }
        }
    }
    let output = &mut sections.outsecs[index.index()];
    output.size += 2 * width;
    output.align = output.align.max(width);
    output.chars |= IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
    output.has_raw = true;
    output.initialized_size = None;
    defined.insert(symbol_name, ());
    Some(index)
}

/// Each common symbol's `.bss` offset, that section when any exist, and
/// each one's (offset, size) there.
type CommonLayout<'a> = (
    FxHashMap<&'a [u8], u64>,
    Option<OutputSectionId>,
    Vec<(u64, u64)>,
);

fn allocate_commons<'a>(
    objects: &'a [CoffObject<'a>],
    sections: &mut SectionPlan<'a>,
    defined: &mut NameMap<'a, ()>,
    common_place: Option<bald_script_sections::Place<'a>>,
    max_align: u64,
) -> Result<CommonLayout<'a>> {
    if matches!(common_place, Some(bald_script_sections::Place::Discard)) {
        return Ok((FxHashMap::default(), None, Vec::new()));
    }
    let common_name = match common_place {
        Some(bald_script_sections::Place::Into { name, .. }) => name,
        _ => b".bss",
    };
    let mut commons = collect_commons(objects, defined, max_align);
    if commons.is_empty() {
        return Ok((FxHashMap::default(), None, Vec::new()));
    }
    let alignments = common_alignments(objects)?;
    for (name, _, align) in &mut commons {
        if let Some(&minimum) = alignments.get(name) {
            *align = (*align).max(minimum);
        }
    }

    let index = output_section(
        sections,
        common_name,
        IMAGE_SCN_CNT_UNINITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        1,
        false,
    );
    let output = &mut sections.outsecs[index.index()];
    output.chars |= IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
    // Commons merged into initialized data remain file-backed zeros.
    if output.chars & (IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_CODE) == 0 {
        output.chars |= IMAGE_SCN_CNT_UNINITIALIZED_DATA;
    }
    let mut placements = FxHashMap::default();
    let mut spans = Vec::with_capacity(commons.len());
    for &(name, size, align) in &commons {
        let offset = align_up(output.size, align);
        placements.insert(name, offset);
        spans.push((offset, size));
        output.size = offset + size;
        output.align = output.align.max(align);
        defined.insert(name, ());
    }
    Ok((placements, Some(index), spans))
}

/// GNU tools record a common symbol's alignment as `-aligncomm:"name",log2`.
pub fn common_alignments<'a>(objects: &'a [CoffObject<'a>]) -> Result<FxHashMap<&'a [u8], u64>> {
    let mut alignments = FxHashMap::default();
    for object in objects {
        for value in object.directive_values(b"aligncomm") {
            let parsed = common_alignment(value);
            let Some((name, align)) = parsed else {
                bail!(
                    "{}: invalid /ALIGNCOMM value `{}`",
                    object.name,
                    String::from_utf8_lossy(value)
                );
            };
            let entry = alignments.entry(name).or_insert(align);
            *entry = (*entry).max(align);
        }
    }
    Ok(alignments)
}

/// Looks up `name`, creating an empty output section if it does not exist.
fn output_section<'a>(
    sections: &mut SectionPlan<'a>,
    name: &'a [u8],
    chars: u32,
    align: u64,
    has_raw: bool,
) -> OutputSectionId {
    if let Some(&index) = sections.out_index.get(name) {
        return index;
    }
    let index = OutputSectionId::from_usize_unchecked(sections.outsecs.len());
    sections.outsecs.push(OutSec {
        name: name.to_vec(),
        chars,
        align,
        size: 0,
        rva: 0,
        file_off: 0,
        has_raw,
        initialized_size: None,
    });
    sections.out_index.insert(name, index);
    index
}

/// Each common's size and natural alignment, the latter capped at
/// `max_align`.
fn collect_commons<'a>(
    objects: &'a [CoffObject<'a>],
    defined: &NameMap<'a, ()>,
    max_align: u64,
) -> Vec<(&'a [u8], u64, u64)> {
    let mut commons: Vec<(&[u8], u64, u64)> = Vec::new();
    let mut indices: FxHashMap<&[u8], usize> = FxHashMap::default();
    for object in objects {
        for symbol in &object.symbols {
            let Some(size) = symbol.common_size() else {
                continue;
            };
            let name = object.symbol_name(symbol);
            if defined.contains_key(name) {
                continue;
            }
            let size = size as u64;
            let align = size.next_power_of_two().clamp(1, max_align);
            match indices.get(name) {
                Some(&index) => {
                    commons[index].1 = commons[index].1.max(size);
                    commons[index].2 = commons[index].2.max(align);
                }
                None => {
                    indices.insert(name, commons.len());
                    commons.push((name, size, align));
                }
            }
        }
    }
    commons
}

/// The same exact directive policy is used by scoped incremental proofs.
pub fn common_alignment(value: &[u8]) -> Option<(&[u8], u64)> {
    value
        .iter()
        .rposition(|&byte| byte == b',')
        .and_then(|comma| {
            let name = &value[..comma];
            let name = name
                .strip_prefix(b"\"")
                .and_then(|name| name.strip_suffix(b"\""))
                .unwrap_or(name);
            let log2: u32 = std::str::from_utf8(&value[comma + 1..])
                .ok()?
                .parse()
                .ok()?;
            (!name.is_empty() && log2 < 32).then_some((name, 1u64 << log2))
        })
}

/// A loaded import member defines both X and its __imp_X address slot.
/// Either spelling conflicting with a regular definition is a duplicate.
pub fn check_import_duplicates(
    imports: &[ShortImport],
    defined: &NameMap<'_, ()>,
    live: impl Fn(&[u8]) -> bool,
) -> Result<()> {
    let mut slot = Vec::new();
    for import in imports {
        if !live(&import.name) {
            continue;
        }
        slot.clear();
        slot.extend_from_slice(b"__imp_");
        slot.extend_from_slice(&import.name);
        anyhow::ensure!(
            (import.import_type == bald_coff_archive::IMPORT_TYPE_DATA
                || !defined.contains_key(import.name.as_slice()))
                && !defined.contains_key(slot.as_slice()),
            "duplicate symbol: {} is defined by an object and an import library",
            String::from_utf8_lossy(&import.name)
        );
    }
    Ok(())
}

pub fn export_roots<'a>(
    exports: &'a [bald_pe_export_request::ExportRequest],
    entry: &'a str,
) -> Vec<&'a [u8]> {
    exports
        .iter()
        .filter(|request| !request.forwarder)
        .map(|request| request.target.as_slice())
        .chain([entry.as_bytes()])
        .collect()
}
pub fn check_duplicate_weak(
    objects: &[CoffObject<'_>],
    symbols: &SymbolPlan<'_>,
    warn: bool,
) -> Result<Vec<String>> {
    let duplicates = duplicate_weak_definitions(objects, &symbols.defined, &symbols.absolute_names);
    if let Some(first) = duplicates.first().filter(|_| !warn) {
        anyhow::bail!("{first}");
    }
    Ok(duplicates)
}
