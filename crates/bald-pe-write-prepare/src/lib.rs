//! Input-section planning for the PE image writer.

use anyhow::{Context, Result, bail};
use bald_coff::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_pe_export as export;
use bald_pe_import as import;
use bald_pe_write_plan::*;
use bald_pe_write_reloc::arm64_branch_bits;

pub struct Prepared<'a> {
    pub file_align: u64,
    pub sect_align: u64,
    pub arm64: bool,
    pub thunk_size: u64,
    pub outsecs: Vec<OutSec>,
    pub out_index: FxHashMap<&'a [u8], usize>,
    pub placements: Vec<Vec<Placement>>,
    pub traditional_import: Option<TraditionalImportPlan>,
    pub directive_aliases: Vec<(&'a [u8], &'a [u8])>,
    pub alternate_by_source: FxHashMap<&'a [u8], &'a [u8]>,
    pub weak_aliases: Vec<(&'a [u8], &'a [u8])>,
    pub coff_weak_by_source: FxHashMap<&'a [u8], &'a [u8]>,
    pub ctor_list_out: Option<usize>,
    pub dtor_list_out: Option<usize>,
    pub common_place: FxHashMap<&'a [u8], u64>,
    pub common_out: Option<usize>,
    pub forced_symbols: Vec<&'a [u8]>,
    pub forced_imports: FxHashSet<&'a [u8]>,
    pub thunk_syms: Vec<String>,
    pub idata_plan: import::Idata,
    pub mixed_import: bool,
    pub export_requests: Vec<ExportRequest>,
    pub edata_plan: Option<export::Edata>,
    pub thunk_base: u64,
    pub text_idx: Option<usize>,
    pub idata_idx: Option<usize>,
    pub edata_idx: Option<usize>,
    pub debug_plan: Option<DebugPlan>,
    pub arm64_range_thunks: FxHashMap<(usize, usize, usize), (usize, u64)>,
    pub order: Vec<usize>,
}

pub fn prepare<'a>(
    objects: &'a [CoffObject<'a>],
    imports: &[ShortImport],
    opts: &PeOptions,
) -> Result<Prepared<'a>> {
    let (file_align, sect_align, arm64, thunk_size) = validate_options(objects, imports, opts)?;
    // --- 1. Assign every input section to an output section, tracking each
    // contribution's offset so symbol RVAs and relocation sites can be found.
    let mut outsecs: Vec<OutSec> = Vec::new();
    // Section/symbol names are borrowed from the objects (which outlive this
    // function), so the lookup maps key on those slices directly rather than
    // owning a copy of every key.
    let mut out_index: FxHashMap<&'a [u8], usize> = FxHashMap::default();
    // placements[obj][sec] = where input section landed.
    let mut placements: Vec<Vec<Placement>> = Vec::with_capacity(objects.len());
    let comdat_info: Vec<_> = objects.iter().map(comdat_info).collect::<Result<_>>()?;
    let comdat_kept = select_comdats(objects, &comdat_info)?;
    let mut contributions = Vec::new(); // (object, input section, output section)

    for (oi, o) in objects.iter().enumerate() {
        let mut pl = vec![Placement::default(); o.sections.len()];
        for (si, sh) in o.sections.iter().enumerate() {
            if is_droppable(o, sh) || !comdat_kept[oi][si] {
                pl[si].dropped = true;
                continue;
            }
            // Every COMDAT/`.text$xx` section canonicalizes to one of a handful
            // of output sections, so this is almost always a lookup. Borrow the
            // canonical name to probe the map; only allocate an owned key on the
            // first occurrence of each output section.
            let cn = canonical(o.section_name(sh));
            let idx = match out_index.get(cn) {
                Some(&idx) => idx,
                None => {
                    outsecs.push(OutSec {
                        name: cn.to_vec(),
                        chars: sh.characteristics & 0xFF00_0000, // memory perms only
                        align: 1,
                        size: 0,
                        rva: 0,
                        file_off: 0,
                        has_raw: false,
                    });
                    out_index.insert(cn, outsecs.len() - 1);
                    outsecs.len() - 1
                }
            };
            let os = &mut outsecs[idx];
            os.chars |= sh.characteristics & 0xFF00_0000;
            // Content flags: code / initialized / uninitialized.
            os.chars |= sh.characteristics
                & (IMAGE_SCN_CNT_CODE
                    | IMAGE_SCN_CNT_INITIALIZED_DATA
                    | IMAGE_SCN_CNT_UNINITIALIZED_DATA);
            let a = align_of_characteristics(sh.characteristics).max(1);
            os.align = os.align.max(a);
            pl[si] = Placement {
                out: idx,
                off: 0,
                dropped: false,
            };
            contributions.push((oi, si, idx));
        }
        placements.push(pl);
    }

    // Traditional GNU import libraries use zero-length `.idata$4`/`$5`
    // sections in a DLL's header object as position markers, import entries in
    // the symbol members, and zero terminators in a tail object. Lazy archive
    // extraction necessarily discovers those as member, header, tail, but the
    // required layout is header, members, tail for each DLL. Recover the group
    // through the `.idata$7` member-to-header relocation and the descriptor's
    // header-to-tail relocation before sorting equal-name contributions.
    let mut import_group: Vec<Option<Vec<u8>>> = vec![None; objects.len()];
    let mut import_role = vec![1u8; objects.len()]; // 0 header, 1 member, 2 tail
    let mut import_heads: FxHashSet<Vec<u8>> = FxHashSet::default();
    let mut tail_group: FxHashMap<Vec<u8>, Vec<u8>> = FxHashMap::default();
    for (oi, object) in objects.iter().enumerate() {
        for (si, section) in object.sections.iter().enumerate() {
            if object.section_name(section) != b".idata$2" || section.size_of_raw_data == 0 {
                continue;
            }
            let group = object
                .symbols
                .iter()
                .find(|symbol| {
                    symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && symbol.section_number as usize == si + 1
                })
                .map(|symbol| object.symbol_name(symbol).to_vec())
                .with_context(|| {
                    format!(
                        "{}: traditional import descriptor has no external header symbol",
                        object.name
                    )
                })?;
            import_heads.insert(group.clone());
            import_group[oi] = Some(group.clone());
            import_role[oi] = 0;
            for relocation in object.relocs(section) {
                if relocation.virtual_address != 12 {
                    continue;
                }
                let symbol = &object.symbols[relocation.symbol_index as usize];
                tail_group.insert(object.symbol_name(symbol).to_vec(), group.clone());
            }
        }
    }
    for (oi, object) in objects.iter().enumerate() {
        if import_group[oi].is_some() {
            continue;
        }
        let mut group = None;
        for section in &object.sections {
            if object.section_name(section) != b".idata$7" {
                continue;
            }
            for relocation in object.relocs(section) {
                let symbol = &object.symbols[relocation.symbol_index as usize];
                let name = object.symbol_name(symbol);
                if import_heads.contains(name) {
                    group = Some(name.to_vec());
                    break;
                }
            }
        }
        if let Some(group) = group {
            import_group[oi] = Some(group);
            continue;
        }
        for symbol in &object.symbols {
            if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || symbol.section_number <= 0 {
                continue;
            }
            if let Some(group) = tail_group.get(object.symbol_name(symbol)) {
                import_group[oi] = Some(group.clone());
                import_role[oi] = 2;
                break;
            }
        }
    }

    // A `$` suffix controls contribution order even when the objects arrived
    // in the opposite command-line order. Use a stable sort so every block of
    // identical full section names remains contiguous while retaining input
    // order within that block, except for the GNU import groups above.
    contributions.sort_by(
        |&(a_object, a_section, a_out), &(b_object, b_section, b_out)| {
            let a_name = objects[a_object].section_name(&objects[a_object].sections[a_section]);
            let b_name = objects[b_object].section_name(&objects[b_object].sections[b_section]);
            a_out
                .cmp(&b_out)
                .then_with(|| a_name.cmp(b_name))
                .then_with(|| {
                    if a_name == b_name && matches!(a_name, b".idata$2" | b".idata$4" | b".idata$5")
                    {
                        import_group[a_object]
                            .cmp(&import_group[b_object])
                            .then_with(|| import_role[a_object].cmp(&import_role[b_object]))
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
        },
    );
    for (object, section, out) in contributions {
        let sh = &objects[object].sections[section];
        let os = &mut outsecs[out];
        let align = align_of_characteristics(sh.characteristics).max(1);
        let off = align_up(os.size, align);
        let size = if sh.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            sh.size_of_raw_data.max(sh.virtual_size) as u64
        } else {
            sh.size_of_raw_data as u64
        };
        if sh.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0 && size > 0 {
            os.has_raw = true;
        }
        os.size = off + size;
        placements[object][section].off = off;
    }

    // GNU/MinGW import libraries encode the import directory as ordinary
    // grouped COFF contributions. The `$2` descriptors must be followed by a
    // null descriptor before the `$4` lookup table. GNU dlltool leaves that
    // terminator for the linker to synthesize, so reserve a zero-filled slot
    // and shift every later contribution. Also retain the descriptor and IAT
    // ranges for the PE data directories written below.
    let mut traditional_import = if let Some(&idata_out) = out_index.get(b".idata".as_slice()) {
        let mut dir_start = u64::MAX;
        let mut descriptors_end = 0u64;
        let mut null_start = u64::MAX;
        let mut null_end = 0u64;
        for (oi, object) in objects.iter().enumerate() {
            for (si, section) in object.sections.iter().enumerate() {
                let placement = placements[oi][si];
                if placement.dropped || placement.out != idata_out {
                    continue;
                }
                let name = object.section_name(section);
                let size = section.size_of_raw_data as u64;
                if name == b".idata$2" && size > 0 {
                    if !size.is_multiple_of(20) {
                        bail!(
                            "{}: traditional import descriptor section has size {}, not a multiple of 20",
                            object.name,
                            size
                        );
                    }
                    dir_start = dir_start.min(placement.off);
                    descriptors_end = descriptors_end.max(placement.off + size);
                } else if name == b".idata$3" && size > 0 {
                    if object.section_data(section).iter().any(|&byte| byte != 0) {
                        bail!(
                            "{}: traditional import terminator section is not zero-filled",
                            object.name
                        );
                    }
                    null_start = null_start.min(placement.off);
                    null_end = null_end.max(placement.off + size);
                }
            }
        }

        if dir_start == u64::MAX {
            None
        } else {
            if null_start == u64::MAX {
                for (oi, object) in objects.iter().enumerate() {
                    for (si, section) in object.sections.iter().enumerate() {
                        let placement = &mut placements[oi][si];
                        if !placement.dropped
                            && placement.out == idata_out
                            && placement.off >= descriptors_end
                            && object.section_name(section) != b".idata$2"
                        {
                            placement.off = placement
                                .off
                                .checked_add(20)
                                .context("traditional import layout exceeds 64 bits")?;
                        }
                    }
                }
                outsecs[idata_out].size = outsecs[idata_out]
                    .size
                    .checked_add(20)
                    .context("traditional import layout exceeds 64 bits")?;
            } else if null_start < descriptors_end || null_end - null_start < 20 {
                bail!("traditional import table has an invalid null-descriptor contribution");
            }

            let mut iat_start = u64::MAX;
            let mut iat_end = 0u64;
            for (oi, object) in objects.iter().enumerate() {
                for (si, section) in object.sections.iter().enumerate() {
                    let placement = placements[oi][si];
                    let size = section.size_of_raw_data as u64;
                    if !placement.dropped
                        && placement.out == idata_out
                        && object.section_name(section) == b".idata$5"
                        && size > 0
                    {
                        iat_start = iat_start.min(placement.off);
                        iat_end = iat_end.max(placement.off + size);
                    }
                }
            }
            if iat_start == u64::MAX {
                bail!("traditional import table has descriptors but no IAT contributions");
            }
            Some(TraditionalImportPlan {
                out: idata_out,
                dir_off: dir_start,
                // Only the first null descriptor terminates this directory.
                // An oversized `$3` contribution may contain more zeros, but
                // those bytes are not part of the advertised table.
                dir_size: descriptors_end + 20 - dir_start,
                iat_off: iat_start,
                iat_size: iat_end - iat_start,
            })
        }
    } else {
        None
    };

    // --- 1b. Classify undefined relocation targets that name an import. An
    // external symbol defined in some object is local; otherwise a reference
    // to `__imp_<X>` binds to X's IAT slot, and a bare `<X>` that names a code
    // import binds to a synthesized jump thunk.
    let mut defined: FxHashSet<&'a [u8]> = FxHashSet::default();
    let mut references_ctor_list = false;
    let mut references_dtor_list = false;
    for (oi, o) in objects.iter().enumerate() {
        for sym in &o.symbols {
            if sym.section_number > 0 && sym.storage_class == IMAGE_SYM_CLASS_EXTERNAL {
                let si = sym.section_number as usize - 1;
                if si < placements[oi].len() && !placements[oi][si].dropped {
                    defined.insert(o.symbol_name(sym));
                }
            } else if sym.section_number == IMAGE_SYM_UNDEFINED
                && sym.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            {
                match o.symbol_name(sym) {
                    b"__CTOR_LIST__" => references_ctor_list = true,
                    b"__DTOR_LIST__" => references_dtor_list = true,
                    _ => {}
                }
            }
        }
    }
    let directive_aliases = bald_coff::alternate_names(objects)?;
    let alternate_by_source: FxHashMap<&[u8], &[u8]> = directive_aliases.iter().copied().collect();
    let mut weak_aliases = Vec::new();
    for object in objects {
        for (index, symbol) in object.symbols.iter().enumerate() {
            if let Some(fallback_index) = object.weak_fallback_index(index) {
                let fallback = object
                    .symbols
                    .get(fallback_index as usize)
                    .with_context(|| {
                        format!(
                            "{}: weak symbol {} names fallback {fallback_index}, but the table has {} entries",
                            object.name,
                            String::from_utf8_lossy(object.symbol_name(symbol)),
                            object.symbols.len()
                        )
                    })?;
                weak_aliases.push((object.symbol_name(symbol), object.symbol_name(fallback)));
            }
        }
    }
    let mut coff_weak_by_source = FxHashMap::default();
    for &(source, fallback) in &weak_aliases {
        coff_weak_by_source.entry(source).or_insert(fallback);
    }

    // GNU/MinGW's `__main` walks these lists. GNU ld and lld synthesize a
    // leading -1 and trailing null even when there are no `.ctors`/`.dtors`
    // contributions (LLVM-MinGW ships intentionally empty crtbegin/crtend
    // objects and relies on the linker for them). Materialize them only when
    // referenced, so ordinary PE links pay no bytes and no layout work.
    let mut synthesize_list = |section: &'static [u8], symbol: &'static [u8]| -> Option<usize> {
        if defined.contains(symbol) {
            return None;
        }
        let idx = match out_index.get(section) {
            Some(&idx) => idx,
            None => {
                outsecs.push(OutSec {
                    name: section.to_vec(),
                    chars: IMAGE_SCN_CNT_INITIALIZED_DATA
                        | IMAGE_SCN_MEM_READ
                        | IMAGE_SCN_MEM_WRITE,
                    align: 8,
                    size: 0,
                    rva: 0,
                    file_off: 0,
                    has_raw: true,
                });
                out_index.insert(section, outsecs.len() - 1);
                outsecs.len() - 1
            }
        };
        for object_placements in &mut placements {
            for placement in object_placements {
                if !placement.dropped && placement.out == idx {
                    placement.off += 8;
                }
            }
        }
        let out = &mut outsecs[idx];
        out.size += 16;
        out.align = out.align.max(8);
        out.chars |= IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
        out.has_raw = true;
        defined.insert(symbol);
        Some(idx)
    };
    let ctor_list_out = references_ctor_list
        .then(|| synthesize_list(b".ctors", b"__CTOR_LIST__"))
        .flatten();
    let dtor_list_out = references_dtor_list
        .then(|| synthesize_list(b".dtors", b"__DTOR_LIST__"))
        .flatten();
    // --- 1c. Common symbols. COFF encodes a tentative definition as an
    // EXTERNAL symbol in section 0 whose VALUE is the block's size — section 0
    // alone means undefined only when the value is zero. `Symbol::common_size`
    // already modelled that for archive reachability, but the writer did not,
    // so every object compiled with -fcommon failed to link with "undefined
    // symbol" against a reference linker that accepted it. The largest request
    // wins, and a real definition anywhere beats every common.
    let mut commons: Vec<(&'a [u8], u64, u64)> = Vec::new(); // (name, size, align)
    let mut common_idx: FxHashMap<&'a [u8], usize> = FxHashMap::default();
    for o in objects.iter() {
        for sym in &o.symbols {
            let Some(sz) = sym.common_size() else {
                continue;
            };
            let n = o.symbol_name(sym);
            if defined.contains(n) {
                continue;
            }
            // COFF carries no alignment for a common block; align to the size
            // rounded up to a power of two, capped at 16, as link.exe does.
            let al = (sz as u64).next_power_of_two().clamp(1, 16);
            match common_idx.get(n) {
                Some(&i) => {
                    commons[i].1 = commons[i].1.max(sz as u64);
                    commons[i].2 = commons[i].2.max(al);
                }
                None => {
                    common_idx.insert(n, commons.len());
                    commons.push((n, sz as u64, al));
                }
            }
        }
    }
    // Allocate them in .bss (uninitialized: reserved in the image, absent from
    // the file) so relocations have something to point at.
    let mut common_place: FxHashMap<&'a [u8], u64> = FxHashMap::default();
    let mut common_out: Option<usize> = None;
    if !commons.is_empty() {
        let idx = match out_index.get(b".bss".as_slice()) {
            Some(&i) => i,
            None => {
                outsecs.push(OutSec {
                    name: b".bss".to_vec(),
                    chars: IMAGE_SCN_CNT_UNINITIALIZED_DATA
                        | IMAGE_SCN_MEM_READ
                        | IMAGE_SCN_MEM_WRITE,
                    align: 1,
                    size: 0,
                    rva: 0,
                    file_off: 0,
                    has_raw: false,
                });
                out_index.insert(b".bss".as_slice(), outsecs.len() - 1);
                outsecs.len() - 1
            }
        };
        common_out = Some(idx);
        outsecs[idx].chars |= IMAGE_SCN_CNT_UNINITIALIZED_DATA;
        for (n, sz, al) in &commons {
            let off = align_up(outsecs[idx].size, *al);
            common_place.insert(n, off);
            outsecs[idx].size = off + sz;
            outsecs[idx].align = outsecs[idx].align.max(*al);
        }
        // Now defined: a common must not also be classified as an import.
        defined.extend(commons.iter().map(|(n, _, _)| *n));
    }

    let import_avail: FxHashMap<&str, &ShortImport> =
        imports.iter().map(|i| (i.name.as_str(), i)).collect();
    let forced_symbols = collect_forced_symbols(objects)?;
    let mut forced_imports: FxHashSet<&[u8]> = FxHashSet::default();
    let mut needed: Vec<import::Needed> = Vec::new();
    let mut needed_seen: FxHashSet<String> = FxHashSet::default();
    let mut thunk_syms: Vec<String> = Vec::new();
    let mut thunk_seen: FxHashSet<String> = FxHashSet::default();
    let mut import_selection = ImportSelection {
        alternate_names: &alternate_by_source,
        defined: &defined,
        coff_weak: &coff_weak_by_source,
        available: &import_avail,
        needed: &mut needed,
        needed_seen: &mut needed_seen,
        thunk_symbols: &mut thunk_syms,
        thunk_seen: &mut thunk_seen,
    };
    for (oi, o) in objects.iter().enumerate() {
        for (si, sh) in o.sections.iter().enumerate() {
            if placements[oi][si].dropped {
                continue;
            }
            for r in o.relocs(sh) {
                // symbol_index is a raw u32 out of the relocation record; a
                // malformed object can point it anywhere past the table.
                let sym = o.symbols.get(r.symbol_index as usize).with_context(|| {
                    format!(
                        "{}: relocation names symbol {} but the table has {}",
                        o.name,
                        r.symbol_index,
                        o.symbols.len()
                    )
                })?;
                if sym.section_number != IMAGE_SYM_UNDEFINED {
                    continue;
                }
                let name = o.symbol_name(sym);
                if defined.contains(name) {
                    continue;
                }
                select_import(name, &mut import_selection);
            }
        }
    }
    for &name in &forced_symbols {
        if !defined.contains(name) && select_import(name, &mut import_selection) {
            forced_imports.insert(name);
        }
    }
    let mut idata_plan = import::plan(&needed);

    // A mixed GNU/MinGW + short-import link still needs one contiguous import
    // directory and one contiguous IAT data-directory range. Insert the short
    // descriptors immediately before the traditional null descriptor, insert
    // their IAT slots immediately after the traditional IAT, and append their
    // lookup tables and strings after the input contributions. Relocations and
    // symbol RVAs are assigned later, so shifting placements here is safe.
    let mixed_import = if idata_plan.size > 0 {
        if let Some(import) = traditional_import.as_mut() {
            let descriptor_size = idata_plan
                .dir_size
                .checked_sub(20)
                .context("short import table has no null descriptor")?;
            let descriptor_end = import
                .dir_size
                .checked_sub(20)
                .context("traditional import table has no null descriptor")?;
            let descriptor_insert = import
                .dir_off
                .checked_add(descriptor_end)
                .context("mixed import layout exceeds 64 bits")?;
            for object_placements in &mut placements {
                for placement in object_placements {
                    if !placement.dropped
                        && placement.out == import.out
                        && placement.off >= descriptor_insert
                    {
                        placement.off = placement
                            .off
                            .checked_add(descriptor_size)
                            .context("mixed import layout exceeds 64 bits")?;
                    }
                }
            }
            outsecs[import.out].size = outsecs[import.out]
                .size
                .checked_add(descriptor_size)
                .context("mixed import layout exceeds 64 bits")?;
            import.dir_size = import
                .dir_size
                .checked_add(descriptor_size)
                .context("mixed import layout exceeds 64 bits")?;
            import.iat_off = import
                .iat_off
                .checked_add(descriptor_size)
                .context("mixed import layout exceeds 64 bits")?;

            let short_iat_size = idata_plan.iat_size;
            let iat_insert = import
                .iat_off
                .checked_add(import.iat_size)
                .context("mixed import layout exceeds 64 bits")?;
            for object_placements in &mut placements {
                for placement in object_placements {
                    if !placement.dropped
                        && placement.out == import.out
                        && placement.off >= iat_insert
                    {
                        placement.off = placement
                            .off
                            .checked_add(short_iat_size)
                            .context("mixed import layout exceeds 64 bits")?;
                    }
                }
            }
            outsecs[import.out].size = outsecs[import.out]
                .size
                .checked_add(short_iat_size)
                .context("mixed import layout exceeds 64 bits")?;
            import.iat_size = import
                .iat_size
                .checked_add(short_iat_size)
                .context("mixed import layout exceeds 64 bits")?;

            let body_off = align_up(outsecs[import.out].size, 8);
            idata_plan = import::plan_mixed(&needed, descriptor_insert, iat_insert, body_off);
            outsecs[import.out].size = idata_plan.size;
            outsecs[import.out].align = outsecs[import.out].align.max(8);
            outsecs[import.out].has_raw = true;
            true
        } else {
            false
        }
    } else {
        false
    };

    // Gather `/EXPORT:` directives and plan `.edata`. PE executables may
    // export symbols too; `opts.dll` controls the image characteristic and
    // entry-point rules, not whether an export directory is legal.
    let export_requests = {
        let mut requests: FxHashMap<String, ExportRequest> = FxHashMap::default();
        for request in collect_exports(objects, &opts.exports)? {
            if let Some(previous) = requests.get_mut(&request.name) {
                if previous.target != request.target {
                    bail!(
                        "conflicting targets for exported name `{}`: `{}` and `{}`",
                        request.name,
                        previous.target,
                        request.target
                    );
                }
                if let (Some(old), Some(new)) = (previous.ordinal, request.ordinal)
                    && old != new
                {
                    bail!(
                        "conflicting ordinals for exported name `{}`: {old} and {new}",
                        request.name
                    );
                }
                if previous.ordinal.is_none() {
                    previous.ordinal = request.ordinal;
                }
                previous.noname |= request.noname;
                previous.data |= request.data;
                previous.private |= request.private;
            } else {
                requests.insert(request.name.clone(), request);
            }
        }
        if opts.export_all_symbols {
            for (oi, object) in objects.iter().enumerate() {
                for sym in &object.symbols {
                    if sym.storage_class != IMAGE_SYM_CLASS_EXTERNAL || sym.section_number <= 0 {
                        continue;
                    }
                    let input = sym.section_number as usize - 1;
                    if input < placements[oi].len() && !placements[oi][input].dropped {
                        let name = String::from_utf8_lossy(object.symbol_name(sym)).into_owned();
                        requests
                            .entry(name.clone())
                            .or_insert_with(|| ExportRequest {
                                target: name.clone(),
                                name,
                                forwarder: false,
                                ordinal: None,
                                noname: false,
                                data: false,
                                private: false,
                            });
                    }
                }
            }
        }
        let mut requests: Vec<ExportRequest> = requests.into_values().collect();
        requests.sort_by(|a, b| a.name.cmp(&b.name));
        let mut claimed: FxHashMap<u16, String> = FxHashMap::default();
        let mut next_ordinal = 0u16;
        for request in &requests {
            let Some(ordinal) = request.ordinal else {
                continue;
            };
            if let Some(previous) = claimed.insert(ordinal, request.name.clone()) {
                bail!(
                    "exported names `{previous}` and `{}` both request ordinal {ordinal}",
                    request.name
                );
            }
            next_ordinal = next_ordinal.max(ordinal);
        }
        // Match link.exe/LLD: explicit ordinals establish the upper bound;
        // implicit exports then receive consecutive ordinals in lexical name
        // order starting immediately above it.
        for request in &mut requests {
            if request.ordinal.is_none() {
                next_ordinal = next_ordinal
                    .checked_add(1)
                    .context("no PE export ordinals remain after explicit assignments")?;
                request.ordinal = Some(next_ordinal);
            }
        }
        requests
    };
    let export_entries: Vec<export::Entry> = export_requests
        .iter()
        .map(|request| export::Entry {
            name: request.name.clone(),
            ordinal: request.ordinal.unwrap(),
            noname: request.noname,
            forwarder: request.forwarder.then(|| request.target.clone()),
        })
        .collect();
    let edata_plan =
        (!export_entries.is_empty()).then(|| export::plan(&export_entries, &opts.dll_name));

    // Reserve thunk space at the end of .text (created if code imports are
    // referenced by bare name but no object contributed a .text).
    let mut thunk_base = 0u64;
    let mut text_idx = out_index.get(b".text".as_slice()).copied();
    if !thunk_syms.is_empty() {
        let idx = *text_idx.get_or_insert_with(|| {
            outsecs.push(OutSec {
                name: b".text".to_vec(),
                chars: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
                align: 16,
                size: 0,
                rva: 0,
                file_off: 0,
                has_raw: true,
            });
            out_index.insert(b".text".as_slice(), outsecs.len() - 1);
            outsecs.len() - 1
        });
        thunk_base = align_up(outsecs[idx].size, 16);
        outsecs[idx].size = thunk_base + thunk_syms.len() as u64 * thunk_size;
        outsecs[idx].has_raw = true;
    }
    // Synthesized .idata (writable: the loader fills the IAT at load time).
    let idata_idx = if mixed_import {
        Some(traditional_import.unwrap().out)
    } else if idata_plan.size > 0 {
        outsecs.push(OutSec {
            name: b".idata".to_vec(),
            chars: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            align: 8,
            size: idata_plan.size,
            rva: 0,
            file_off: 0,
            has_raw: true,
        });
        Some(outsecs.len() - 1)
    } else {
        None
    };
    // Synthesized .edata (read-only export table) for DLL output.
    let edata_idx = edata_plan.as_ref().map(|ed| {
        outsecs.push(OutSec {
            name: b".edata".to_vec(),
            chars: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            align: 4,
            size: ed.size,
            rva: 0,
            file_off: 0,
            has_raw: true,
        });
        outsecs.len() - 1
    });

    // A CodeView debug directory lives in read-only image data and points at
    // an adjacent RSDS record. The paired PDB is written by the caller using
    // the same deterministic GUID.
    let debug_plan = if let Some(path) = opts.pdb_path.as_deref() {
        if path.as_bytes().contains(&0) {
            bail!("PDB path contains a NUL byte");
        }
        let idx = match out_index.get(b".rdata".as_slice()) {
            Some(&idx) => idx,
            None => {
                outsecs.push(OutSec {
                    name: b".rdata".to_vec(),
                    chars: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
                    align: 4,
                    size: 0,
                    rva: 0,
                    file_off: 0,
                    has_raw: true,
                });
                out_index.insert(b".rdata".as_slice(), outsecs.len() - 1);
                outsecs.len() - 1
            }
        };
        let directory_off = align_up(outsecs[idx].size, 4);
        let record_off = directory_off + 28; // sizeof IMAGE_DEBUG_DIRECTORY
        let record_size = 24usize
            .checked_add(path.len())
            .and_then(|n| n.checked_add(1))
            .and_then(|n| u32::try_from(n).ok())
            .context("PDB path is too long for a CodeView record")?;
        outsecs[idx].chars |= IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
        outsecs[idx].align = outsecs[idx].align.max(4);
        outsecs[idx].size = record_off + record_size as u64;
        outsecs[idx].has_raw = true;
        Some(DebugPlan {
            out: idx,
            directory_off,
            record_off,
            record_size,
            guid: codeview_guid(objects, imports),
        })
    } else {
        None
    };

    // AArch64 B/BL, B.cond/CBZ, and TBZ/TBNZ have successively smaller ranges.
    // Large images need range-extension thunks even when .text is tiny (a
    // large .bss target is enough). Reserve a slot only when the image's
    // virtual span can exceed that relocation's range; direct in-range branches
    // leave their slot as a trap. The stable input key lets the relocation pass
    // redirect only the branches that need it after final RVAs are known.
    let mut arm64_range_thunks: FxHashMap<(usize, usize, usize), (usize, u64)> =
        FxHashMap::default();
    if arm64 {
        let mut sites = Vec::new();
        for (object, input) in objects.iter().enumerate() {
            for (section, header) in input.sections.iter().enumerate() {
                if placements[object][section].dropped {
                    continue;
                }
                for (relocation, record) in input.relocs(header).iter().enumerate() {
                    if let Some(bits) = arm64_branch_bits(record.rtype) {
                        sites.push(((object, section, relocation), bits));
                    }
                }
            }
        }
        let thunk_bytes = (sites.len() as u64)
            .checked_mul(12)
            .context("too many ARM64 range-extension thunks")?;
        // This deliberately overestimates alignment gaps. False positives only
        // reserve a few unused trap-filled slots in an already-large image;
        // false negatives could silently wrap a branch, so bias conservatively.
        let virtual_upper = thunk_bytes
            .checked_add(if text_idx.is_none() { sect_align } else { 0 })
            .context("PE virtual image size overflow")?;
        let virtual_upper = outsecs.iter().try_fold(virtual_upper, |span, section| {
            span.checked_add(section.size)
                .and_then(|value| value.checked_add(sect_align.max(section.align)))
                .context("PE virtual image size overflow")
        })?;
        let sites: Vec<_> = sites
            .into_iter()
            .filter(|&(_, bits)| virtual_upper >= (1u64 << (bits - 1)))
            .collect();
        if !sites.is_empty() {
            let thunk_bytes = (sites.len() as u64)
                .checked_mul(12)
                .context("too many ARM64 range-extension thunks")?;
            let idx = *text_idx.get_or_insert_with(|| {
                outsecs.push(OutSec {
                    name: b".text".to_vec(),
                    chars: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
                    align: 4,
                    size: 0,
                    rva: 0,
                    file_off: 0,
                    has_raw: true,
                });
                out_index.insert(b".text".as_slice(), outsecs.len() - 1);
                outsecs.len() - 1
            });
            let base = align_up(outsecs[idx].size, 4);
            for (slot, (site, _)) in sites.into_iter().enumerate() {
                arm64_range_thunks.insert(site, (idx, base + slot as u64 * 12));
            }
            outsecs[idx].size = base
                .checked_add(thunk_bytes)
                .context("ARM64 range-extension thunk size overflow")?;
            outsecs[idx].align = outsecs[idx].align.max(4);
            outsecs[idx].chars |= IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
            outsecs[idx].has_raw = true;
        }
    }

    // Sort output sections into a conventional order (code, then RO, RW, bss).
    let order_key = |n: &[u8]| -> u8 {
        match n {
            b".text" => 0,
            b".rdata" => 1,
            b".edata" => 1,
            b".pdata" => 2,
            b".xdata" => 2,
            b".idata" => 3,
            b".data" => 3,
            b".bss" => 4,
            _ => 3,
        }
    };
    // Drop output sections that ended up empty (e.g. a zero-length .bss the
    // compiler emitted): a zero-size section would collide with the next one's
    // RVA and is invalid in the image.
    let mut order: Vec<usize> = (0..outsecs.len())
        .filter(|&i| outsecs[i].size > 0)
        .collect();
    order.sort_by_key(|&i| (order_key(&outsecs[i].name), i));
    Ok(Prepared {
        file_align,
        sect_align,
        arm64,
        thunk_size,
        outsecs,
        out_index,
        placements,
        traditional_import,
        directive_aliases,
        alternate_by_source,
        weak_aliases,
        coff_weak_by_source,
        ctor_list_out,
        dtor_list_out,
        common_place,
        common_out,
        forced_symbols,
        forced_imports,
        thunk_syms,
        idata_plan,
        mixed_import,
        export_requests,
        edata_plan,
        thunk_base,
        text_idx,
        idata_idx,
        edata_idx,
        debug_plan,
        arm64_range_thunks,
        order,
    })
}
