mod gnu_order;
use anyhow::{Context, Result, bail};
use bald_arithmetic::align_up_pow2 as align_up;
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_coff_types::{IMAGE_FILE_MACHINE_ARM64, IMAGE_SYM_UNDEFINED};
use bald_pe_import as import;
use bald_pe_section_plan::SectionPlan;
use bald_pe_write_plan::{ImportSelection, Placement, collect_forced_symbols, select_import};
use bald_pe_write_types::OutputSectionId;
use bstr::BString;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
pub struct ImportPlan<'a> {
    pub forced_symbols: Vec<&'a [u8]>,
    pub forced_imports: FxHashSet<&'a [u8]>,
    pub thunk_syms: Vec<BString>,
    pub idata: import::Idata,
    pub delay: import::delay::Plan,
    pub mixed_out: Option<OutputSectionId>,
}

type ImportOptions<'a> = (&'a [ShortImport], &'a [String], u16, bool, bool, Option<bool>, bool, bool);

pub fn plan<'a>(
    objects: &'a [CoffObject<'a>],
    // The short imports available, and the DLLs `/DELAYLOAD` names.
    (imports, delay_load, machine, safe_seh, guard_cf, duplicate_imports, gc, gnu_ld): ImportOptions<'_>,
    sections: &mut SectionPlan<'a>,
    defined: &bald_pe_names::names::NameMap<'a, ()>,
    alternate_by_source: &FxHashMap<&'a [u8], &'a [u8]>,
    coff_weak_by_source: &FxHashMap<&'a [u8], &'a [u8]>,
    roots: &[&[u8]],
) -> Result<ImportPlan<'a>> {
    let available = imports.iter().map(|import| (import.name.as_slice(), import)).collect();
    let forced_symbols = collect_forced_symbols(objects, gnu_ld)?;
    let mut forced_imports = FxHashSet::default();
    let mut needed = Vec::new();
    let mut needed_seen = FxHashSet::default();
    let mut thunk_syms = Vec::new();
    let mut thunk_seen = FxHashSet::default();
    let mut selection = ImportSelection {
        alternate_names: alternate_by_source,
        defined,
        coff_weak: coff_weak_by_source,
        available: &available,
        needed: &mut needed,
        needed_seen: &mut needed_seen,
        thunk_symbols: &mut thunk_syms,
        thunk_seen: &mut thunk_seen,
    };
    select_relocation_imports(objects, &sections.placements, gc, &mut selection)?;
    for object in objects.iter().filter(|_| !gc && (safe_seh || guard_cf)) {
        for section in 0..object.sections.len() {
            if (safe_seh && object.section_name_at(section) == b".sxdata")
                || (guard_cf && object.section_name_at(section) == b".gfids$y")
            {
                let data = object.section_data(&object.sections[section]);
                if !data.len().is_multiple_of(4) {
                    continue;
                }
                for word in data.as_chunks::<4>().0 {
                    let index = u32::from_le_bytes(*word) as usize;
                    let Some(symbol) = object.symbols.get(index).filter(|s| s.storage_class != 0) else {
                        continue;
                    };
                    let name = object.symbol_name(symbol);
                    if !defined.contains_key(name) {
                        select_import(name, &mut selection);
                    }
                }
            }
        }
    }
    for &name in &forced_symbols {
        if !defined.contains_key(name) && select_import(name, &mut selection) {
            forced_imports.insert(name);
        }
    }
    // Entry and export roots may name an import's thunk or __imp_ slot.
    for &name in roots {
        if !defined.contains_key(name) {
            select_import(name, &mut selection);
        }
    }

    // Import names and live uses are already indexed here. Visit the smaller
    // namespace when checking conflicts instead of constructing every __imp_
    // spelling in an import-heavy application with only a few native globals.
    if let Some(keep_unused) = duplicate_imports {
        if defined.len() < imports.len() {
            for (name, _) in defined.entries() {
                let slot = name.strip_prefix(b"__imp_");
                if let Some(import) = available.get(slot.unwrap_or(name))
                    && (slot.is_some() || import.import_type != bald_coff_archive::IMPORT_TYPE_DATA)
                    && (keep_unused || needed_seen.contains(import.name.as_slice()))
                    && !(gnu_ld && import.direct_dll && slot.is_none())
                {
                    return Err(bald_error::resolution(format!(
                        "duplicate symbol: {} is defined by an object and an import library",
                        String::from_utf8_lossy(name)
                    )));
                }
            }
        } else {
            super::symbols::check_import_duplicates(imports, defined, gnu_ld, |name| {
                keep_unused || needed_seen.contains(name)
            })?;
        }
    }
    // Every loaded code import keeps its thunk when section GC is disabled.
    if !gc && !gnu_ld {
        for import in imports {
            if import.import_type == 0
                && needed_seen.contains(import.name.as_slice())
                && thunk_seen.insert(import.name.clone())
            {
                thunk_syms.push(import.name.clone());
            }
        }
    }
    // GNU SORT(*) compares archive names, then the DLL-named synthetic ILF
    // member. LLD uses the extractor's import-file discovery order.
    if gnu_ld {
        import::order::sort(&mut needed, |symbol| gnu_order::Key(available[symbol]));
    } else {
        // Every available import borrows this one input slice. Pointer order
        // therefore preserves its discovery ranks, not archive member offsets.
        needed.sort_by_cached_key(|import| std::ptr::from_ref(available[import.symbol.as_slice()]).addr());
    }
    let (delayed, needed): (Vec<_>, Vec<_>) =
        needed.into_iter().partition(|n| delay_load.iter().any(|dll| dll.as_bytes().eq_ignore_ascii_case(&n.dll)));
    if let Some(invalid) = delayed.iter().filter(|n| available[n.symbol.as_slice()].import_type != 0).min_by(|a, b| {
        let (a, b) = (available[a.symbol.as_slice()], available[b.symbol.as_slice()]);
        if gnu_ld {
            gnu_order::Key(a).cmp(&gnu_order::Key(b))
        } else {
            std::ptr::from_ref(a).addr().cmp(&std::ptr::from_ref(b).addr())
        }
    }) {
        let import = available[invalid.symbol.as_slice()];
        let (dll, name, lib) = (&import.dll, &import.name, &import.library);
        bail!("cannot delay-load {lib}({dll}) due to import of data: __declspec(dllimport) {name}");
    }
    // A PE32 image's lookup and address entries are 4 bytes.
    let i386 = machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    let delay = import::delay::plan_with_guard(&delayed, machine == IMAGE_FILE_MACHINE_ARM64, i386, guard_cf)?;
    if gnu_ld && needed.is_empty() {
        sections.adopt_script_null_import();
    }
    let mut idata = if gnu_ld && (!needed.is_empty() || sections.traditional_import.is_none()) {
        import::plan_gnu(&needed, if i386 { 4 } else { 8 })?
    } else {
        import::plan(&needed, if i386 { 4 } else { 8 })?
    };
    let mixed_out = merge_traditional_imports(sections, &needed, &mut idata)?;
    if gnu_ld && mixed_out.is_some() {
        gnu_order::arrange(objects, sections, &needed, &available, &mut idata);
    }
    Ok(ImportPlan { forced_symbols, forced_imports, thunk_syms, idata, delay, mixed_out })
}

fn select_relocation_imports(
    objects: &[CoffObject<'_>],
    placements: &[Vec<Placement>],
    gc: bool,
    selection: &mut ImportSelection<'_>,
) -> Result<()> {
    // With no provider, the no-GC symbol walk cannot select an import.
    if !gc && selection.available.is_empty() {
        return Ok(());
    }
    let defined = selection.defined;
    let candidates: Vec<Result<Vec<_>>> = objects
        .par_iter()
        .enumerate()
        .map(|(object_index, object)| {
            // Keep each name's first use; most relocations repeat an import.
            let mut names = Vec::new();
            let mut seen = FxHashSet::default();
            if !gc {
                for symbol in &object.symbols {
                    let name = object.symbol_name(symbol);
                    if symbol.section_number == IMAGE_SYM_UNDEFINED && seen.insert(name) && !defined.contains_key(name)
                    {
                        names.push(name);
                    }
                }
                return Ok(names);
            }
            for (section_index, _) in object.sections.iter().enumerate() {
                if placements[object_index][section_index].dropped {
                    continue;
                }
                for relocation in object.relocs(section_index) {
                    let symbol = object.symbols.get(relocation.symbol.index()).with_context(|| {
                        format!(
                            "{}: relocation names symbol {} but the table has {}",
                            object.name,
                            relocation.symbol.get(),
                            object.symbols.len()
                        )
                    })?;
                    if symbol.section_number == IMAGE_SYM_UNDEFINED {
                        let name = object.symbol_name(symbol);
                        if seen.insert(name) && !defined.contains_key(name) {
                            names.push(name);
                        }
                    }
                }
            }
            Ok(names)
        })
        .collect();
    // Indexed collection preserves first-use ordering of import slots/thunks.
    let mut selected = FxHashSet::default();
    for names in candidates {
        for name in names? {
            if selected.insert(name) {
                select_import(name, selection);
            }
        }
    }
    Ok(())
}

fn merge_traditional_imports<'a>(
    sections: &mut SectionPlan<'a>,
    needed: &[import::Needed],
    idata: &mut import::Idata,
) -> Result<Option<OutputSectionId>> {
    if idata.size == 0 {
        return Ok(None);
    }
    let Some(traditional) = sections.traditional_import.as_mut() else {
        return Ok(None);
    };
    let descriptor_size = idata.dir_size.checked_sub(20).context("short import table has no null descriptor")?;
    let descriptor_end =
        traditional.dir_size.checked_sub(20).context("traditional import table has no null descriptor")?;
    let descriptor_insert =
        traditional.dir_off.checked_add(descriptor_end).context("mixed import layout exceeds 64 bits")?;
    let output = &mut sections.outsecs[traditional.out.index()];
    let descriptor_growth = align_up(descriptor_size, output.align.max(idata.entry));
    shift_placements(&mut sections.placements, traditional.out, descriptor_insert, descriptor_growth)?;
    output.size = output.size.checked_add(descriptor_growth).context("mixed import layout exceeds 64 bits")?;
    traditional.dir_size =
        traditional.dir_size.checked_add(descriptor_size).context("mixed import layout exceeds 64 bits")?;
    traditional.iat_off =
        traditional.iat_off.checked_add(descriptor_growth).context("mixed import layout exceeds 64 bits")?;

    let iat_insert =
        traditional.iat_off.checked_add(traditional.iat_size).context("mixed import layout exceeds 64 bits")?;
    let iat_growth = align_up(idata.iat_size, output.align.max(idata.entry));
    shift_placements(&mut sections.placements, traditional.out, iat_insert, iat_growth)?;
    output.size = output.size.checked_add(iat_growth).context("mixed import layout exceeds 64 bits")?;
    traditional.iat_size =
        traditional.iat_size.checked_add(iat_growth).context("mixed import layout exceeds 64 bits")?;

    let body_offset = align_up(output.size, 8);
    let entry = idata.entry;
    *idata = import::plan_mixed(needed, descriptor_insert, iat_insert, body_offset, entry)?;
    output.size = idata.size;
    output.align = output.align.max(8);
    output.has_raw = true;
    Ok(Some(traditional.out))
}

fn shift_placements(placements: &mut [Vec<Placement>], output: OutputSectionId, start: u64, amount: u64) -> Result<()> {
    for object_placements in placements {
        for placement in object_placements {
            if !placement.dropped && placement.out == output && placement.off >= start {
                placement.off = placement.off.checked_add(amount).context("mixed import layout exceeds 64 bits")?;
            }
        }
    }
    Ok(())
}
