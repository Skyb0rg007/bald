mod characteristics;
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_LNK_COMDAT,
    IMAGE_SCN_MEM_EXECUTE, align_of_characteristics,
};
use bald_pe_section_plan::{Discovered, attributes::standard_characteristics};
use bald_pe_write_plan::{OutSec, Placement, canonical};
use bald_pe_write_types::{InputSectionRef, OutputSectionId};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

fn output_section(name: &[u8]) -> OutSec {
    OutSec {
        name: name.to_vec(),
        chars: 0,
        align: 1,
        size: 0,
        rva: 0,
        file_off: 0,
        has_raw: false,
        initialized_size: None,
    }
}

type NameClass<'a> = (&'a [u8], u32, &'a [u8]);

fn local_output<'a>(
    name: &'a [u8],
    chars: u32,
    input: &'a [u8],
    sections: &mut Vec<OutSec>,
    names: &mut Vec<NameClass<'a>>,
) -> OutputSectionId {
    let index = OutputSectionId::from_usize_unchecked(sections.len());
    sections.push(output_section(name));
    names.push((name, chars, input));
    index
}

/// How contributions are grouped into output sections.
#[derive(Clone, Copy, Default)]
pub struct DiscoveryOptions {
    pub gnu_ld: bool,
    /// `/GUARD:CF`: code sections align to 16 bytes.
    pub guard_cf: bool,
    /// lld-link: only GCC's `name.suffix` spellings join `name`, as lld's
    /// getOutputSectionName() takes them; GNU ld's script also moves
    /// `.gcc_except_table` into `.text` and `.data2` into `.data`.
    pub lld_link: bool,
    /// A GNU-style link or lld-link's MinGW mode (`-lldmingw`): COMDAT
    /// selection merges `SAME_SIZE` with `ANY`, as lld's MinGW mode does.
    pub mingw: bool,
    /// LLD's MinGW output names end at the first dot after the leading one.
    pub mingw_names: bool,
    /// `/FORCE:MULTIPLE` or GNU `--allow-multiple-definition`: COMDAT
    /// duplicates selection rejects keep the first copy.
    pub force_multiple: bool,
    /// `/FORCE:MULTIPLE`: report each one, where GNU ld keeps them silently.
    pub warn_multiple: bool,
}

pub fn discover<'a>(
    objects: &'a [CoffObject<'a>],
    comdat_kept: &[Vec<bool>],
    selected: Option<&[Vec<bool>]>,
    folds: &FxHashMap<InputSectionRef, InputSectionRef>,
    DiscoveryOptions { gnu_ld, guard_cf, lld_link, mingw_names, .. }: DiscoveryOptions,
) -> Discovered<'a> {
    let split = lld_link || mingw_names;
    // GNU pe.em excludes archive import trampolines if all references use
    // their IAT slots. Index relocation demand once, only for that emulation.
    let demanded: FxHashSet<&[u8]> = if gnu_ld && objects.first().is_some_and(|o| o.header.machine == 0x14c) {
        objects
            .iter()
            .flat_map(|o| {
                (0..o.sections.len()).flat_map(move |si| {
                    o.relocs(si)
                        .filter_map(move |r| o.symbols.get(r.symbol.index()).map(|symbol| o.symbol_name(symbol)))
                })
            })
            .collect()
    } else {
        FxHashSet::default()
    };
    // Classify contributions per object in parallel, then merge the handful of
    // output-section names per object in object order.
    let mut discovered: Vec<_> = objects
        .par_iter()
        .enumerate()
        .map(|(oi, o)| {
            let mut outsecs: Vec<OutSec> = Vec::new();
            let mut out_index: FxHashMap<&'a [u8], OutputSectionId> = FxHashMap::default();
            // Ordinary objects need one name lookup. Only permission variants
            // allocate a second table; the common path hashes no extra flags.
            let mut variants: FxHashMap<(&'a [u8], u32), OutputSectionId> = FxHashMap::default();
            let mut names = Vec::new();
            let mut contributions = Vec::new();
            let mut pl = vec![Placement::default(); o.sections.len()];
            let mut delay_descriptor = false;
            let import_member = !demanded.is_empty()
                && o.sections.iter().enumerate().any(|(si, _)| o.section_name_at(si) == b".idata$5")
                && o.origin.source(&o.name).with_native_parts(|_, member| member.is_some());
            for (si, sh) in o.sections.iter().enumerate() {
                let import_stub = import_member
                    && o.section_name_at(si) == b".text"
                    && o.symbols.iter().any(|s| {
                        s.section_number as usize == si + 1
                            && s.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                    })
                    && !o.symbols.iter().any(|s| {
                        s.section_number as usize == si + 1
                            && s.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                            && demanded.contains(o.symbol_name(s))
                    });
                let droppable = o.is_droppable_section(si) && !o.is_kept_dwarf(si);
                if droppable || import_stub || !comdat_kept[oi][si] {
                    pl[si].dropped = true;
                    pl[si].collected = !droppable && selected.is_some_and(|s| s[oi][si]);
                    continue;
                }
                let name = o.section_name_at(si);
                delay_descriptor |= gnu_ld && name == b".text$2";
                // Traditional import members repeat these exact-width names.
                // Their canonical name and complete sort key are already known.
                let (cn, mut key) = if name.len() == 8 && name.starts_with(b".idata$") {
                    (b".idata".as_slice(), u64::from_be_bytes(name.try_into().unwrap()))
                } else if mingw_names {
                    let end = name
                        .iter()
                        .enumerate()
                        .find_map(|(i, &c)| (c == b'$' || (c == b'.' && i != 0)).then_some(i))
                        .unwrap_or(name.len());
                    // LLD's `shouldStripSectionSuffix`: a MinGW COMDAT in a
                    // standard section names its group after the `$`, so it
                    // keeps input order with the plain section, unsorted.
                    let comdat = sh.characteristics & IMAGE_SCN_LNK_COMDAT != 0
                        && [b".text$".as_slice(), b".data$", b".rdata$", b".pdata$", b".xdata$", b".eh_frame$"]
                            .iter()
                            .any(|prefix| name.starts_with(prefix));
                    (&name[..end], bald_pe_section_order::name_key(if comdat { &name[..end] } else { name }))
                } else {
                    gnu_placement(name, lld_link).unwrap_or((canonical(name), bald_pe_section_order::name_key(name)))
                };
                if gnu_ld {
                    if cn == b".xdata" {
                        key = 1;
                    }
                    if name == b".tls$AAA" {
                        key = 0;
                    }
                    if name.starts_with(b".CRT$") {
                        let group = match name.get(6) {
                            Some(b'C') => 1,
                            Some(b'I') => 2,
                            Some(b'L') => 3,
                            Some(b'P') => 4,
                            Some(b'T') => 5,
                            _ => 6,
                        };
                        key = (key & 0x00ff_ffff_ffff_ffff) | (group << 56);
                    }
                }
                // crtend's `.eh_frame` opens with the table's zero
                // terminator: last, wherever its object falls among archive
                // members (GNU ld keeps the command line's order).
                if cn == b".eh_frame" && o.section_data(sh).starts_with(&[0, 0, 0, 0]) {
                    key = u64::MAX;
                }
                let chars = if split {
                    characteristics::input(cn, sh.characteristics)
                } else {
                    sh.characteristics & 0xFF00_00E0
                };
                let class = if split {
                    chars
                } else if gnu_ld {
                    0
                } else {
                    chars & 0x80
                };
                let idx = match out_index.get(cn) {
                    Some(&idx)
                        if if split {
                            outsecs[idx.index()].chars == chars
                        } else {
                            gnu_ld || outsecs[idx.index()].chars & 0x80 == class
                        } =>
                    {
                        idx
                    }
                    Some(_) => *variants
                        .entry((cn, class))
                        .or_insert_with(|| local_output(cn, class, name, &mut outsecs, &mut names)),
                    None => {
                        let output = local_output(cn, class, name, &mut outsecs, &mut names);
                        out_index.insert(cn, output);
                        output
                    }
                };
                // Standard names always bind their canonical section. Only
                // custom names use input-name priority for named /MERGE rules.
                if split && standard_characteristics(cn).is_none() && name < names[idx.index()].2 {
                    names[idx.index()].2 = name;
                }
                let os = &mut outsecs[idx.index()];
                os.chars |= chars;
                let a = align_of_characteristics(sh.characteristics)
                    .max(if guard_cf && sh.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 { 16 } else { 1 });
                os.align = os.align.max(a);
                pl[si] = Placement {
                    out: idx,
                    off: 0,
                    dropped: false,
                    collected: false,
                    folded: false,
                    local_only: false,
                    script_sequence: 0,
                };
                let input = InputSectionRef::from_indices_unchecked(oi, si);
                if !folds.contains_key(&input) {
                    contributions.push((input, idx, key));
                }
            }
            let delay = if delay_descriptor {
                let mut families = Vec::new();
                let mut descriptor = false;
                for symbol in o.symbols.iter().filter(|symbol| symbol.section_number > 0) {
                    let name = o.symbol_name(symbol);
                    if let Some(stem) = name.strip_prefix(b"__DELAY_IMPORT_DESCRIPTOR_") {
                        descriptor = true;
                        families.push([b"__".as_slice(), stem, b"_iname"].concat());
                    } else if name.starts_with(b"__tailMerge_") || name.starts_with(b"___tailMerge_") {
                        // i386's leading-underscore option decorates this
                        // private thunk too. Retain its actual defined name.
                        families.push(name.to_vec());
                    }
                }
                if descriptor { families } else { Vec::new() }
            } else {
                Vec::new()
            };
            (outsecs, names, pl, contributions, delay)
        })
        .collect();
    // Old dlltool delay slots must stay writable. Discover their symbol
    // families during the existing pass; ordinary links pay no extra scan.
    let delayed: FxHashSet<Vec<u8>> = discovered.iter_mut().flat_map(|(_, _, _, _, names)| names.drain(..)).collect();
    if !delayed.is_empty() {
        for (object, (sections, names, _, _, _)) in objects.iter().zip(&mut discovered) {
            if object.symbols.iter().any(|symbol| delayed.contains(object.symbol_name(symbol))) {
                for (section, (name, _, _)) in sections.iter_mut().zip(names) {
                    if *name == b".idata" {
                        *name = b".didata";
                        section.name = b".didata".to_vec();
                    }
                }
            }
        }
    }
    let mut outsecs: Vec<OutSec> = Vec::new();
    let mut out_index: FxHashMap<&'a [u8], OutputSectionId> = FxHashMap::default();
    let mut groups = FxHashMap::default();
    let mut primary = FxHashMap::default();
    let mut remaps = Vec::with_capacity(discovered.len());
    for (sections, names, _, _, _) in &discovered {
        let mut remap = Vec::with_capacity(names.len());
        for (section, &(name, chars, input_name)) in sections.iter().zip(names) {
            // LLD's standard sections keep their own permissions even if the
            // first input of that name has a different characteristic set.
            if split
                && !out_index.contains_key(name)
                && let Some(default) = standard_characteristics(name)
            {
                let id = *groups.entry((name, default)).or_insert_with(|| {
                    let id = OutputSectionId::from_usize_unchecked(outsecs.len());
                    let mut output = output_section(name);
                    output.chars = default;
                    outsecs.push(output);
                    id
                });
                out_index.insert(name, id);
            }
            let index = *groups.entry((name, chars)).or_insert_with(|| {
                let index = OutputSectionId::from_usize_unchecked(outsecs.len());
                outsecs.push(output_section(name));
                index
            });
            if !split {
                out_index.entry(name).or_insert(index);
            } else if standard_characteristics(name).is_none() {
                let priority = (input_name, chars);
                let previous = primary.entry(name).or_insert(priority);
                if priority <= *previous {
                    *previous = priority;
                    out_index.insert(name, index);
                }
            }
            let output = &mut outsecs[index.index()];
            output.chars |= section.chars;
            if gnu_ld && name == b".idata" {
                output.chars = bald_coff_types::IMAGE_SCN_CNT_INITIALIZED_DATA | bald_coff_types::IMAGE_SCN_MEM_READ;
            }
            if gnu_ld && output.chars & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA) != 0 {
                // A GNU output with code/data contents is not an uninitialized
                // section merely because another contribution is zero-backed.
                output.chars &= !IMAGE_SCN_CNT_UNINITIALIZED_DATA;
            }
            output.align = output.align.max(section.align);
            remap.push(index);
        }
        remaps.push(remap);
    }
    if split {
        characteristics::merge_destinations(objects, &mut outsecs, &mut out_index);
    }
    let remapped: Vec<_> = discovered
        .into_par_iter()
        .zip(remaps)
        .map(|((_, _, mut pl, mut contributions, _), remap)| {
            for placement in &mut pl {
                if !placement.dropped {
                    placement.out = remap[placement.out.index()];
                }
            }
            for (_, out, _) in &mut contributions {
                *out = remap[out.index()];
            }
            (pl, contributions)
        })
        .collect();
    let mut placements = Vec::with_capacity(objects.len());
    let mut contributions = Vec::with_capacity(remapped.iter().map(|(_, c)| c.len()).sum());
    for (pl, local) in remapped {
        placements.push(pl);
        contributions.extend(local);
    }

    Discovered { outsecs, out_index, placements, contributions }
}

/// GNU ld's default PE script places sections GCC names in the ELF style:
/// the output section, and a sort key for the contribution (a name key, or
/// one of the two below). `None` leaves the COFF `$` grouping to decide.
fn gnu_placement(name: &[u8], lld_link: bool) -> Option<(&'static [u8], u64)> {
    // Every `.eh_frame*` in input order: crtbegin's opens the table and
    // crtend's zero terminates it, the per-function fragments between. No
    // name's key starts with a zero byte.
    const INPUT_ORDER: u64 = 1;
    // After the rest of `.text`, as the script ends it.
    const LAST: u64 = u64::MAX;
    let key = || bald_pe_section_order::name_key(name);
    let prefixed = |prefix: &[u8]| name.starts_with(prefix);
    if lld_link && (prefixed(b".gcc_except_table") || matches!(name, b".gcc_exc" | b".data2" | b".jcr")) {
        return None;
    }
    Some(if prefixed(b".text.") || prefixed(b".gnu.linkonce.t.") {
        (b".text", if lld_link { key() } else { bald_pe_section_order::name_key(b".text") })
    } else if prefixed(b".gcc_except_table") || name == b".gcc_exc" {
        (b".text", LAST)
    } else if name == b".ctor" || prefixed(b".ctors.") {
        (b".ctors", key())
    } else if name == b".dtor" || prefixed(b".dtors.") {
        (b".dtors", key())
    } else if prefixed(b".eh_frame") {
        (b".eh_frame", INPUT_ORDER)
    } else if prefixed(b".pdata.") {
        (b".pdata", key())
    } else if prefixed(b".xdata.") {
        (b".xdata", key())
    } else if !lld_link && name == b".init" {
        (b".text", 0)
    } else if !lld_link && matches!(name, b".glue_7t" | b".glue_7") {
        (b".text", LAST - 2)
    } else if !lld_link && name == b".fini" {
        (b".fini", LAST)
    } else if !lld_link && name == b".data_cygwin_nocopy" {
        (b".data", LAST)
    } else if name == b".data2" || name == b".jcr" {
        (b".data", bald_pe_section_order::name_key(b".data"))
    } else {
        return None;
    })
}
