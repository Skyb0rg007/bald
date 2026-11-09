use anyhow::{Context, Result};
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use bald_pe_section_plan::{CallGraphOptions, Contribution};
use bald_pe_write_plan::Placement;
use bald_pe_write_types::{InputSectionRef, OutputSectionId};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
mod call_graph;
pub mod order_file;
mod short_names;
const LARGE_SORT_MIN_CONTRIBUTIONS: usize = 32 * 1024;
const IDATA_2_KEY: u64 = u64::from_be_bytes(*b".idata$2");
const IDATA_4_KEY: u64 = u64::from_be_bytes(*b".idata$4");
const IDATA_5_KEY: u64 = u64::from_be_bytes(*b".idata$5");
const IDATA_6_KEY: u64 = u64::from_be_bytes(*b".idata$6");
const IDATA_7_KEY: u64 = u64::from_be_bytes(*b".idata$7");
/// A section name's sort key: its first eight bytes, big-endian.
pub fn name_key(name: &[u8]) -> u64 {
    let mut bytes = [0u8; 8];
    let n = name.len().min(8);
    bytes[..n].copy_from_slice(&name[..n]);
    u64::from_be_bytes(bytes)
}

fn stable_radix_sort(contributions: &mut Vec<Contribution>) {
    if contributions.len() < 2 {
        return;
    }
    let mut scratch = vec![contributions[0]; contributions.len()];
    stable_radix_sort_reusing(contributions, &mut scratch);
}

fn stable_radix_sort_reusing(contributions: &mut Vec<Contribution>, scratch: &mut Vec<Contribution>) {
    // One variability pass is cheaper than counting every invariant high byte
    // in the section-name and output-section keys.
    let first = contributions[0];
    let mut output_diff = 0u32;
    let mut key_diff = 0u64;
    for &(_, output, key) in &contributions[1..] {
        output_diff |= output.get() ^ first.1.get();
        key_diff |= key ^ first.2;
    }
    for shift in (0..64).step_by(8) {
        if (key_diff >> shift) as u8 == 0 {
            continue;
        }
        radix_pass(contributions, scratch, |contribution| (contribution.2 >> shift) as u8);
        std::mem::swap(contributions, scratch);
    }
    for shift in (0..32).step_by(8) {
        if (output_diff >> shift) as u8 == 0 {
            continue;
        }
        radix_pass(contributions, scratch, |contribution| (contribution.1.get() >> shift) as u8);
        std::mem::swap(contributions, scratch);
    }
}

fn radix_pass(source: &[Contribution], destination: &mut [Contribution], byte: impl Fn(&Contribution) -> u8 + Sync) {
    if source.len() >= LARGE_SORT_MIN_CONTRIBUTIONS && rayon::current_num_threads() > 1 {
        const CHUNK: usize = 16384;
        let counts: Vec<_> = source
            .par_chunks(CHUNK)
            .map(|chunk| {
                let mut counts = [0usize; 256];
                for value in chunk {
                    counts[usize::from(byte(value))] += 1;
                }
                counts
            })
            .collect();
        let mut positions = vec![[0usize; 256]; counts.len()];
        let mut offset = 0;
        for bucket in 0..256 {
            for (position, count) in positions.iter_mut().zip(&counts) {
                position[bucket] = offset;
                offset += count[bucket];
            }
        }
        let writer = bald_parallel_write::SharedMut::new(destination);
        source.par_chunks(CHUNK).zip(positions).for_each(|(chunk, mut positions)| {
            for &value in chunk {
                let bucket = usize::from(byte(&value));
                // SAFETY: ordered bucket/chunk prefix sums assign each input
                // a unique output slot, preserving input order within a key.
                unsafe {
                    writer.write(positions[bucket], value);
                }
                positions[bucket] += 1;
            }
        });
        return;
    }
    let mut positions = [0usize; 256];
    for contribution in source {
        positions[usize::from(byte(contribution))] += 1;
    }
    let mut next = 0;
    for position in &mut positions {
        let count = *position;
        *position = next;
        next += count;
    }
    for &contribution in source {
        let bucket = usize::from(byte(&contribution));
        destination[positions[bucket]] = contribution;
        positions[bucket] += 1;
    }
}

/// Keys are the first eight bytes of the full name (or GNU placement keys no
/// name begins with); equal name keys fall back to the whole names, so
/// `.CRT$XCA` sorts before `.CRT$XCAA` whatever the input order.
fn key_order<'a>(a_key: u64, b_key: u64, names: impl FnOnce() -> (&'a [u8], &'a [u8])) -> std::cmp::Ordering {
    let order = a_key.cmp(&b_key);
    if order != std::cmp::Ordering::Equal {
        return order;
    }
    let (a_name, b_name) = names();
    if name_key(a_name) == a_key && name_key(b_name) == b_key
        || a_name.starts_with(b".CRT$")
            && b_name.starts_with(b".CRT$")
            && name_key(a_name) & 0x00ff_ffff_ffff_ffff == a_key & 0x00ff_ffff_ffff_ffff
            && name_key(b_name) & 0x00ff_ffff_ffff_ffff == b_key & 0x00ff_ffff_ffff_ffff
    {
        a_name.cmp(b_name)
    } else {
        order
    }
}

pub fn order(
    objects: &[CoffObject<'_>],
    placements: &[Vec<Placement>],
    folds: &FxHashMap<InputSectionRef, InputSectionRef>,
    mut contributions: Vec<Contribution>,
    call_graph: CallGraphOptions<'_>,
    phase: &mut dyn FnMut(&str),
) -> Result<Vec<Contribution>> {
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
    // dlltool -y's delay-import header keeps its descriptor in `.text$2`
    // (its `.idata$2` is empty); members name the header's `__tailMerge_`
    // thunk instead of relocating `.idata$7`, and the descriptor's DLL name
    // field (offset 4) is the tail's symbol. GNU ld groups them by member
    // name, which keeps the same header, members, tail order.
    let mut delay_heads: FxHashMap<Vec<u8>, Vec<u8>> = FxHashMap::default();
    for (oi, object) in objects.iter().enumerate() {
        let Some(descriptor) = object.symbols.iter().find(|symbol| {
            symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                && symbol.section_number > 0
                && object.symbol_name(symbol).starts_with(b"__DELAY_IMPORT_DESCRIPTOR_")
        }) else {
            continue;
        };
        let group = object.symbol_name(descriptor).to_vec();
        for symbol in &object.symbols {
            if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number > 0 {
                delay_heads.insert(object.symbol_name(symbol).to_vec(), group.clone());
            }
        }
        let si = descriptor.section_number as usize - 1;
        for relocation in object.relocs(si) {
            if relocation.virtual_address != descriptor.value + 4 {
                continue;
            }
            let symbol = object
                .symbols
                .get(relocation.symbol.index())
                .with_context(|| format!("{}: relocation symbol is outside the symbol table", object.name))?;
            tail_group.insert(object.symbol_name(symbol).to_vec(), group.clone());
        }
        import_heads.insert(group.clone());
        import_group[oi] = Some(group);
        import_role[oi] = 0;
    }
    for (oi, object) in objects.iter().enumerate() {
        for (si, section) in object.sections.iter().enumerate() {
            if object.section_name_at(si) != b".idata$2" || section.size_of_raw_data == 0 {
                continue;
            }
            let Some(group) = object
                .symbols
                .iter()
                .find(|symbol| {
                    symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number as usize == si + 1
                })
                .map(|symbol| object.symbol_name(symbol).to_vec())
            else {
                continue;
            };
            import_heads.insert(group.clone());
            import_group[oi] = Some(group.clone());
            import_role[oi] = 0;
            for relocation in object.relocs(si) {
                if relocation.virtual_address != 12 {
                    continue;
                }
                let symbol = object
                    .symbols
                    .get(relocation.symbol.index())
                    .with_context(|| format!("{}: relocation symbol is outside the symbol table", object.name))?;
                tail_group.insert(object.symbol_name(symbol).to_vec(), group.clone());
            }
        }
    }
    for (oi, object) in objects.iter().enumerate() {
        if import_heads.is_empty() {
            break;
        }
        if import_group[oi].is_some() {
            continue;
        }
        let mut group = None;
        for section_index in 0..object.sections.len() {
            if object.section_name_at(section_index) != b".idata$7" {
                continue;
            }
            for relocation in object.relocs(section_index) {
                let symbol = object
                    .symbols
                    .get(relocation.symbol.index())
                    .with_context(|| format!("{}: relocation symbol is outside the symbol table", object.name))?;
                let name = object.symbol_name(symbol);
                if import_heads.contains(name) {
                    group = Some(name.to_vec());
                    break;
                }
            }
        }
        if group.is_none() {
            group = object
                .symbols
                .iter()
                .filter(|symbol| symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number == 0)
                .find_map(|symbol| {
                    let name = object.symbol_name(symbol);
                    import_heads.get(name).cloned()
                });
        }
        if group.is_none() && !delay_heads.is_empty() {
            group = object
                .symbols
                .iter()
                .filter(|symbol| symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number == 0)
                .find_map(|symbol| delay_heads.get(object.symbol_name(symbol)).cloned());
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

    // GNU SORT(*) and LLD MinGW order archive-qualified imports by archive
    // first. Cache the complete key once so comparison and radix paths agree.
    for (index, group) in import_group.iter_mut().enumerate() {
        let Some(group) = group else {
            continue;
        };
        let object = &objects[index];
        object.origin.source(&object.name).with_native_parts(|archive, member| {
            let Some(member) = member else {
                return;
            };
            let mut qualified = Vec::with_capacity(archive.len() + group.len() + member.len() + 3);
            qualified.extend_from_slice(archive);
            qualified.push(0);
            qualified.extend_from_slice(group);
            qualified.push(0);
            qualified.push(import_role[index]);
            if import_role[index] == 1 {
                qualified.extend_from_slice(member);
            }
            *group = qualified;
        });
    }

    phase("pe-section-import-groups");
    // A `$` suffix controls contribution order even when the objects arrived
    // in the opposite command-line order. Use a stable sort so every block of
    // identical full section names remains contiguous while retaining input
    // order within that block, except for the GNU import groups above. Parallel
    // sorting only pays off for large contribution sets.
    let compare = |&(a_input, a_out, a_key): &(InputSectionRef, OutputSectionId, u64),
                   &(b_input, b_out, b_key): &(InputSectionRef, OutputSectionId, u64)| {
        let a_object = a_input.object().index();
        let b_object = b_input.object().index();
        let out_order = a_out.cmp(&b_out);
        if out_order != std::cmp::Ordering::Equal {
            return out_order;
        }
        let name_order = key_order(a_key, b_key, || {
            (
                objects[a_object].section_name_at(a_input.section().index()),
                objects[b_object].section_name_at(b_input.section().index()),
            )
        });
        let grouped_import = name_order == std::cmp::Ordering::Equal
            && matches!(a_key, IDATA_2_KEY | IDATA_4_KEY | IDATA_5_KEY | IDATA_6_KEY | IDATA_7_KEY);
        if name_order != std::cmp::Ordering::Equal || !grouped_import {
            return name_order;
        }
        import_group[a_object]
            .cmp(&import_group[b_object])
            .then_with(|| import_role[a_object].cmp(&import_role[b_object]))
    };
    let fixed_width_order = contributions.len() >= LARGE_SORT_MIN_CONTRIBUTIONS
        && contributions.iter().all(|&(input, _, key)| {
            !matches!(key, IDATA_2_KEY | IDATA_4_KEY | IDATA_5_KEY | IDATA_6_KEY | IDATA_7_KEY)
                && objects[input.object().index()].section_name_at(input.section().index()).len() <= 8
        });
    if fixed_width_order {
        // Numeric order of the big-endian name key is bytewise COFF name
        // order. A stable LSD radix sort retains input order for equal names
        // and avoids repeatedly invoking the comparison closure on the large
        // fixed-width contribution sets emitted by C++ and debug builds.
        stable_radix_sort(&mut contributions);
    } else if short_names::sort(&mut contributions, objects, &import_group, &import_role) {
        // All names fit their numeric keys; the cached key also includes the
        // exact GNU import-group/role order and keeps equal inputs stable.
    } else if contributions.len() >= LARGE_SORT_MIN_CONTRIBUTIONS {
        contributions.par_sort_by(compare);
    } else {
        contributions.sort_by(compare);
    }
    if !call_graph.order.is_empty() {
        order_file::apply(objects, &mut contributions, call_graph.order);
    } else if call_graph.enabled {
        call_graph::order(
            objects,
            placements,
            folds,
            &mut contributions,
            (call_graph.named, call_graph.named_file, call_graph.print_symbol_order),
        )?;
    }
    phase("pe-section-sort");
    Ok(contributions)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_name_keys_compare_whole_names() {
        let key = |name: &'static [u8]| (name_key(name), name);
        let mut names = [key(b".CRT$XCZ"), key(b".CRT$XCAA"), key(b".CRT$XCA"), key(b".CRT$XCU"), key(b".CRT$XCAB")];
        names.sort_by(|a, b| key_order(a.0, b.0, || (a.1, b.1)));
        let sorted: Vec<&[u8]> = names.iter().map(|&(_, name)| name).collect();
        assert_eq!(sorted, [&b".CRT$XCA"[..], b".CRT$XCAA", b".CRT$XCAB", b".CRT$XCU", b".CRT$XCZ"]);
        // GNU placement keys keep input order among themselves.
        assert_eq!(key_order(1, 1, || (&b".eh_frame$b"[..], &b".eh_frame$a"[..])), std::cmp::Ordering::Equal);
    }

    #[test]
    fn radix_order_matches_stable_comparison_sort() {
        let keys = [
            0,
            1,
            0x100,
            0x1_0000,
            0x1_0000_0000,
            u64::from_be_bytes(*b".debug$S"),
            u64::from_be_bytes(*b".text\0\0\0"),
            u64::MAX,
        ];
        let outputs = [0, 1, 255, 256, 65_535];
        let mut actual = Vec::new();
        for original in (0..1000).rev() {
            for &key in keys.iter().rev() {
                for &output in outputs.iter().rev() {
                    actual.push((
                        InputSectionRef::from_indices_unchecked(original, actual.len()),
                        OutputSectionId::from_u32(output),
                        key,
                    ));
                }
            }
        }
        let mut expected = actual.clone();
        expected.sort_by_key(|&(_, output, key)| (output, key));

        for threads in [1, 4] {
            let mut sorted = actual.clone();
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap()
                .install(|| stable_radix_sort(&mut sorted));
            assert_eq!(sorted, expected);
        }
    }
}

/// GNU ld's PE script order for the DWARF sections it names.
pub fn dwarf_rank(name: &[u8]) -> usize {
    const ORDER: &[&[u8]] = &[
        b".debug_aranges",
        b".debug_pubnames",
        b".debug_info",
        b".debug_abbrev",
        b".debug_line",
        b".debug_frame",
        b".debug_str",
        b".debug_loc",
        b".debug_macinfo",
        b".debug_weaknames",
        b".debug_funcnames",
        b".debug_typenames",
        b".debug_varnames",
        b".debug_pubtypes",
        b".debug_ranges",
        b".debug_types",
        b".debug_addr",
        b".debug_line_str",
        b".debug_loclists",
        b".debug_macro",
        b".debug_names",
        b".debug_rnglists",
        b".debug_str_offsets",
        b".debug_sup",
        b".debug_gdb_scripts",
    ];
    ORDER.iter().position(|&known| known == name).unwrap_or(ORDER.len())
}

/// Characteristics that identify a well-known LLD output, rather than a custom variant.
#[inline]
pub fn standard_characteristics(name: &[u8]) -> Option<u32> {
    Some(match name {
        b".text" => 0x6000_0020,
        b".bss" => 0xc000_0080,
        b".data" => 0xc000_0040,
        b".rdata" | b".pdata" | b".xdata" | b".idata" | b".edata" | b".didat" => 0x4000_0040,
        _ => return None,
    })
}
