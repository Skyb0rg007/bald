//! Keep a /GUARD:CF image's tables true after a patch: the valid call
//! targets, address-taken import slots, longjmp targets and EH
//! continuations. Entries inside the changed objects' old ranges go, except
//! addresses that stay pinned (other code may still use them), and the
//! changed objects' entries come in as a full link collects them. A table
//! that grows moves to `.rdata`'s reserve, and the load configuration
//! points at it.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SYM_CLASS_STATIC};
use bald_pe_comdat::Comdat;
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::tables;
use bald_pe_write_plan::NO_RVA;
use rustc_hash::{FxHashMap, FxHashSet};

/// Per table: its metadata section, the load configuration's (table VA,
/// count) offsets, and the guard flag that enables it (0: always).
const TABLES: [(&[u8], usize, u32); 4] = [
    (b".gfids$y", 0x80, 0),
    (b".giats$y", 0xa0, 0),
    (b".gljmp$y", 0xb0, 0x10000),
    (b".gehcont$y", 0x108, 0x400000),
];

const TABLES32: [(&[u8], usize, u32); 4] = [
    (b".gfids$y", 0x50, 0),
    (b".giats$y", 0x68, 0),
    (b".gljmp$y", 0x70, 0x10000),
    (b".gehcont$y", 0xa4, 0x400000),
];

/// Whether the image has guard tables a patch must keep.
pub fn enabled(state: &State) -> bool {
    let name: &[u8] = if state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 {
        b"___guard_flags"
    } else {
        b"__guard_flags"
    };
    matches!(state.resolve(name), Some(Resolved::Absolute(flags)) if flags & 0x400 != 0)
}

fn read_word(image: &Image<'_>, at: usize, width: usize) -> Result<u64, String> {
    let bytes = image
        .read(at, width)
        .ok_or("the load configuration is outside the image")?;
    Ok(if width == 4 {
        u64::from(u32::from_le_bytes(bytes[..4].try_into().unwrap()))
    } else {
        u64::from_le_bytes(bytes[..8].try_into().unwrap())
    })
}

/// Where `rva` lies in the file.
fn file_offset(state: &State, rva: u64) -> Option<usize> {
    let o = state
        .outputs
        .iter()
        .find(|o| rva >= o.rva && rva < o.rva + o.size)?;
    Some((o.file_off + rva - o.rva) as usize)
}

/// What a changed object adds to table `kind`, as a full link collects it.
fn entries(
    state: &State,
    object: &CoffObject<'_>,
    layout: &Layout,
    kind: usize,
    flags: u32,
) -> Vec<u32> {
    let features = object
        .symbols
        .iter()
        .filter(|s| object.symbol_name(s) == b"@feat.00")
        .fold(0, |features, s| features | s.value);
    let (cf, ehcont) = (features & 0x800 != 0, features & 0x4000 != 0);
    let wanted = match kind {
        0 | 1 => cf,
        2 => cf && flags & TABLES[2].2 != 0,
        _ => ehcont && flags & TABLES[3].2 != 0,
    };
    let executable = |out: u32| state.outputs[out as usize].chars & IMAGE_SCN_MEM_EXECUTE != 0;
    // A symbol's address: its own (public) address if the object defines
    // it, else how the image resolves the name.
    let address = |index: usize, explicit: bool| -> Option<u64> {
        let symbol = object.symbols.get(index)?;
        if layout.public.get(index).is_some_and(|&rva| rva != NO_RVA) {
            let out = layout
                .outs
                .get(symbol.section_number as usize - 1)
                .copied()
                .flatten()?;
            let function = symbol.sym_type & 0x30 == 0x20;
            return (explicit || kind != 0 || (executable(out) && function))
                .then_some(layout.public[index]);
        }
        if symbol.storage_class == IMAGE_SYM_CLASS_STATIC {
            return None;
        }
        match state.resolve(object.symbol_name(symbol))? {
            Resolved::Defined { rva, out } => (kind != 0 || executable(out)).then_some(rva),
            Resolved::Address(rva) => Some(rva),
            _ => None,
        }
    };
    let roles = bald_pe_comdat::comdat_info(object).unwrap_or_default();
    let mut out = Vec::new();
    for (si, section) in object.sections.iter().enumerate() {
        let name = object.section_name_at(si);
        if name == TABLES[kind].0 {
            if !wanted {
                continue;
            }
            // Metadata of a COMDAT this link left out is left out too.
            let mut owner = si;
            for _ in 0..roles.len() {
                match roles.get(owner).copied().flatten() {
                    Some(Comdat::Associative { parent }) => owner = parent.index(),
                    _ => break,
                }
            }
            if owner != si && layout.outs.get(owner).copied().flatten().is_none() {
                continue;
            }
            for bytes in object.section_data(section).as_chunks::<4>().0 {
                if let Some(rva) = address(u32::from_le_bytes(*bytes) as usize, true) {
                    out.push(rva as u32);
                }
            }
        } else if kind == 0 && !cf && layout.outs.get(si).copied().flatten().is_some() {
            // Without guard metadata, anything the object refers to may be
            // called indirectly.
            for r in object.relocs(si) {
                if let Some(rva) = address(r.symbol.index(), false) {
                    out.push(rva as u32);
                }
            }
        }
    }
    out
}

pub fn rewrite(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    removed: &[(u64, u64)],
    image: &mut Image<'_>,
    bases: &mut Vec<(u64, u16)>,
) -> Result<(), String> {
    let pe32 = state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    let width = if pe32 { 4 } else { 8 };
    let table_specs = if pe32 { &TABLES32 } else { &TABLES };
    let Some(Resolved::Defined {
        rva: config_rva, ..
    }) = [b"_load_config_used".as_slice(), b"__load_config_used"]
        .into_iter()
        .find_map(|name| state.resolve(name))
    else {
        return Err("a /GUARD:CF image without a load configuration".into());
    };
    let config =
        file_offset(state, config_rva).ok_or("the load configuration is outside the image")?;
    let size = read_word(image, config, 4)? as usize;
    let flags = read_word(image, config + if pe32 { 0x58 } else { 0x90 }, 4)? as u32;
    let stride = 4 + (flags >> 28) as usize;
    let sources = if stride > 4 {
        let config_changed = objects.iter().zip(layouts).any(|((_, object), layout)| {
            layout.placed.iter().any(|p| {
                let from = state.outputs[p.out as usize].rva + p.off;
                from <= config_rva
                    && config_rva - from < u64::from(object.sections[p.section].size_of_raw_data)
            })
        });
        if state.guard_sources.is_none() || config_changed {
            let mut roots = [0; 4];
            for (kind, &(_, field, _)) in table_specs.iter().enumerate() {
                if field + 2 * width <= size {
                    roots[kind] = read_word(image, config + field, width)?;
                }
            }
            state.guard_sources = Some(roots);
        }
        state.guard_sources
    } else {
        None
    };
    // Pinned addresses stay valid targets: other code may still use them.
    let kept: FxHashSet<u64> = layouts
        .iter()
        .flat_map(|layout| layout.detail.pinned.iter().map(|p| p.rva))
        .collect();
    for (kind, &(_, field, _)) in table_specs.iter().enumerate() {
        if field + 2 * width > size {
            continue;
        }
        let va = read_word(image, config + field, width)?;
        let count = read_word(image, config + field + width, width)? as usize;
        let mut values: Vec<u32> = Vec::new();
        let mut metadata: FxHashMap<u32, [u8; 15]> = FxHashMap::default();
        if va != 0 && count != 0 {
            let at = file_offset(state, va - state.image_base)
                .ok_or("a guard table is outside the image")?;
            let bytes = image
                .read(
                    at,
                    count
                        .checked_mul(stride)
                        .ok_or("guard table size overflows")?,
                )
                .ok_or("a guard table is outside the image")?;
            if stride == 4 {
                values.extend(
                    bytes
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|b| u32::from_le_bytes(*b)),
                );
            } else {
                // GuardFlags supplies the optional row width for all these
                // RVA tables. Keep metadata attached to its target, including
                // suppression flags; new targets have zero metadata.
                for row in bytes.chunks_exact(stride) {
                    let rva = u32::from_le_bytes(row[..4].try_into().unwrap());
                    let mut extra = [0; 15];
                    extra[..stride - 4].copy_from_slice(&row[4..]);
                    if metadata.insert(rva, extra).is_some_and(|old| old != extra) {
                        return Err("conflicting guard metadata for one target".into());
                    }
                    values.push(rva);
                }
            }
        }
        let old = values.len();
        values.retain(|&rva| {
            !tables::in_ranges(removed, u64::from(rva)) || kept.contains(&u64::from(rva))
        });
        for ((_, object), layout) in objects.iter().zip(layouts) {
            values.extend(entries(state, object, layout, kind, flags));
        }
        values.sort_unstable();
        values.dedup();
        if values.is_empty() && old == 0 {
            continue;
        }
        if let Some(source) = sources
            .map(|roots| roots[kind])
            .filter(|&source| source != 0)
            && !values.is_empty()
        {
            // A table moved to reserve is an output copy. Metadata in an
            // input-defined table may now name re-placed private targets;
            // refresh those rows from their original, currently emitted data.
            let rva = source
                .checked_sub(state.image_base)
                .ok_or("invalid guard source VA")?;
            let at =
                file_offset(state, rva).ok_or("a guard metadata source is outside the image")?;
            let bytes = image
                .read(
                    at,
                    values
                        .len()
                        .checked_mul(stride)
                        .ok_or("guard source size overflows")?,
                )
                .ok_or("a guard metadata source is outside the image")?;
            for row in bytes.chunks_exact(stride) {
                let mut extra = [0; 15];
                extra[..stride - 4].copy_from_slice(&row[4..]);
                metadata.insert(u32::from_le_bytes(row[..4].try_into().unwrap()), extra);
            }
        }
        let bytes: Vec<u8> = if stride == 4 {
            values.iter().flat_map(|v| v.to_le_bytes()).collect()
        } else {
            let mut bytes = Vec::with_capacity(values.len() * stride);
            for value in &values {
                bytes.extend_from_slice(&value.to_le_bytes());
                bytes.extend_from_slice(
                    &metadata.get(value).copied().unwrap_or_default()[..stride - 4],
                );
            }
            bytes
        };
        let at = if values.len() <= old {
            file_offset(state, va - state.image_base).ok_or("a guard table is outside the image")?
        } else {
            // It grows: a new place in .rdata's reserve.
            let out = state
                .outputs
                .iter()
                .position(|o| o.name == b".rdata" && o.reserve.1 != 0)
                .ok_or("guard tables have no reserve to grow into")?;
            let o = &mut state.outputs[out];
            let off = o.cursor.next_multiple_of(4);
            if off + bytes.len() as u64 > o.reserve.1 {
                return Err("the reserve of .rdata is full".into());
            }
            o.cursor = off + bytes.len() as u64;
            image.write(
                config + field,
                &(state.image_base + o.rva + off).to_le_bytes()[..width],
            )?;
            if va == 0 {
                // An empty table's field held no address to relocate.
                bases.push((config_rva + field as u64, if pe32 { 3 } else { 10 }));
            }
            (o.file_off + off) as usize
        };
        image.write(at, &bytes)?;
        image.write(
            config + field + width,
            &(values.len() as u64).to_le_bytes()[..width],
        )?;
    }
    Ok(())
}
