//! Match full-link CFG/SafeSEH metadata selection and resolve current targets.
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_REL_I386_REL32, IMAGE_SCN_MEM_EXECUTE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC,
};
use bald_pe_comdat::Comdat;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::{State, name_key};
use bald_pe_incr_synthetic::{Guard, TABLE_NAMES, mangle};
use bald_pe_write_plan::NO_RVA;

const SECTIONS: [&[u8]; 5] = [
    b".gfids$y",
    b".giats$y",
    b".gljmp$y",
    b".gehcont$y",
    b".sxdata",
];

pub fn rows(
    object: &CoffObject<'_>,
    layout: &Layout,
    active: u8,
) -> Result<[Vec<usize>; 5], String> {
    let features = layout.features;
    let roles = bald_pe_comdat::comdat_info(object).map_err(|e| e.to_string())?;
    let mut rows: [Vec<usize>; 5] = std::array::from_fn(|_| Vec::new());
    for (si, section) in object.sections.iter().enumerate() {
        let Some(kind) = SECTIONS
            .iter()
            .position(|&name| name == object.section_name_at(si))
        else {
            continue;
        };
        if active & (1 << kind) == 0
            || (kind < 3 && features & 0x800 == 0)
            || (kind == 3 && features & 0x4000 == 0)
        {
            continue;
        }
        if kind < 4 {
            let mut owner = si;
            for depth in 0..=roles.len() {
                if depth == roles.len() {
                    return Err("cyclic CFG COMDAT association".into());
                }
                match roles[owner] {
                    Some(Comdat::Associative { parent }) => owner = parent.index(),
                    _ => break,
                }
            }
            if owner != si && layout.outs.get(owner).copied().flatten().is_none() {
                continue;
            }
        }
        let bytes = object.section_data(section);
        if !bytes.len().is_multiple_of(4) {
            return Err("malformed CFG/SafeSEH symbol-index section".into());
        }
        for word in bytes.as_chunks::<4>().0 {
            let index = u32::from_le_bytes(*word) as usize;
            let symbol = object
                .symbols
                .get(index)
                .ok_or("CFG/SafeSEH metadata names a missing symbol")?;
            if symbol.storage_class == 0 {
                return Err("CFG/SafeSEH metadata names an auxiliary symbol".into());
            }
            rows[kind].push(index);
        }
    }
    Ok(rows)
}

fn address(
    state: &State,
    object: &CoffObject<'_>,
    layout: &Layout,
    index: usize,
    kind: usize,
    explicit: bool,
    guard: &Guard<'_>,
) -> Option<u64> {
    let symbol = object.symbols.get(index)?;
    let executable = |out: u32| state.outputs[out as usize].chars & IMAGE_SCN_MEM_EXECUTE != 0;
    if layout.public.get(index).is_some_and(|&rva| rva != NO_RVA) {
        let si = usize::try_from(symbol.section_number)
            .ok()?
            .checked_sub(1)?;
        let out = layout.outs.get(si).copied().flatten()?;
        return (explicit || kind != 0 || executable(out) && symbol.sym_type & 0x30 == 0x20)
            .then_some(layout.public[index]);
    }
    if symbol.storage_class == IMAGE_SYM_CLASS_STATIC {
        return None;
    }
    let name = object.symbol_name(symbol);
    // An address an uninstrumented object takes by name is a FID only for
    // an input's COFF function, as the full link (`bald-pe-security`) asks.
    let function = |out: u32| {
        executable(out) && (explicit || guard.untyped.binary_search(&name_key(name)).is_err())
    };
    if name.starts_with(b"__") {
        let pe32 = state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
        for (i, &table) in TABLE_NAMES.iter().enumerate().skip(kind) {
            if guard.owned & (1 << i) != 0 && name == mangle(table, pe32) {
                return guard.origins[i].and_then(|(_, rva, out)| {
                    (kind != 0 || function(out)).then_some(u64::from(rva))
                });
            }
        }
    }
    match state.resolve(name)? {
        Resolved::Defined { rva, out } => (kind != 0 || function(out)).then_some(rva),
        Resolved::Address(rva) => {
            let slots = &guard.slots;
            let at = slots.partition_point(|row| u64::from(row.0) <= rva);
            let pointer = if state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 {
                4
            } else {
                8
            };
            let slot = at.checked_sub(1).is_some_and(|at| {
                rva < u64::from(slots[at].1)
                    && (rva - u64::from(slots[at].0)).is_multiple_of(pointer)
            });
            (kind == 1 || !slot).then_some(rva)
        }
        Resolved::Absolute(_) | Resolved::Gone => None,
    }
}

pub fn values(
    state: &State,
    object: &CoffObject<'_>,
    layout: &Layout,
    rows: &[usize],
    kind: usize,
    guard: &Guard<'_>,
) -> Result<Vec<u32>, String> {
    let mut values = Vec::new();
    let mut add = |rva| -> Result<(), String> {
        values.push(u32::try_from(rva).map_err(|_| "guard target RVA exceeds u32")?);
        Ok(())
    };
    for &index in rows {
        if let Some(rva) = address(state, object, layout, index, kind, true, guard) {
            add(rva)?;
        }
    }
    if kind == 0 && layout.features & 0x800 == 0 {
        // A full link scans every linked section, `.pdata` included, which
        // a layout places in the exception table rather than in `outs`.
        let pe32 = state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
        for (si, _) in object.sections.iter().enumerate() {
            if layout.outs.get(si).copied().flatten().is_some() || layout.pdata.contains(&si) {
                for reloc in object.relocs(si) {
                    // An x86 REL32 is a direct call or jump, as the full
                    // link (`bald-pe-security`) and lld-link skip it.
                    if pe32 && reloc.rtype == IMAGE_REL_I386_REL32 {
                        continue;
                    }
                    if let Some(rva) = address(
                        state,
                        object,
                        layout,
                        reloc.symbol.index(),
                        kind,
                        false,
                        guard,
                    ) {
                        add(rva)?;
                    }
                }
            }
        }
    }
    Ok(values)
}

/// Keep `Guard::untyped` exact: a changed object's external definition in
/// an executable section must keep whether it is a COFF function, which the
/// unchanged objects' FIDs depend on, or the patch relinks in full.
pub fn keep_types(
    state: &State,
    object: &CoffObject<'_>,
    layout: &Layout,
    guard: &Guard<'_>,
) -> Result<(), String> {
    for symbol in &object.symbols {
        if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || symbol.section_number <= 0 {
            continue;
        }
        let Some(out) = layout
            .outs
            .get(symbol.section_number as usize - 1)
            .copied()
            .flatten()
        else {
            continue;
        };
        if state.outputs[out as usize].chars & IMAGE_SCN_MEM_EXECUTE == 0 {
            continue;
        }
        let name = object.symbol_name(symbol);
        let untyped = symbol.sym_type & 0x30 != 0x20;
        if untyped != guard.untyped.binary_search(&name_key(name)).is_ok() {
            return Err(format!(
                "{}: {} changes whether a CFG function is defined, requiring a full link",
                object.name,
                String::from_utf8_lossy(name)
            ));
        }
    }
    Ok(())
}
