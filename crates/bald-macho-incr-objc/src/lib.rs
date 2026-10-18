//! Add selector stubs while preserving existing source and runtime-array cells.
#![forbid(unsafe_code)]
use bald_macho_core::Arch;
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_state::StateView;
use bald_macho_names::NameId;
use rustc_hash::FxHashMap;
pub mod emit;
pub struct Added {
    pub name: Vec<u8>,
    pub stub: u64,
    pub selref: u64,
    pub string: u64,
    pub method: Vec<u8>,
    pub got: u64,
    pub span: u64,
}

/// The selector names are linker synthetics. Their actual dylib dependency
/// is _objc_msgSend, which must also enter each source object's reference ledger.
pub fn prepare(
    mini: &mut Mini,
    state: &StateView<'_>,
    new: &FxHashMap<String, i64>,
) -> Result<(), String> {
    let selectors: rustc_hash::FxHashSet<_> = mini
        .imports
        .names
        .iter()
        .copied()
        .filter(|&name| mini.names.get(name).starts_with(b"_objc_msgSend$"))
        .collect();
    if selectors.is_empty() {
        return Ok(());
    }
    for selector in &selectors {
        mini.imports.names.remove(selector);
        mini.import_ordinal.remove(selector);
    }
    let mut called = rustc_hash::FxHashSet::default();
    for (oi, object) in mini.objects.iter().enumerate() {
        for (ai, section) in object.sections.iter().enumerate() {
            if mini
                .placements
                .get(bald_macho_ids::AtomId::from_indices_unchecked(oi, ai))
                .is_none()
            {
                continue;
            }
            for r in &section.relocs {
                if !r.is_extern()
                    || !matches!(
                        bald_macho_core::import_ref_kind(mini.arch, r.r_type()),
                        Some(bald_macho_core::ImportRef::Call)
                    )
                {
                    continue;
                }
                let name =
                    mini.object_names
                        .get(bald_macho_ids::InputSymbolId::from_indices_unchecked(
                            oi,
                            r.symbolnum() as usize,
                        ));
                if selectors.contains(&name) {
                    called.insert(name);
                }
            }
        }
    }
    if called.is_empty() {
        return Ok(());
    }
    for name in called {
        mini.imports.objc_stub.entry(name).or_insert(0);
    }
    let name = mini.names.intern_unchecked(b"_objc_msgSend");
    let old = state.import("_objc_msgSend");
    let ordinal = mini
        .import_ordinal
        .get(&name)
        .map(|ordinal| ordinal.raw())
        .or_else(|| old.as_ref().map(|import| import.ordinal))
        .or_else(|| new.get("_objc_msgSend").copied())
        .ok_or("selector stubs have no _objc_msgSend provider")?;
    mini.imports.names.insert(name);
    mini.import_ordinal
        .insert(name, bald_macho_ids::DylibOrdinal::from_raw(ordinal));
    if let Some(import) = old
        && import.got != 0
    {
        mini.imports.got.insert(name, import.got);
    }
    Ok(())
}

fn take(mini: &mut Mini, index: usize, size: u64, align: u64) -> Result<u64, String> {
    let at = mini.cursors[index].next_multiple_of(align);
    if at
        .checked_add(size)
        .is_none_or(|end| end > mini.out_secs[index].size)
    {
        return Err("synthetic section reserve is exhausted".into());
    }
    mini.cursors[index] = at + size;
    Ok(mini.out_secs[index].addr + at)
}
fn section(mini: &Mini, seg: &str, name: &str) -> Result<usize, String> {
    mini.out_secs
        .iter()
        .position(|out| out.segname == seg && out.sectname == name)
        .ok_or_else(|| format!("the image has no {seg},{name}"))
}

/// Prepend a new selector cell from the unused tail of __data. Existing
/// selector cells keep their addresses; runtime sees only actual references.
fn selector(mini: &mut Mini) -> Result<(u64, u64), String> {
    let data = section(mini, "__DATA", "__data")?;
    let refs = section(mini, "__DATA", "__objc_selrefs")?;
    let span = 1u64
        .checked_shl(mini.out_secs[refs].align_pow2)
        .ok_or("selector alignment exceeds u64")?
        .max(8);
    if mini.out_secs[data].addr + mini.out_secs[data].size != mini.out_secs[refs].addr
        || mini.out_secs[data].size < mini.cursors[data] + span
    {
        return Err("selector-reference reserve is exhausted or not adjacent".into());
    }
    mini.out_secs[data].size -= span;
    mini.out_secs[refs].addr -= span;
    mini.out_secs[refs].offset = mini.out_secs[refs]
        .offset
        .checked_sub(u32::try_from(span).map_err(|_| "selector span exceeds u32")?)
        .ok_or("selector file offset underflows")?;
    mini.out_secs[refs].size += span;
    mini.cursors[refs] = mini.out_secs[refs].size;
    Ok((mini.out_secs[refs].addr, span))
}
fn image_info(mini: &mut Mini) -> Result<(), String> {
    let Some(info) = mini
        .out_secs
        .iter()
        .position(|out| out.sectname == "__const_objcinfo")
    else {
        return Ok(());
    };
    if mini.out_secs[info].size != 0 || mini.cursors[info] != 0 {
        return Err("the inactive image-info section contains source bytes".into());
    }
    let seg = mini.out_secs[info].segname.clone();
    let storage = section(mini, &seg, "__const")?;
    let limit = mini.out_secs[storage].addr + mini.out_secs[storage].size;
    let at = limit.checked_sub(8).ok_or("image-info reserve is empty")? & !7;
    let size = at
        .checked_sub(mini.out_secs[storage].addr)
        .ok_or("image-info reserve is empty")?;
    if size < mini.cursors[storage] {
        return Err("image-info reserve is exhausted".into());
    }
    mini.out_secs[info].addr = at;
    mini.out_secs[info].offset = mini.out_secs[storage].offset + size as u32;
    mini.out_secs[info].size = 8;
    mini.out_secs[info].sectname = "__objc_imageinfo".into();
    mini.cursors[info] = 8;
    mini.out_secs[storage].size = size;
    Ok(())
}
pub fn allocate(mini: &mut Mini, names: &[NameId]) -> Result<Vec<Added>, String> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    image_info(mini)?;
    let text = section(mini, "__TEXT", "__text")?;
    let strings = section(mini, "__TEXT", "__cstring")?;
    let root = mini
        .names
        .find(b"_objc_msgSend")
        .ok_or("missing _objc_msgSend name")?;
    let got = *mini
        .imports
        .got
        .get(&root)
        .ok_or("missing _objc_msgSend GOT cell")?;
    let width = match mini.arch {
        Arch::Arm64 => bald_macho_link_synthetics::OBJC_STUB_SIZE,
        Arch::X86_64 => bald_macho_link_synthetics::OBJC_STUB_SIZE_X86_64,
    } as u64;
    let mut added = Vec::with_capacity(names.len());
    for &name in names {
        let method = mini
            .names
            .get(name)
            .strip_prefix(b"_objc_msgSend$")
            .ok_or("invalid selector stub name")?
            .to_vec();
        let stub = take(
            mini,
            text,
            width,
            if mini.arch == Arch::Arm64 { 32 } else { 1 },
        )?;
        let string = take(mini, strings, method.len() as u64 + 1, 1)?;
        let (selref, span) = selector(mini)?;
        mini.imports.objc_stub.insert(name, stub);
        added.push(Added {
            name: mini.names.get(name).to_vec(),
            stub,
            selref,
            string,
            method,
            got,
            span,
        });
    }
    Ok(added)
}
