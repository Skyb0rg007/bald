//! Unclaimed fat members become native providers only on the post-plugin scan.
use anyhow::Result;
use bald_dynamic::DsoRefKind;
use bald_elf_types::{STB_WEAK, STT_TLS};
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, RawInput};
use bald_link_lto_plugin::fat::{Pending, native_member};
use bald_lto_resolution::NativeSymbols;
use bald_resolve_extract_types::Roots;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::atomic::Ordering;

struct Query<'a> {
    name: &'a [u8],
    local: bool,
    tls: Option<bool>,
}
type BeforeCodegen<'a, 'names> = (&'a [&'a [u8]], &'a FxHashMap<Vec<u8>, u8>, Option<&'a NativeSymbols<'names>>, bool);

/// Only loaded definitions may settle a demand. An ordinary lazy member's
/// stronger copy cannot suppress an earlier unclaimed weak fat provider.
fn demanded(
    files: &[RawInput<'_>],
    pending: &[Pending<'_>],
    roots: Roots<'_>,
    (ir_undefined, visibility, native, final_image): BeforeCodegen<'_, '_>,
    (start, count): (usize, usize),
) -> bool {
    if !roots.definitions.is_empty()
        || !roots.wrap.is_empty()
        || roots.expressions.is_some_and(|plan| {
            !plan.reads.is_empty()
                || !plan.externs.is_empty()
                || !plan.late_names.is_empty()
                || plan.provides.iter().any(|provide| !provide.reads.is_empty())
        })
    {
        return true;
    }
    // A retained member's weak reference becomes a rescan demand when a
    // later DSO defines it. Pending fat providers must be restored before
    // weak_member_references can see their native symbol summaries.
    if let Some(weak) = native.and_then(|native| native.rescan_weak.as_deref()) {
        for member in pending {
            for symbol in member.unit.syms.unwrap_or_default() {
                let (LazySym::StrongDef(name) | LazySym::Def(name) | LazySym::Common(name)) = symbol else { continue };
                let Some(&(file, rank)) = weak.get(name) else { continue };
                if member.unit.rank > rank {
                    continue;
                }
                let Some(at) = files.iter().position(|input| {
                    matches!(input, RawInput::Object(object)
                    if object.name == file && object.origin.rank() == rank)
                }) else {
                    continue;
                };
                if files[at + 1..]
                    .iter()
                    .any(|input| matches!(input, RawInput::Dso(dso) if dso.definition(name).is_some()))
                {
                    return true;
                }
            }
        }
    }
    let mut wanted: Vec<_> = roots
        .undefined
        .iter()
        .chain(roots.forced)
        .map(|name| Query { name: name.as_bytes(), local: false, tls: None })
        .collect();
    wanted.extend(ir_undefined.iter().map(|&name| Query {
        name,
        local: visibility.get(name).is_some_and(|&value| value != 0),
        tls: None,
    }));
    let mut generated_defs = FxHashSet::default();
    let mut providers = Vec::new();
    for (index, file) in files.iter().enumerate() {
        match file {
            RawInput::Object(object) => {
                let generated = (start..start + count).contains(&index) || native.is_none();
                // Group selection has not finalized generated definitions yet.
                if generated && !object.comdat_groups.is_empty() {
                    return true;
                }
                for symbol in &object.symbols[object.first_global..] {
                    if symbol.is_common() {
                        return true;
                    }
                    if symbol.is_undef() {
                        if symbol.binding() != STB_WEAK {
                            wanted.push(Query {
                                name: object.sym_name(symbol),
                                local: symbol.st_other & 3 != 0,
                                tls: Some(symbol.sym_type() == STT_TLS),
                            });
                        }
                    } else if generated {
                        generated_defs.insert(object.sym_name(symbol));
                    }
                }
            }
            RawInput::Dso(dso) if !dso.as_needed => {
                if !dso.indirect {
                    providers.push(&**dso);
                }
                wanted.extend(
                    dso.refs
                        .iter()
                        .filter(|reference| {
                            reference.kind == DsoRefKind::Strong && !dso.extraction_resolved.contains(reference.name)
                        })
                        .map(|reference| Query {
                            name: reference.name,
                            local: false,
                            tls: Some(reference.sym_type == STT_TLS),
                        }),
                );
            }
            // A declined plugin input needs its native interpretation before
            // its references can be known. Unselected ordinary members alone
            // cannot start an archive walk.
            RawInput::Lto(_) => return true,
            RawInput::Member(_) | RawInput::Dso(_) => {}
        }
    }
    wanted.iter().any(|query| {
        // The image writer supplies this anchor; -r intentionally leaves it
        // undefined. Other reserved names depend on output/target policy.
        !(final_image && query.name == b"_GLOBAL_OFFSET_TABLE_")
            && !generated_defs.contains(query.name)
            && !native.is_some_and(|native| native.defines(query.name, false))
            && (query.local
                || !providers.iter().any(|dso| {
                    dso.definition(query.name)
                        .is_some_and(|symbol| query.tls.is_none_or(|tls| tls == (symbol.sym_type == STT_TLS)))
                }))
    })
}

/// Reinsert native providers at their original gaps, keeping the generated
/// span contiguous and returning its new start and the number restored.
pub fn restore<'link>(
    storage: &'link LinkStorage,
    files: &mut Vec<RawInput<'link>>,
    pending: Vec<Pending<'link>>,
    kept_positions: &[usize],
    (start, count, first_claim, claimed_member): (usize, usize, usize, bool),
    roots: Roots<'_>,
    before_codegen: BeforeCodegen<'_, '_>,
) -> Result<(usize, usize)> {
    if pending.is_empty() || !demanded(files, &pending, roots, before_codegen, (start, count)) {
        return Ok((start, 0));
    }
    let rescan = count != 0 || files.len() > kept_positions.len();
    let mut before = 0;
    let mut restored = Vec::with_capacity(pending.len());
    for pending in pending {
        let Some(native) = native_member(storage, pending.unit)? else { continue };
        let slot = kept_positions.partition_point(|&position| position < pending.position);
        // A direct claimed object replaces its own position: pending members
        // immediately before it stay before it. For a claimed member GNU puts
        // codegen after the preceding plain input, before intervening archives.
        let precedes_codegen = slot < start || slot == start && !claimed_member && pending.position <= first_claim;
        if precedes_codegen {
            before += 1;
        }
        if rescan && let RawInput::Member(member) = &native {
            member.read_until.store(u32::MAX, Ordering::Relaxed);
        }
        restored.push((slot + if precedes_codegen { 0 } else { count }, native));
    }
    let added = restored.len();
    if added != 0 {
        let mut old = std::mem::take(files).into_iter().enumerate().peekable();
        let mut merged = Vec::with_capacity(old.len() + added);
        for (position, member) in restored {
            while old.peek().is_some_and(|(index, _)| *index < position) {
                merged.push(old.next().unwrap().1);
            }
            merged.push(member);
        }
        merged.extend(old.map(|(_, file)| file));
        *files = merged;
    }
    Ok((start + before, added))
}

/// Declined or absent IR still leaves ordinary native fat providers available.
pub fn without_codegen<'link>(
    storage: &'link LinkStorage,
    files: &mut Vec<RawInput<'link>>,
    pending: Vec<Pending<'link>>,
    roots: Roots<'_>,
    final_image: bool,
) -> Result<()> {
    if !pending.is_empty() {
        let end = files.len();
        let positions: Vec<_> = (0..end).collect();
        restore(
            storage,
            files,
            pending,
            &positions,
            (end, 0, usize::MAX, false),
            roots,
            (&[], &FxHashMap::default(), None, final_image),
        )?;
    }
    Ok(())
}
