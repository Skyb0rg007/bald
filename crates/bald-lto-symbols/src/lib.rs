//! Preserve symbol constraints from IR after the plugin replaces its inputs.

pub mod groups;
pub mod initial_bindings;
pub mod lld;
pub mod order;
pub mod references;

use anyhow::Result;
use bald_input_parse::parse_object;
use bald_input_scan::scan_member_retained;
use bald_input_storage::LinkStorage;
use bald_input_types::{MemberUnit, ObjectFile, RawInput};
use bald_lto_wrap::constrain_visibility;
use bald_resolve_types::merge_visibility;
use rustc_hash::FxHashMap;
use std::sync::atomic::Ordering;

/// Apply IR visibility even when the backend removed every reference carrying
/// it or a native definition preempted the IR definition. Unchanged objects
/// retain their original storage and parse metadata.
pub fn apply_bindings<'link>(
    storage: &'link LinkStorage,
    raw: &mut [RawInput<'link>],
    visibility: &FxHashMap<Vec<u8>, u8>,
    strong: &[&[u8]],
    weak: Option<&rustc_hash::FxHashSet<&[u8]>>,
) -> Result<()> {
    let promote: rustc_hash::FxHashSet<_> =
        weak.into_iter().flat_map(|weak| strong.iter().copied().filter(|name| weak.contains(name))).collect();
    if visibility.is_empty() && promote.is_empty() {
        return Ok(());
    }
    for unit in raw {
        let (name, data) = match unit {
            RawInput::Object(object) => (object.name, object.data),
            RawInput::Member(member) => (member.name, member.data),
            RawInput::Lto(_) | RawInput::Dso(_) => continue,
        };
        let mut rewritten = if visibility.is_empty() {
            None
        } else {
            constrain_visibility(data, |name, current| {
                merge_visibility(current, visibility.get(name).copied().unwrap_or(0))
            })
        };
        if !promote.is_empty()
            && let Some(strengthened) =
                bald_lto_wrap::strengthen_references(rewritten.as_deref().unwrap_or(data), |name| {
                    promote.contains(name)
                })
        {
            rewritten = Some(strengthened);
        }
        let Some(data) = rewritten else { continue };
        let data = storage.retain(data).as_slice();
        *unit = match unit {
            RawInput::Object(original) => {
                let parsed = parse_object(storage, name, data)?;
                bald_input_parse::object_only::preserve_native_payload(parsed, original);
                storage.with_arena(|arena| {
                    // SAFETY: all borrowed metadata belongs to link storage.
                    RawInput::Object(unsafe {
                        arena.boxed_borrowed(ObjectFile { origin: original.origin, ..parsed.clone() })
                    })
                })
            }
            RawInput::Member(original) => {
                let summary = scan_member_retained(storage, name, data)?;
                let (symbols, metadata) = retained_catalog(storage, original, summary.symbols, summary.metadata);
                storage.with_arena(|arena| {
                    // SAFETY: member bytes and summary belong to link storage.
                    RawInput::Member(unsafe {
                        arena.boxed_borrowed(MemberUnit {
                            grouped: original.grouped.load(std::sync::atomic::Ordering::Relaxed).into(),
                            has_deplibs: summary.has_deplibs,
                            name,
                            data,
                            syms: symbols,
                            meta: metadata,
                            archive_name_len: original.archive_name_len,
                            rank: original.rank,
                            read_until: original.read_until.load(Ordering::Relaxed).into(),
                        })
                    })
                })
            }
            RawInput::Lto(_) | RawInput::Dso(_) => unreachable!(),
        };
    }
    Ok(())
}

/// Byte rewrites must retain the pre-codegen lazy catalog's settled-name
/// exclusions. Re-scanning the full symbol table would reopen those names.
fn retained_catalog<'link>(
    storage: &'link LinkStorage,
    original: &MemberUnit<'link>,
    symbols: &'link [bald_input_types::LazySym<'link>],
    metadata: &'link [bald_input_types::GsymMeta],
) -> (&'link [bald_input_types::LazySym<'link>], &'link [bald_input_types::GsymMeta]) {
    use bald_input_types::LazySym;
    if original.syms.len() == symbols.len() {
        return (symbols, metadata);
    }
    let definitions: rustc_hash::FxHashSet<_> = original
        .syms
        .iter()
        .filter_map(|symbol| match symbol {
            LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) => Some(*name),
            LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => None,
        })
        .collect();
    let retained = |symbol: &LazySym<'_>| match symbol {
        LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) => definitions.contains(name),
        LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => true,
    };
    if symbols.iter().all(retained) {
        return (symbols, metadata);
    }
    let (symbols, metadata): (Vec<_>, Vec<_>) =
        symbols.iter().copied().zip(metadata.iter().copied()).filter(|(symbol, _)| retained(symbol)).unzip();
    // SAFETY: every symbol name refers to this link's retained input bytes.
    (unsafe { storage.retain_borrowed(symbols) }.as_slice(), storage.retain(metadata).as_slice())
}

pub fn opaque_inputs(raw: &[RawInput<'_>]) -> (bool, bool) {
    let mut mixed = false;
    let opaque = raw.iter().any(|unit| match unit {
        RawInput::Lto(unit) => {
            mixed |= unit.has_object_only;
            unit.syms.is_none() && bald_input_scan::is_bitcode(unit.data)
        }
        RawInput::Object(_) | RawInput::Member(_) | RawInput::Dso(_) => false,
    });
    (opaque, mixed)
}
