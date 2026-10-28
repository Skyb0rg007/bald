//! Preserve pre-codegen resolution while generated sections follow native ones.
use anyhow::Result;
use bald_input_parse::parse_object;
use bald_input_scan::scan_member_retained;
use bald_input_storage::LinkStorage;
use bald_input_types::{MemberUnit, ObjectFile, RawInput};
use bald_lto_abi::{
    LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY, LDPR_PREVAILING_DEF_IRONLY_EXP,
};
use bald_lto_resolution::{ClaimedFile, Resolutions};
use rustc_hash::FxHashSet;
use std::sync::atomic::Ordering;

#[derive(Default)]
pub struct GeneratedObjects<'link> {
    /// Prevailing IR names remain valid version-script definitions after LTO.
    pub version_definitions: Vec<&'link [u8]>,
    pub start: usize,
    pub count: usize,
    pub references: Vec<String>,
    pub undefined: Vec<bald_script_name::Name>,
}

/// Version validation observes prevailing IR even after its code disappears.
pub fn version_definitions<'link>(
    storage: &'link LinkStorage,
    prevailing: Option<&FxHashSet<Vec<u8>>>,
    enabled: bool,
) -> Vec<&'link [u8]> {
    if !enabled {
        return Vec::new();
    }
    prevailing
        .into_iter()
        .flatten()
        .map(|name| storage.retain(name.clone()).as_slice())
        .collect()
}

pub fn prevailing(claimed: &[ClaimedFile<'_>], resolutions: &Resolutions) -> FxHashSet<Vec<u8>> {
    let mut result = FxHashSet::default();
    for (file, (handle, answers)) in claimed.iter().zip(&resolutions.values) {
        debug_assert_eq!(file.handle, *handle);
        {
            for (symbol, answer) in file.symbols.iter().zip(answers) {
                if matches!(
                    *answer,
                    LDPR_PREVAILING_DEF
                        | LDPR_PREVAILING_DEF_IRONLY
                        | LDPR_PREVAILING_DEF_IRONLY_EXP
                ) {
                    result.insert(symbol.name.clone());
                }
            }
        }
    }
    result
}

/// Native members extracted for IR stay included even when codegen removes
/// their triggering references, and retain the original extraction order.
pub fn retain_members<'link>(
    storage: &'link LinkStorage,
    raw: &mut [RawInput<'link>],
    live: &[bool],
    extracted: &[u32],
) -> Result<()> {
    for (index, unit) in raw.iter_mut().enumerate() {
        if live[index]
            && let RawInput::Member(member) = unit
        {
            let object = parse_object(storage, member.name, member.data)?;
            let origin = object
                .origin
                .with_archive_name_len(member.archive_name_len)
                .with_rank(member.rank)
                .with_extraction_order(extracted[index]);
            *unit = storage.with_arena(|arena| {
                // SAFETY: the object and every borrowed view belong to link storage.
                RawInput::Object(unsafe {
                    arena.boxed_borrowed(ObjectFile {
                        origin,
                        ..object.clone()
                    })
                })
            });
        }
    }
    Ok(())
}

pub fn suppress_native<'link>(
    storage: &'link LinkStorage,
    raw: &mut [RawInput<'link>],
    generated: std::ops::Range<usize>,
    prevailing: &FxHashSet<Vec<u8>>,
) -> Result<()> {
    if prevailing.is_empty() {
        return Ok(());
    }
    for (index, unit) in raw.iter_mut().enumerate() {
        if generated.contains(&index) {
            continue;
        }
        let (name, bytes) = match unit {
            RawInput::Object(object) => (object.name, object.data),
            RawInput::Member(member) => (member.name, member.data),
            RawInput::Lto(_) | RawInput::Dso(_) => continue,
        };
        let Some(bytes) =
            bald_lto_wrap::suppress_definitions(bytes, |name| prevailing.contains(name))
        else {
            continue;
        };
        let bytes = storage.retain(bytes).as_slice();
        *unit = match unit {
            RawInput::Object(original) => {
                let parsed = parse_object(storage, name, bytes)?;
                storage.with_arena(|arena| {
                    // SAFETY: all borrowed metadata belongs to link storage.
                    RawInput::Object(unsafe {
                        arena.boxed_borrowed(ObjectFile {
                            origin: original.origin,
                            ..parsed.clone()
                        })
                    })
                })
            }
            RawInput::Member(original) => {
                let summary = scan_member_retained(storage, name, bytes)?;
                storage.with_arena(|arena| {
                    // SAFETY: bytes and symbol metadata belong to link storage.
                    RawInput::Member(unsafe {
                        arena.boxed_borrowed(MemberUnit {
                            name,
                            data: bytes,
                            syms: summary.symbols,
                            meta: summary.metadata,
                            has_deplibs: summary.has_deplibs,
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
