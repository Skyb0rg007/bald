//! Symbol walks shared by speculative and ordered archive extraction.

use anyhow::Result;
use bald_input_types::{FileId, GsymMeta, LazySym};
use bald_resolve_extract_chosen::{Chosen, MemberSymbols};
use bald_resolve_extract_queue::{COMMON_DEF, Cause, NO_DEF, QueueEntry, REAL_DEF, WEAK_DEF};
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::{EntryRef, LazyTable};

/// Raise every definition state a member contributes.
pub fn raise_definitions(lazy: &LazyTable, symbols: MemberSymbols<'_, '_, '_>) -> Result<()> {
    raise_with(lazy, symbols, |_, _| {})
}

/// Record multiply provided definitions during the mandatory state walk.
/// This bookkeeping is read only by the next ordered queue pop, so it can
/// share this walk without changing reference processing within the member.
pub fn raise_and_record_definitions<'table>(
    lazy: &'table LazyTable,
    symbols: MemberSymbols<'_, '_, 'table>,
    mut record: impl FnMut(EntryRef<'table>, u8),
) -> Result<()> {
    raise_with(lazy, symbols, |entry, state| {
        if entry.multi() || entry.dup() {
            record(entry, state);
        }
    })
}

#[inline]
fn raise_with<'table>(
    lazy: &'table LazyTable,
    (symbols, metadata, resolved): MemberSymbols<'_, '_, 'table>,
    mut observe: impl FnMut(EntryRef<'table>, u8),
) -> Result<()> {
    for (index, (symbol, &entry)) in symbols.iter().zip(resolved).enumerate() {
        if let Some(Some(ahead)) = resolved.get(index + 8) {
            ahead.prefetch(lazy);
        }
        let state = match *symbol {
            LazySym::Common(_) => COMMON_DEF,
            LazySym::Def(_) => WEAK_DEF,
            LazySym::StrongDef(_) => REAL_DEF,
            LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => continue,
        };
        let Some(entry) = entry else {
            if metadata
                .get(index)
                .is_some_and(|meta| lazy.definition_is_unused(meta))
            {
                continue;
            }
            return Err(missing_lazy_definition());
        };
        entry.raise_definition(lazy, state);
        observe(entry, state);
        if let Some(plain) = entry.default_plain(lazy) { observe(plain, state); }
    }
    Ok(())
}

/// Append references in symbol order. GNU callers raise all definitions first;
/// LLD callers fuse that work into this walk and settle references afterwards.
#[expect(
    clippy::too_many_arguments,
    reason = "append into the drain's existing queue without allocating temporary vectors"
)]
pub fn append_references<'link, 'table, const LLD: bool, R>(
    lazy: &LazyTable,
    chosen: &Chosen,
    (symbols, metadata, resolved): MemberSymbols<'_, 'link, 'table>,
    rename: &R,
    want_why: bool,
    member: usize,
    live: &[bool],
    entries: &mut Vec<QueueEntry<'table>>,
    member_causes: &mut Vec<Cause<'link>>,
) -> Result<()>
where
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    let referrer = WhyReferrer::File(FileId::from_usize_unchecked(member));
    for (index, (symbol, &entry)) in symbols.iter().zip(resolved).enumerate() {
        // Ordered extraction processes these references only after this entire
        // walk. A definition later in this member settles any earlier queued
        // self-reference at pop, including aliases introduced by --wrap.
        if LLD {
            let state = match symbol {
                LazySym::Common(_) => Some(COMMON_DEF),
                LazySym::Def(_) => Some(WEAK_DEF),
                LazySym::StrongDef(_) => Some(REAL_DEF),
                LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => None,
            };
            if let Some(state) = state {
                if entry.is_none()
                    && metadata
                        .get(index)
                        .is_some_and(|m| lazy.definition_is_unused(m))
                {
                    continue;
                }
                entry
                    .ok_or_else(missing_lazy_definition)?
                    .raise_definition(lazy, state);
            }
        }
        match *symbol {
            LazySym::StrongUndef(name) => {
                let Some(entry) = entry else {
                    continue;
                };
                let state = entry.definition_state(lazy);
                let local = || {
                    metadata
                        .get(index)
                        .is_some_and(|meta| meta.flags & GsymMeta::LOCAL_REFERENCE != 0)
                };
                // A shared library's definition does not satisfy a hidden
                // reference, which needs one in the output.
                let unmet = state == NO_DEF || (entry.regular_state(lazy) == NO_DEF && local());
                // Only GNU ld's scan needs these noted.
                let gnu = !LLD;
                if entry.dup() && gnu && !chosen.in_order() {
                    let reference = QueueEntry::picked(entry, lazy.pick(entry, member));
                    chosen.note_dup(lazy.order(), &reference, member, (!unmet, live));
                }
                if !unmet {
                    if entry.multi() && gnu {
                        chosen.note_defined(lazy, entry, member);
                    }
                    continue;
                }
                if gnu && chosen.group_shadow(lazy.order(), entry, member, local) {
                    continue;
                }
                let provider = lazy.pick(entry, member);
                if live[provider.index()] {
                    continue;
                }
                entries.push(QueueEntry {
                    blocked: lazy.order().blocks(provider.index(), member),
                    ..QueueEntry::picked(entry, provider)
                });
                if want_why {
                    member_causes.push((rename(name).unwrap_or(name), referrer));
                }
            }
            LazySym::Common(name) => {
                // raise_definitions already proved the entry exists.
                // GNU ld scans no archive it has passed for the upgrade.
                if let Some(entry) = entry {
                    if entry.dup() {
                        chosen.contest();
                    }
                    let upgrade = lazy.pick_strong(entry, member);
                    entries.push(QueueEntry {
                        member: upgrade.filter(|upgrade| {
                            let order = lazy.order();
                            !order.common_backward(upgrade.index(), member)
                                && !chosen.upgrade_blocked(order, entry, member, upgrade.index())
                        }),
                        ..QueueEntry::new(lazy, entry, true)
                    });
                    if want_why {
                        member_causes.push((name, referrer));
                    }
                }
            }
            LazySym::WeakUndef(_) | LazySym::Def(_) | LazySym::StrongDef(_) => {}
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn missing_lazy_definition() -> anyhow::Error {
    bald_error::internal("lazy definition is missing from its extraction table")
}
