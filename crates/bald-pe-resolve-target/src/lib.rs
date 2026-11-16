//! PE symbol binding, separated from relocation field encoding.
#![forbid(clippy::pub_use)]
mod discarded;
pub mod import_rva;
use anyhow::{Context, Result, bail};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_ABSOLUTE, Symbol, SymbolId};
use bald_error::implementation::integer_context_message as int_context_message;
use bald_pe_write_plan::{Def, NO_RVA, Placement, RelocTarget};
use bstr::BString;
use rustc_hash::{FxHashMap, FxHashSet};

/// Policy for a local symbol in a COMDAT copy that did not survive selection.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DiscardedLocal {
    Forbid,
    Winner,
    Ignore,
}

/// A losing local contribution has no address; collected inputs keep the GC policy.
pub fn ignored_local(symbol: &bald_coff_types::Symbol, placements: &[Placement]) -> bool {
    symbol.section_number > 0
        && !matches!(
            symbol.storage_class,
            bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL | bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL
        )
        && placements.get(symbol.section_number as usize - 1).is_some_and(Placement::discarded)
}

/// Symbols COFF deliberately does not enter into the linker symbol table.
/// A discarded COMDAT's external can still bind to its winner; INFO/REMOVE
/// contributions and IMAGE_SYM_DEBUG have no symbol to resolve by name.
pub fn absent_symbol(object: &CoffObject<'_>, symbol: &Symbol, placements: &[Placement]) -> bool {
    symbol.section_number == -2
        || symbol.section_number > 0
            && placements.get(symbol.section_number as usize - 1).is_some_and(Placement::discarded)
            && object.sections[symbol.section_number as usize - 1].characteristics
                & (bald_coff_types::IMAGE_SCN_LNK_INFO | bald_coff_types::IMAGE_SCN_LNK_REMOVE)
                != 0
}

pub struct RelocTargetContext<'a, 'data> {
    pub objects: &'a [CoffObject<'data>],
    pub absolutes: &'a FxHashMap<&'data [u8], u64>,
    pub unresolved: &'a FxHashSet<&'data [u8]>,
    pub definitions: &'a bald_pe_names::names::NameMap<'data, Def>,
    pub alternate_names: &'a FxHashMap<&'data [u8], &'data [u8]>,
    pub coff_weak: &'a FxHashMap<&'data [u8], &'data [u8]>,
    pub local_rvas: &'a [u64],
    pub placements: &'a [Placement],
    pub import_slot_rvas: &'a FxHashMap<BString, u64>,
    pub thunk_rvas: &'a FxHashMap<BString, u64>,
}

/// Resolve a relocation's target symbol to an image RVA and, when applicable,
/// the output section containing it.
pub fn resolve_target(
    o: &CoffObject,
    sym: &Symbol,
    idx: SymbolId,
    context: &RelocTargetContext<'_, '_>,
    discarded_local: DiscardedLocal,
) -> Result<RelocTarget> {
    if absent_symbol(o, sym, context.placements) {
        bail!(
            "{}: relocation against symbol `{}` in a discarded section",
            o.name,
            String::from_utf8_lossy(o.symbol_name(sym))
        );
    }
    // Bound the parallel local-symbol table independently.
    let rva = *context.local_rvas.get(idx.index()).with_context(|| {
        format!("{}: relocation names symbol {} but the table has {}", o.name, idx.get(), context.local_rvas.len())
    })?;
    if rva != NO_RVA {
        let input = usize::try_from(sym.section_number - 1).map_err(|conversion_error| {
            int_context_message(conversion_error, format!("{}: local relocation target has no section", o.name))
        })?;
        let placement = context.placements.get(input).with_context(|| {
            format!(
                "{}: relocation target names section {} but the object has {}",
                o.name,
                sym.section_number,
                context.placements.len()
            )
        })?;
        return Ok(RelocTarget { unresolved: false, absolute: false, rva, out: Some(placement.out) });
    }
    if sym.section_number == IMAGE_SYM_ABSOLUTE && sym.storage_class != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL {
        return Ok(RelocTarget { unresolved: false, absolute: true, rva: sym.value as u64, out: None });
    }
    if sym.section_number > 0
        && sym.storage_class != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
        && sym.storage_class != bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL
    {
        if discarded_local == DiscardedLocal::Ignore && ignored_local(sym, context.placements) {
            return Ok(RelocTarget { unresolved: false, absolute: true, rva: 0, out: None });
        }
        if discarded_local == DiscardedLocal::Winner
            && let Some(target) = discarded::resolve(o, sym, context)?
        {
            return Ok(target);
        }
        bail!(
            "{}: relocation against local symbol `{}` in a discarded section",
            o.name,
            String::from_utf8_lossy(o.symbol_name(sym))
        );
    }
    // GNU COFF uses IMAGE_WEAK_EXTERN_SEARCH_NOLIBRARY with an
    // absolute-zero fallback for optional hooks such as
    // `__cxa_pure_virtual`. Absolute symbols are intentionally absent
    // from `defs` (they have no output section), so resolve that aux
    // target directly instead of reporting the weak name undefined.
    let absolute_fallback = || {
        let fallback = o.symbols.get(o.weak_fallback_index(idx)?.index())?;
        (fallback.section_number == IMAGE_SYM_ABSOLUTE).then_some(fallback.value as u64)
    };
    let resolved = resolve_name(o.symbol_name(sym), context, absolute_fallback);
    if resolved.is_err()
        && discarded_local == DiscardedLocal::Ignore
        && o.weak_fallback_index(idx).and_then(|fallback| o.symbols.get(fallback.index())).is_some_and(|fallback| {
            fallback.section_number > 0
                && context.placements.get(fallback.section_number as usize - 1).is_some_and(|p| p.dropped)
        })
    {
        // A non-allocated debug reference to a collected weak definition has
        // the same null tombstone as a direct reference to its dead section.
        return Ok(RelocTarget { unresolved: false, absolute: true, rva: 0, out: None });
    }
    resolved
}

/// Resolve a symbol by name, as an undefined reference to it resolves:
/// the image base, a definition, an absolute value, an import's slot or
/// thunk, or what a weak or alternate name leads to. `absolute_fallback` is
/// the absolute value a weak reference named `original` falls back to.
pub fn resolve_name(
    original: &[u8],
    context: &RelocTargetContext<'_, '_>,
    absolute_fallback: impl Fn() -> Option<u64>,
) -> Result<RelocTarget> {
    // Both spellings are conventional linker-defined symbols for the PE
    // image base. Their RVA is zero; absolute relocations add ImageBase in
    // `apply_reloc`, which produces the loader-visible virtual address.
    let mut name = original;
    for _ in 0..=context.alternate_names.len() + context.coff_weak.len() {
        if let Some(d) = context.definitions.get(name) {
            return Ok(RelocTarget { unresolved: false, absolute: false, rva: d.rva, out: Some(d.out) });
        }
        if let Some(&value) = context.absolutes.get(name) {
            return Ok(RelocTarget {
                unresolved: matches!(value, 0 | u64::MAX) && context.unresolved.contains(name),
                absolute: true,
                rva: value,
                out: None,
            });
        }
        if name == b"__ImageBase" {
            return Ok(RelocTarget { unresolved: false, absolute: false, rva: 0, out: None });
        }
        if let Some(&fallback_name) = context.coff_weak.get(name) {
            if name == original
                && let Some(value) = absolute_fallback()
            {
                return Ok(RelocTarget { unresolved: false, absolute: true, rva: value, out: None });
            }
            name = fallback_name;
            continue;
        }
        // `__imp_<X>` is the address of X's IAT slot; a bare code import
        // resolves to its jump thunk.
        if let Some(x) = name.strip_prefix(b"__imp_")
            && let Some(&slot) = context.import_slot_rvas.get(x)
        {
            return Ok(RelocTarget { unresolved: false, absolute: false, rva: slot, out: None });
        }
        if let Some(&t) = context.thunk_rvas.get(name) {
            return Ok(RelocTarget { unresolved: false, absolute: false, rva: t, out: None });
        }
        let Some(&next) = context.alternate_names.get(name) else {
            break;
        };
        name = next;
    }
    bail!("undefined symbol `{}`", String::from_utf8_lossy(original));
}
