//! Only order-independent, uniquely defined public namespaces may commute.
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_LNK_COMDAT, IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL,
    IMAGE_SYM_CLASS_WEAK_EXTERNAL,
};
use bald_pe_incr_state::state::name_key;
use bald_relink_reuse::Key;
use std::collections::BTreeSet;
pub(super) struct Namespace {
    pub strong: BTreeSet<u128>,
    pub common: BTreeSet<u128>,
    pub guard: [u8; 16],
}
pub(super) fn parse(object: &CoffObject<'_>) -> Option<Namespace> {
    let command_line = object.name == "<command line>";
    if !command_line
        && object
            .directives()
            .any(|(name, value)| !name.eq_ignore_ascii_case(b"aligncomm") || value.is_none())
    {
        return None;
    }
    for (si, header) in object.sections.iter().enumerate() {
        if header.characteristics & IMAGE_SCN_LNK_COMDAT != 0 {
            return None;
        }
        let name = object.section_name_at(si);
        if name != b".drectve"
            && (name.contains(&b'$')
                || matches!(
                    name,
                    b".tls" | b".CRT" | b".pdata" | b".xdata" | b".llvm.call-graph-profile"
                ))
        {
            return None;
        }
        if object.is_droppable_section(si) {
            continue;
        }
        // A private section-relative reference can denote the end of an empty
        // contribution, whose neighbour changes when archive members commute.
        for relocation in object.relocs(si).filter(|r| r.rtype != 0) {
            let target = object.symbols.get(relocation.symbol.index())?;
            if target.storage_class != IMAGE_SYM_CLASS_EXTERNAL
                && target.section_number != IMAGE_SYM_ABSOLUTE
            {
                return None;
            }
        }
    }
    let mut strong = BTreeSet::new();
    let mut common = BTreeSet::new();
    for symbol in &object.symbols {
        if symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL {
            return None;
        }
        if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
            continue;
        }
        if symbol.section_number > 0 {
            let section = object.sections.get(symbol.section_number as usize - 1)?;
            if symbol.value >= section.size_of_raw_data.max(section.virtual_size) {
                return None;
            }
        }
        let key = name_key(object.symbol_name(symbol));
        if symbol.common_size().is_some() {
            common.insert(key);
        } else if (symbol.section_number > 0 || symbol.section_number == IMAGE_SYM_ABSOLUTE)
            && !strong.insert(key)
        {
            return None;
        }
    }
    let mut guard = Key::default();
    guard.bytes(b"pe-commutative-namespace-v3");
    // The command-line directive carrier keeps a fixed position. Freeze its
    // complete bytes; a loose input imitating its name cannot change policy.
    if command_line {
        guard.bytes(&bald_pe_write_plan::coff_content_digest(object));
    }
    for key in &strong {
        guard.bytes(&key.to_le_bytes());
    }
    Some(Namespace {
        strong,
        common,
        guard: guard.finish(),
    })
}

/// Selection consumes external declarations in symbol order, but not their
/// numeric values or COMMON sizes. ALIGNCOMM changes coalesced storage only.
pub(super) fn dependencies(object: &CoffObject<'_>) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"pe-selection-dependencies-v1");
    key.word(object.header.machine as u64);
    for (index, symbol) in object.symbols.iter().enumerate() {
        if !matches!(
            symbol.storage_class,
            IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_WEAK_EXTERNAL
        ) {
            continue;
        }
        key.bytes(object.symbol_name(symbol));
        key.word(symbol.storage_class as u64);
        key.word(symbol.sym_type as u64);
        key.word(u64::from(symbol.section_number > 0));
        key.word(u64::from(symbol.section_number == IMAGE_SYM_ABSOLUTE));
        key.word(u64::from(symbol.common_size().is_some()));
        key.word(u64::from(symbol.section_number == 0));
        let fallback =
            object.weak_fallback_index(bald_coff_types::SymbolId::from_usize_unchecked(index));
        key.word(u64::from(fallback.is_some()));
        if let Some(fallback) = fallback {
            let target = object.symbols.get(fallback.index());
            key.word(u64::from(target.is_some()));
            if let Some(target) = target {
                key.bytes(object.symbol_name(target));
            }
            if let Some(aux) = object.first_aux_record(index) {
                key.bytes(aux);
            }
        }
    }
    for (directive, argument) in object.directives() {
        if directive.eq_ignore_ascii_case(b"aligncomm") {
            continue;
        }
        key.bytes(directive);
        key.word(u64::from(argument.is_some()));
        if let Some(argument) = argument {
            key.bytes(argument);
        }
    }
    key.finish()
}

/// Native placement already proves bindings, COMDAT transfer, unwind records
/// and PDB modules. In a link without a hashed image GUID, changes to that
/// graph need no frontend replay when input order has no other observable
/// effects. Ordered data, TLS, directives and call-graph layout stay outside
/// this proof; their selection must still be recomputed.
pub(super) fn native_order_independent(object: &CoffObject<'_>) -> bool {
    if object.name != "<command line>"
        && object
            .directives()
            .any(|(name, value)| !name.eq_ignore_ascii_case(b"aligncomm") || value.is_none())
    {
        return false;
    }
    object.sections.iter().enumerate().all(|(index, _)| {
        let name = object.section_name_at(index);
        let base = name.split(|&byte| byte == b'$').next().unwrap_or(name);
        ![
            b".CRT".as_slice(),
            b".tls",
            b".ctors",
            b".dtors",
            b".eh_frame",
            b".llvm.call-graph-profile",
        ]
        .iter()
        .any(|section| base.eq_ignore_ascii_case(section))
            && (!name.contains(&b'$')
                || matches!(base, b".text" | b".pdata" | b".xdata" | b".debug"))
    })
}

#[cfg(test)]
mod tests;
