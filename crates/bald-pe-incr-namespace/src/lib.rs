//! Only order-independent, uniquely defined public namespaces may commute.
pub mod shared;
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_LNK_COMDAT, IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL,
    IMAGE_SYM_CLASS_WEAK_EXTERNAL,
};
use bald_pe_incr_state::state::name_key;
use bald_relink_reuse::Key;
#[inline]
pub fn semantic(name: &str) -> bool {
    !matches!(name, "<auto-import>" | "<incremental>" | "<removed>")
}

pub struct Namespace {
    pub strong: Vec<u128>,
    pub common: Vec<u128>,
    pub guard: [u8; 16],
}
fn eligible(object: &CoffObject<'_>) -> Option<()> {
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
    Some(())
}
pub fn parse(object: &CoffObject<'_>) -> Option<Namespace> {
    eligible(object)?;
    let mut strong = Vec::new();
    let mut common = Vec::new();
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
            common.push(key);
        } else if symbol.section_number > 0 || symbol.section_number == IMAGE_SYM_ABSOLUTE {
            strong.push(key);
        }
    }
    strong.sort_unstable();
    if strong.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    common.sort_unstable();
    common.dedup();
    Some(finish(object, strong, common))
}
fn finish(object: &CoffObject<'_>, strong: Vec<u128>, common: Vec<u128>) -> Namespace {
    let mut guard = Key::with_capacity(64 + strong.len().min(1024) * 24);
    guard.bytes(b"pe-commutative-namespace-v4");
    guard.word(u64::from(object.name == "<command line>"));
    guard.word(strong.len() as u64);
    // The command-line directive carrier keeps a fixed position. Freeze its
    // complete bytes; a loose input imitating its name cannot change policy.
    if object.name == "<command line>" {
        guard.compact_bytes(&bald_pe_write_plan::coff_content_digest(object));
    }
    for key in &strong {
        guard.compact_bytes(&key.to_le_bytes());
    }
    Namespace {
        strong,
        common,
        guard: guard.finish(),
    }
}

/// Selection consumes external declarations in symbol order, but not their
/// numeric values or COMMON sizes. ALIGNCOMM changes coalesced storage only.
pub fn dependencies(object: &CoffObject<'_>) -> [u8; 16] {
    let mut key = Key::with_capacity(64 + object.symbols.len().min(1024) * 32);
    key.bytes(b"pe-selection-dependencies-v2");
    key.word(object.header.machine as u64);
    key.word(
        object
            .symbols
            .iter()
            .filter(|symbol| {
                matches!(
                    symbol.storage_class,
                    IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_WEAK_EXTERNAL
                )
            })
            .count() as u64,
    );
    for (index, symbol) in object.symbols.iter().enumerate() {
        if !matches!(
            symbol.storage_class,
            IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_WEAK_EXTERNAL
        ) {
            continue;
        }
        let fallback =
            object.weak_fallback_index(bald_coff_types::SymbolId::from_usize_unchecked(index));
        key.compact_bytes(object.symbol_name(symbol));
        let flags = u64::from(symbol.storage_class)
            | u64::from(symbol.sym_type) << 8
            | u64::from(symbol.section_number > 0) << 24
            | u64::from(symbol.section_number == IMAGE_SYM_ABSOLUTE) << 25
            | u64::from(symbol.common_size().is_some()) << 26
            | u64::from(symbol.section_number == 0) << 27
            | u64::from(fallback.is_some()) << 28;
        key.word(flags);
        if let Some(fallback) = fallback {
            let target = object.symbols.get(fallback.index());
            key.word(u64::from(target.is_some()));
            if let Some(target) = target {
                key.compact_bytes(object.symbol_name(target));
            }
            let aux = object.first_aux_record(index);
            key.word(u64::from(aux.is_some()));
            if let Some(aux) = aux {
                key.compact_bytes(aux);
            }
        }
    }
    key.word(
        object
            .directives()
            .filter(|(directive, _)| !directive.eq_ignore_ascii_case(b"aligncomm"))
            .count() as u64,
    );
    for (directive, argument) in object.directives() {
        if directive.eq_ignore_ascii_case(b"aligncomm") {
            continue;
        }
        key.compact_bytes(directive);
        key.word(u64::from(argument.is_some()));
        if let Some(argument) = argument {
            key.compact_bytes(argument);
        }
    }
    key.finish()
}

/// Native placement already proves bindings, COMDAT transfer, unwind records
/// and PDB modules. In a link without a hashed image GUID, changes to that
/// graph need no frontend replay when input order has no other observable
/// effects. Ordered data, TLS, directives and call-graph layout stay outside
/// this proof; their selection must still be recomputed.
pub fn native_order_independent(object: &CoffObject<'_>) -> bool {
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
