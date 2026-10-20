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
        if object.is_droppable_section(si) || header.size_of_raw_data.max(header.virtual_size) == 0
        {
            continue;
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
    guard.bytes(b"pe-commutative-namespace-v2");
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

#[cfg(test)]
mod tests;
