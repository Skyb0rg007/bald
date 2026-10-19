//! Settle weak references after --as-needed has chosen their providers.

use bald_input_types::GlobalId;
use bald_layout_dyn_select::DynamicSelection;
use bald_reloc_scan::GF_UNDEFINED_WEAK;
use bald_resolve_types::{Definition, Resolution};

/// Only used under -z nodynamic-undefined-weak. A discarded provider must
/// behave as if it had never defined the name: no loader records or PLT.
/// Keep already allocated GOT slots; their locally bound value will be zero.
pub fn localize(
    resolution: &Resolution<'_>,
    selection: &mut DynamicSelection,
    imports: &mut Vec<GlobalId>,
    flags: &mut [u8],
) {
    for (&id, metadata) in &selection.effective_dynamic {
        if metadata.source.dso().is_none()
            && matches!(
                resolution.globals[id.index()].def,
                Definition::Dynamic { weak: true, .. }
            )
        {
            flags[id.index()] = GF_UNDEFINED_WEAK;
        }
    }
    imports.retain(|id| flags[id.index()] != GF_UNDEFINED_WEAK);
    selection
        .participating_naked
        .retain(|id| flags[id.index()] != GF_UNDEFINED_WEAK);
}

/// Publish the final binding once parallel layout readers have joined.
/// Iterate the existing undefined candidates, not the whole symbol table.
pub fn settle(resolution: &mut Resolution<'_>, flags: &[u8]) {
    for index in resolution
        .undefined
        .iter()
        .map(|id| id.index())
        .chain(resolution.undefined_tail..resolution.globals.len())
    {
        if flags[index] == GF_UNDEFINED_WEAK
            && matches!(
                resolution.globals[index].def,
                Definition::Dynamic { weak: true, .. }
            )
        {
            resolution.globals[index].def = Definition::WeakUndef;
        }
    }
}
