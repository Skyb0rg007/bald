//! The optional call-route backend must preserve the surrounding hot data.
use bald_input_types::{InputSectionId, SectionRelocationId};
use bald_layout_placement::Deletions;
use bald_layout_types::{
    DynamicState, ImageLayout, Layout, MetadataLayout, OutputRelocationSection, RelocationLayout, ScriptLayout,
    SectionLayout, SymbolLayout, SyntheticLayout, TargetLayout, X86JumpFlip,
};
use bald_veneer_routes::VeneerRoutes;
use rustc_hash::FxHashMap;
use std::mem::{align_of, offset_of, size_of};

// Keep the original declaration and types: matching only total size misses
// niche-driven field reordering by the compiler.
#[allow(dead_code)]
struct LegacyRelocations {
    emit_relocs: Vec<OutputRelocationSection>,
    abs64_sites: Vec<Vec<SectionRelocationId>>,
    global_flags: Vec<u8>,
    deletions: Deletions,
    veneers: Vec<bald_layout_records::Veneer>,
    veneer_route: VeneerRoutes,
    erratum_patches: Vec<bald_aarch64_errata_types::Patch>,
    jump_sites: Vec<Vec<SectionRelocationId>>,
    branch_routes: VeneerRoutes,
    x86_jump_flips: FxHashMap<InputSectionId, X86JumpFlip>,
    relr: Option<Vec<u64>>,
}

#[allow(dead_code)]
struct LegacyLayout<'a> {
    target: TargetLayout,
    script: ScriptLayout,
    sections: SectionLayout<'a>,
    synthetic: SyntheticLayout,
    dynamic: DynamicState,
    relocations: RelocationLayout,
    image: ImageLayout,
    symbols: SymbolLayout<'a>,
    metadata: MetadataLayout,
}

macro_rules! same_offsets {
    ($old:ty, $new:ty; $($field:ident),+ $(,)?) => {
        $(assert_eq!(offset_of!($old, $field), offset_of!($new, $field), stringify!($field));)+
    };
}

#[test]
fn specialized_calls_preserve_legacy_hot_field_offsets() {
    // Shared immutable sites intentionally replace a three-word Vec with
    // a one-word Arc; the surrounding hot fields contract by exactly that.
    let sites_shrink =
        size_of::<Vec<Vec<SectionRelocationId>>>() - size_of::<std::sync::Arc<Vec<Vec<SectionRelocationId>>>>();
    // Authenticated data gained one cold per-link pointer after this legacy
    // declaration; it must not move any ordinary relocation field.
    assert_eq!(
        size_of::<LegacyRelocations>() - sites_shrink + size_of::<Option<Box<bald_layout_types::AuthDataSites>>>(),
        size_of::<RelocationLayout>()
    );
    assert_eq!(align_of::<LegacyRelocations>(), align_of::<RelocationLayout>());
    macro_rules! shared_sites_offsets {
        ($($field:ident),+ $(,)?) => {
            $(let old = offset_of!(LegacyRelocations, $field);
            let shrink = if old > offset_of!(LegacyRelocations, abs64_sites) { sites_shrink } else { 0 };
            assert_eq!(old - shrink, offset_of!(RelocationLayout, $field), stringify!($field));)+
        };
    }
    shared_sites_offsets!(
        emit_relocs,
        abs64_sites,
        global_flags,
        deletions,
        veneers,
        veneer_route,
        erratum_patches,
        jump_sites,
        branch_routes,
        x86_jump_flips,
        relr
    );
    assert_eq!(size_of::<LegacyLayout<'_>>(), size_of::<Layout<'_>>());
    assert_eq!(align_of::<LegacyLayout<'_>>(), align_of::<Layout<'_>>());
    same_offsets!(LegacyLayout<'_>, Layout<'_>;
        target, script, sections, synthetic, dynamic, relocations, image, symbols, metadata);
}
