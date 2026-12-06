use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_UNDEFINED};
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::Placement;
use rayon::prelude::*;
use rustc_hash::FxHashSet;

/// Record which optional planning passes have work during the existing declaration scan.
#[derive(Default)]
pub struct SymbolKinds {
    pub weak: bool,
    pub common: bool,
}

pub struct Definitions<'a> {
    pub defined: NameMap<'a, ()>,
    pub ctor: bool,
    pub dtor: bool,
    pub absolutes: FxHashSet<&'a [u8]>,
    pub header_refs: u8,
    pub kinds: SymbolKinds,
}
pub fn collect<'a>(
    objects: &'a [CoffObject<'a>],
    placements: &[Vec<Placement>],
    replaced: impl Fn(usize, usize, &[u8]) -> bool + Sync,
    weak_lists: bool,
    mingw_driver: bool,
    leading_underscore: bool,
) -> Definitions<'a> {
    let scanned: Vec<_> = objects
        .par_iter()
        .enumerate()
        .map(|(oi, object)| {
            let mut defined = Vec::with_capacity(object.defined_external_count());
            let mut kinds = SymbolKinds::default();
            let mut ctor = false;
            let mut dtor = false;
            let mut absolutes = Vec::new();
            let i386 = object.header.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
            let header = |name: &[u8]| match name {
                b"__image_base__" if mingw_driver => 1,
                b"___ImageBase" if i386 || leading_underscore => 2,
                _ => 0,
            };
            let mut header_refs = object
                .directive_values(bald_coff_directive_option::DirectiveOption::Include)
                .fold(0, |bits, name| bits | header(name));
            for symbol in &object.symbols {
                if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
                    if symbol.storage_class != bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL {
                        continue;
                    }
                    kinds.weak = true;
                    if !weak_lists {
                        continue;
                    }
                }
                if symbol.section_number > 0 {
                    let section = symbol.section_number as usize - 1;
                    if section < placements[oi].len()
                        && !placements[oi][section].dropped
                        && (!placements[oi][section].local_only || !replaced(oi, section, object.symbol_name(symbol)))
                    {
                        defined.push((object.symbol_name(symbol), ()));
                    }
                } else if symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE {
                    absolutes.push(object.symbol_name(symbol));
                } else if symbol.section_number == IMAGE_SYM_UNDEFINED {
                    kinds.common |= symbol.common_size().is_some();
                    // i386 spells the C names with one more underscore.
                    let name = object.symbol_name(symbol);
                    header_refs |= header(name);
                    match name.strip_prefix(b"__imp_").unwrap_or(name) {
                        b"__CTOR_LIST__" | b"___CTOR_LIST__" => ctor = true,
                        b"__DTOR_LIST__" | b"___DTOR_LIST__" => dtor = true,
                        _ => {}
                    }
                }
            }
            (defined, ctor, dtor, absolutes, header_refs, kinds)
        })
        .collect();
    let mut ctor = false;
    let mut dtor = false;
    let mut absolutes = FxHashSet::default();
    let mut header_refs = 0;
    let mut kinds = SymbolKinds::default();
    let groups: Vec<_> = scanned
        .into_iter()
        .map(|(group, has_ctor, has_dtor, names, refs, found)| {
            ctor |= has_ctor;
            dtor |= has_dtor;
            absolutes.extend(names);
            header_refs |= refs;
            kinds.common |= found.common;
            kinds.weak |= found.weak;
            group
        })
        .collect();
    Definitions { defined: NameMap::from_groups(&groups, |_, _| {}), ctor, dtor, absolutes, header_refs, kinds }
}
