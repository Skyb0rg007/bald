//! `section$start$SEG$SECT` and `section$end$SEG$SECT`: the bounds of an
//! output section. ld64 and lld define them for any name an input references,
//! creating the section, empty, when no input provides it; profiling runtimes
//! find their counters this way. (`segment$start$`/`segment$end$` are not
//! supported: they would need segment bounds, the header included.)

use bald_macho::S_REGULAR;
use bald_macho_core::{Def, OutSec};
use bald_macho_ids::OutputSectionId;
use bald_macho_names::NameId;
use rustc_hash::FxHashMap;

/// A referenced section bound, defined once layout has placed the section.
#[derive(Clone, Copy, Debug)]
pub struct SectionBoundary {
    pub name: NameId,
    pub section: OutputSectionId,
    pub end: bool,
}

/// The segment and section a boundary symbol names, and whether it is the
/// end: `section$end$__DATA$__llvm_prf_cnts` is (`__DATA`, `__llvm_prf_cnts`,
/// true).
pub fn parse(name: &[u8]) -> Option<(&str, &str, bool)> {
    let (rest, end) = match name.strip_prefix(b"section$start$") {
        Some(rest) => (rest, false),
        None => (name.strip_prefix(b"section$end$")?, true),
    };
    let (segment, section) = std::str::from_utf8(rest).ok()?.split_once('$')?;
    let valid = |part: &str| (1..=16).contains(&part.len()) && !part.contains('$');
    (valid(segment) && valid(section)).then_some((segment, section, end))
}

/// Defines each referenced boundary symbol nothing else defines, appending an
/// empty output section for one no input provides. The definitions are
/// placeholders until `resolve` gives them their addresses after layout;
/// meanwhile they keep `-undefined dynamic_lookup` from importing the names.
pub fn plan(
    candidates: &[(NameId, &[u8])],
    out_secs: &mut Vec<OutSec>,
    globals: &mut FxHashMap<NameId, Def>,
) -> Vec<SectionBoundary> {
    let mut boundaries = Vec::new();
    for &(name, bytes) in candidates {
        let Some((segment, section, end)) = parse(bytes) else {
            continue;
        };
        if globals.contains_key(&name) {
            continue;
        }
        let index = out_secs
            .iter()
            .position(|out| out.segname == segment && out.sectname == section)
            .unwrap_or_else(|| {
                out_secs.push(crate::section(segment, section, S_REGULAR, 0, 0));
                out_secs.len() - 1
            });
        globals.insert(name, Def::Common { addr: 0 });
        boundaries.push(SectionBoundary {
            name,
            section: OutputSectionId::from_usize_unchecked(index),
            end,
        });
    }
    boundaries
}

/// Gives each boundary symbol its section's laid-out start or end.
pub fn resolve(
    boundaries: &[SectionBoundary],
    out_secs: &[OutSec],
    globals: &mut FxHashMap<NameId, Def>,
) {
    for boundary in boundaries {
        let section = &out_secs[boundary.section.index()];
        let addr = section.addr + if boundary.end { section.size } else { 0 };
        globals.insert(boundary.name, Def::Common { addr });
    }
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn boundary_names_parse() {
        assert_eq!(
            parse(b"section$end$__DATA$__llvm_prf_cnts"),
            Some(("__DATA", "__llvm_prf_cnts", true))
        );
        assert_eq!(
            parse(b"section$start$__TEXT$__text"),
            Some(("__TEXT", "__text", false))
        );
        assert_eq!(parse(b"section$start$__TEXT"), None);
        assert_eq!(parse(b"section$start$__DATA$a$b"), None);
        assert_eq!(parse(b"segment$start$__DATA"), None);
        assert_eq!(parse(b"_section$start$__DATA$__data"), None);
    }
}
