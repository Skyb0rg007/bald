//! `section$start$SEG$SECT` and `section$end$SEG$SECT`: the bounds of an
//! output section. ld64 and lld define them for any name an input references,
//! creating the section, empty, when no input provides it; profiling runtimes
//! find their counters this way.
//!
//! `segment$start$SEG` and `segment$end$SEG` are a segment's bounds, the
//! header included in __TEXT's, as lld gives them: an empty segment where no
//! input provides one.

use bald_macho_core::{Def, OutSec};
use bald_macho_ids::OutputSectionId;
use bald_macho_names::NameId;
use bald_macho_types::{S_REGULAR, S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL};
use rustc_hash::FxHashMap;

/// A referenced section bound, defined once layout has placed the section.
#[derive(Clone, Copy, Debug)]
pub struct SectionBoundary {
    pub name: NameId,
    pub section: OutputSectionId,
    pub end: bool,
}

/// A referenced segment bound, defined once layout has placed the segment.
#[derive(Clone, Debug)]
pub struct SegmentBoundary {
    pub name: NameId,
    pub segment: String,
    pub end: bool,
}

/// Every referenced bound.
#[derive(Default)]
pub struct Boundaries {
    pub sections: Vec<SectionBoundary>,
    pub segments: Vec<SegmentBoundary>,
    deferred: Vec<(NameId, String, String, bool)>,
}

impl Boundaries {
    pub fn is_empty(&self) -> bool {
        self.sections.is_empty() && self.segments.is_empty() && self.deferred.is_empty()
    }

    /// Synthetic sections do not exist during symbol resolution. Bind them
    /// after synthesis so boundary references do not create colliding inputs.
    pub fn complete(
        &mut self,
        out_secs: &mut Vec<OutSec>,
        header: &bald_macho_core::HeaderOptions,
    ) -> anyhow::Result<()> {
        let routing = bald_macho_section_renames::Routing::new(header)?;
        for (name, segment, section, end) in self.deferred.drain(..) {
            let index = out_secs
                .iter()
                .position(|out| {
                    let (seg, sect) = if routing.active() {
                        (out.segname.as_str(), out.sectname.as_str())
                    } else {
                        routing.input(&out.segname, &out.sectname)
                    };
                    seg == segment && sect == section
                })
                .unwrap_or_else(|| {
                    out_secs.push(crate::section(&segment, &section, S_REGULAR, 0, 0));
                    out_secs.len() - 1
                });
            self.sections.push(SectionBoundary {
                name,
                section: OutputSectionId::from_usize_unchecked(index),
                end,
            });
        }
        Ok(())
    }

    /// The output sections named, which layout must not pad past their
    /// contents.
    pub fn section_ids(&self) -> Vec<OutputSectionId> {
        self.sections
            .iter()
            .map(|boundary| boundary.section)
            .collect()
    }

    /// The segments named, each once, which layout must emit even if empty.
    pub fn segment_names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for boundary in &self.segments {
            if !names.contains(&boundary.segment) {
                names.push(boundary.segment.clone());
            }
        }
        names
    }
}

/// The segment a `segment$start$SEG` or `segment$end$SEG` symbol names, and
/// whether it is the end.
pub fn parse_segment(name: &[u8]) -> Option<(&str, bool)> {
    let (rest, end) = match name.strip_prefix(b"segment$start$") {
        Some(rest) => (rest, false),
        None => (name.strip_prefix(b"segment$end$")?, true),
    };
    let segment = std::str::from_utf8(rest).ok()?;
    ((1..=16).contains(&segment.len()) && !segment.contains('$')).then_some((segment, end))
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
) -> anyhow::Result<Boundaries> {
    let mut boundaries = Boundaries::default();
    for &(name, bytes) in candidates {
        if globals.contains_key(&name) {
            continue;
        }
        if let Some((segment, end)) = parse_segment(bytes) {
            // lld gives __LINKEDIT's bounds as -1: they are not known until
            // the link-edit data is written.
            if segment == "__LINKEDIT" {
                anyhow::bail!(
                    "{} is not supported by bald: __LINKEDIT's bounds are known only once it is written",
                    String::from_utf8_lossy(bytes)
                );
            }
            globals.insert(name, Def::Common { addr: 0 });
            boundaries.segments.push(SegmentBoundary {
                name,
                segment: segment.to_string(),
                end,
            });
            continue;
        }
        let Some((segment, section, end)) = parse(bytes) else {
            continue;
        };
        if (segment == "__DATA_CONST"
            || matches!(
                (segment, section),
                (
                    "__TEXT",
                    "__stubs" | "__unwind_info" | "__objc_stubs" | "__objc_methname"
                ) | (
                    "__DATA" | "__DATA_CONST",
                    "__got" | "__thread_ptrs" | "__objc_selrefs"
                )
            ))
            && !out_secs
                .iter()
                .any(|out| out.segname == segment && out.sectname == section)
        {
            globals.insert(name, Def::Common { addr: 0 });
            boundaries
                .deferred
                .push((name, segment.to_owned(), section.to_owned(), end));
            continue;
        }
        let index = out_secs
            .iter()
            .position(|out| out.segname == segment && out.sectname == section)
            .unwrap_or_else(|| {
                let kind = match section {
                    "__common" | "__bss" => S_ZEROFILL,
                    "__thread_bss" => S_THREAD_LOCAL_ZEROFILL,
                    _ => S_REGULAR,
                };
                let mut output = crate::section(segment, section, kind, 0, 0);
                output.zerofill = matches!(kind, S_ZEROFILL | S_THREAD_LOCAL_ZEROFILL);
                out_secs.push(output);
                out_secs.len() - 1
            });
        globals.insert(name, Def::Common { addr: 0 });
        boundaries.sections.push(SectionBoundary {
            name,
            section: OutputSectionId::from_usize_unchecked(index),
            end,
        });
    }
    Ok(boundaries)
}

/// Gives each boundary symbol its section's or segment's laid-out start or
/// end. `segments` holds each segment's name, address and size.
pub fn resolve(
    boundaries: &Boundaries,
    out_secs: &[OutSec],
    segments: &[(&str, u64, u64)],
    globals: &mut FxHashMap<NameId, Def>,
) -> anyhow::Result<()> {
    for boundary in &boundaries.sections {
        let section = &out_secs[boundary.section.index()];
        let addr = section.addr + if boundary.end { section.size } else { 0 };
        globals.insert(boundary.name, Def::Common { addr });
    }
    for boundary in &boundaries.segments {
        let Some(&(_, vmaddr, vmsize)) =
            (segments.iter()).find(|(name, ..)| *name == boundary.segment)
        else {
            anyhow::bail!(
                "segment${}${} is not supported by bald: this image has no {} segment",
                if boundary.end { "end" } else { "start" },
                boundary.segment,
                boundary.segment
            );
        };
        let addr = vmaddr + if boundary.end { vmsize } else { 0 };
        globals.insert(boundary.name, Def::Common { addr });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{parse, parse_segment};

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
        assert_eq!(
            parse_segment(b"segment$start$__DATA"),
            Some(("__DATA", false))
        );
        assert_eq!(parse_segment(b"segment$end$__TEXT"), Some(("__TEXT", true)));
        assert_eq!(parse_segment(b"segment$end$__A$b"), None);
        assert_eq!(parse_segment(b"section$end$__DATA$__data"), None);
        assert_eq!(parse(b"_section$start$__DATA$__data"), None);
    }
}
