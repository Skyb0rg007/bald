//! Complete name discovery for otherwise unindexed Rust compilation units.
//!
//! These transient GNU-format contributions feed the existing index builder.
//! Unsupported languages, split units, imports and unresolved origin chains
//! decline the entire supplement, never publish a partial symbol index.

use anyhow::{Context, Result, bail};
use bald_binary_read::endian::Endian;
use bald_output_gdb_units::{DebugSections, Unit};
use gimli::{AttributeValue, DebugInfoOffset, Dwarf, EndianSlice, RunTimeEndian, UnitType};
use rustc_hash::FxHashMap;

mod names;
#[cfg(test)]
mod tests;

/// Additional string sections used only by direct DIE name discovery.
pub struct Strings<'a> {
    pub strings: &'a [u8],
    pub offsets: &'a [u8],
    pub line_strings: &'a [u8],
    pub lines: &'a [u8],
}

/// One complete synthetic contribution for each otherwise uncovered unit.
pub struct Contribution {
    pub unit_offset: u64,
    pub names: Vec<u8>,
    pub types: Vec<u8>,
}

/// An all-or-nothing supplement, or the precise reason it was declined.
pub enum Discovery {
    Complete(Vec<Contribution>),
    Unsupported(String),
}

struct Node<'a> {
    offset: u64,
    unit: u64,
    parent: Option<usize>,
    origin: Option<u64>,
    name: Option<&'a [u8]>,
    linkage: Option<&'a [u8]>,
    external: bool,
    scope: bool,
    kind: Option<u8>,
    index_children: bool,
}

type Read<'a> = EndianSlice<'a, RunTimeEndian>;

/// Decline unless every requested unit can be indexed completely.
pub fn discover(
    sections: &DebugSections<'_>,
    strings: &Strings<'_>,
    missing: &[Unit],
) -> Result<Discovery> {
    let endian = match sections.endian {
        Endian::Little => RunTimeEndian::Little,
        Endian::Big => RunTimeEndian::Big,
    };
    let dwarf = Dwarf::load(|id| -> Result<Read<'_>> {
        let bytes = match id {
            gimli::SectionId::DebugInfo => sections.info,
            gimli::SectionId::DebugAbbrev => sections.abbrev,
            gimli::SectionId::DebugStr => strings.strings,
            gimli::SectionId::DebugStrOffsets => strings.offsets,
            gimli::SectionId::DebugLineStr => strings.line_strings,
            gimli::SectionId::DebugLine => strings.lines,
            gimli::SectionId::DebugAddr => sections.addr,
            _ => &[],
        };
        Ok(EndianSlice::new(bytes, endian))
    })?;
    let mut nodes: Vec<Node<'_>> = Vec::new();
    for requested in missing {
        let header = dwarf.unit_header(DebugInfoOffset(usize::try_from(requested.offset)?))?;
        if header.type_() != UnitType::Compilation
            || !(2..=5).contains(&header.version())
            || header.length_including_self() as u64 != requested.length
        {
            return Ok(Discovery::Unsupported(format!(
                "CU {:#x}: {}",
                requested.offset,
                "unsupported unit kind or DWARF version".to_owned()
            )));
        }
        let abbreviations = dwarf.abbreviations(&header)?;
        {
            let mut entries = header.entries(&abbreviations);
            let Some(root) = entries.next_dfs()? else {
                return Ok(Discovery::Unsupported(format!(
                    "CU {:#x}: {}",
                    requested.offset,
                    "compilation unit has no root DIE".to_owned()
                )));
            };
            if root.tag() != gimli::DW_TAG_compile_unit
                || !root.attrs().iter().any(|attr| {
                    attr.name() == gimli::DW_AT_language
                        && attr.value() == AttributeValue::Language(gimli::DW_LANG_Rust)
                })
            {
                return Ok(Discovery::Unsupported(format!(
                    "CU {:#x}: {}",
                    requested.offset,
                    "uncovered compilation unit is not Rust".to_owned()
                )));
            }
        }
        let unit = gimli::Unit::new_with_abbreviations(&dwarf, header, abbreviations)?;
        if unit.dwo_id.is_some() {
            return Ok(Discovery::Unsupported(format!(
                "CU {:#x}: {}",
                requested.offset,
                "split DWARF requires an external unit".to_owned()
            )));
        }
        let mut entries = unit.entries();
        let mut stack: Vec<usize> = Vec::new();
        let mut root = false;
        while let Some(entry) = entries.next_dfs()? {
            let depth = usize::try_from(entry.depth()).context("negative DWARF DIE depth")?;
            if depth > stack.len() || (root && depth == 0) {
                bail!("malformed Rust DWARF DIE tree");
            }
            stack.truncate(depth);
            let tag = entry.tag();
            if matches!(
                tag,
                gimli::DW_TAG_imported_unit
                    | gimli::DW_TAG_imported_module
                    | gimli::DW_TAG_imported_declaration
            ) {
                return Ok(Discovery::Unsupported(format!(
                    "CU {:#x}: {}",
                    requested.offset,
                    format_args!("import DIE {tag} requires external name discovery")
                )));
            }
            let indexing = stack
                .last()
                .is_none_or(|&parent| nodes[parent].index_children);
            let Some(kind) = (if indexing {
                names::kind(tag)
            } else {
                Some(None)
            }) else {
                return Ok(Discovery::Unsupported(format!(
                    "CU {:#x}: {}",
                    requested.offset,
                    format_args!("unsupported Rust DIE tag {tag} at {:#x}", entry.offset().0)
                )));
            };
            let mut node = Node {
                offset: entry
                    .offset()
                    .to_debug_info_offset(&unit.header)
                    .context("Rust DIE outside debug_info")?
                    .0 as u64,
                unit: requested.offset,
                parent: stack.last().copied(),
                origin: None,
                name: None,
                linkage: None,
                external: false,
                scope: matches!(
                    tag,
                    gimli::DW_TAG_namespace
                        | gimli::DW_TAG_module
                        | gimli::DW_TAG_class_type
                        | gimli::DW_TAG_structure_type
                        | gimli::DW_TAG_interface_type
                        | gimli::DW_TAG_union_type
                ),
                kind,
                // Like GDB's Rust indexer, keep function declarations but
                // exclude their local DIE subtrees from global name lookup.
                // Still parse them, since an indexed DIE can reference one.
                index_children: indexing
                    && !matches!(
                        tag,
                        gimli::DW_TAG_subprogram | gimli::DW_TAG_inlined_subroutine
                    ),
            };
            let mut language = None;
            for attr in entry.attrs() {
                match attr.name() {
                    gimli::DW_AT_language => {
                        if let AttributeValue::Language(value) = attr.value() {
                            language = Some(value);
                        }
                    }
                    gimli::DW_AT_name => {
                        node.name = Some(dwarf.attr_string(&unit, attr.value())?.slice())
                    }
                    gimli::DW_AT_linkage_name | gimli::DW_AT_MIPS_linkage_name => {
                        node.linkage = Some(dwarf.attr_string(&unit, attr.value())?.slice());
                    }
                    gimli::DW_AT_external => {
                        let AttributeValue::Flag(value) = attr.value() else {
                            return Ok(Discovery::Unsupported(format!(
                                "CU {:#x}: {}",
                                requested.offset,
                                "unsupported external flag form".to_owned()
                            )));
                        };
                        node.external = value;
                    }
                    gimli::DW_AT_enum_class if tag == gimli::DW_TAG_enumeration_type => {
                        let AttributeValue::Flag(value) = attr.value() else {
                            return Ok(Discovery::Unsupported(format!(
                                "CU {:#x}: {}",
                                requested.offset,
                                "unsupported enum-class flag form".to_owned()
                            )));
                        };
                        node.scope = value;
                    }
                    gimli::DW_AT_specification
                    | gimli::DW_AT_abstract_origin
                    | gimli::DW_AT_extension => {
                        let offset = match attr.value() {
                            AttributeValue::UnitRef(offset) => {
                                offset
                                    .to_debug_info_offset(&unit.header)
                                    .context("Rust origin outside debug_info")?
                                    .0 as u64
                            }
                            AttributeValue::DebugInfoRef(offset) => offset.0 as u64,
                            _ => {
                                return Ok(Discovery::Unsupported(format!(
                                    "CU {:#x}: {}",
                                    requested.offset,
                                    "unsupported origin reference form".to_owned()
                                )));
                            }
                        };
                        if node.origin.replace(offset).is_some() {
                            return Ok(Discovery::Unsupported(format!(
                                "CU {:#x}: {}",
                                requested.offset,
                                "multiple specification/origin attributes".to_owned()
                            )));
                        }
                    }
                    gimli::DW_AT_signature | gimli::DW_AT_dwo_name | gimli::DW_AT_GNU_dwo_name => {
                        return Ok(Discovery::Unsupported(format!(
                            "CU {:#x}: {}",
                            requested.offset,
                            "signature or split-unit reference".to_owned()
                        )));
                    }
                    _ => {}
                }
            }
            if !root {
                if tag != gimli::DW_TAG_compile_unit || language != Some(gimli::DW_LANG_Rust) {
                    return Ok(Discovery::Unsupported(format!(
                        "CU {:#x}: {}",
                        requested.offset,
                        "uncovered compilation unit is not Rust".to_owned()
                    )));
                }
                node.name = None; // A compilation unit's name is a filename.
                root = true;
            }
            node.external |= matches!(tag, gimli::DW_TAG_namespace | gimli::DW_TAG_module);
            stack.push(nodes.len());
            nodes.push(node);
        }
        if !root {
            return Ok(Discovery::Unsupported(format!(
                "CU {:#x}: {}",
                requested.offset,
                "compilation unit has no root DIE".to_owned()
            )));
        }
    }
    let by_offset: FxHashMap<_, _> = nodes
        .iter()
        .enumerate()
        .map(|(i, node)| (node.offset, i))
        .collect();
    if by_offset.len() != nodes.len() {
        bail!("duplicate Rust DIE offsets")
    }
    names::encode(&nodes, &by_offset, missing, sections.endian)
}
