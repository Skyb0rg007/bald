//! Decode each CU independently; all identities remain absolute DIE offsets.
use super::{Node, Read, names};
use anyhow::{Context, Result, bail};
use bald_error::implementation::integer_context as int_context;
use bald_output_gdb_units::Unit;
use gimli::{AttributeValue, DebugInfoOffset, Dwarf, UnitType};

pub(super) enum Parsed<'a> {
    Nodes(Vec<Node<'a>>),
    Unsupported(String),
}

#[expect(clippy::wildcard_enum_match_arm)]
pub(super) fn decode<'a>(dwarf: &Dwarf<Read<'a>>, requested: &Unit) -> Result<Parsed<'a>> {
    let mut nodes: Vec<Node<'a>> = Vec::new();
    let header = dwarf.unit_header(DebugInfoOffset(usize::try_from(requested.offset)?))?;
    if header.type_() != UnitType::Compilation
        || !(2..=5).contains(&header.version())
        || header.length_including_self() as u64 != requested.length
    {
        return Ok(Parsed::Unsupported(format!(
            "CU {:#x}: {}",
            requested.offset,
            "unsupported unit kind or DWARF version".to_owned()
        )));
    }
    let abbreviations = dwarf.abbreviations(&header)?;
    {
        let mut entries = header.entries(&abbreviations);
        let Some(root) = entries.next_dfs()? else {
            return Ok(Parsed::Unsupported(format!(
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
            return Ok(Parsed::Unsupported(format!(
                "CU {:#x}: {}",
                requested.offset,
                "uncovered compilation unit is not Rust".to_owned()
            )));
        }
    }
    let unit = gimli::Unit::new_with_abbreviations(dwarf, header, abbreviations)?;
    if unit.dwo_id.is_some() {
        return Ok(Parsed::Unsupported(format!(
            "CU {:#x}: {}",
            requested.offset,
            "split DWARF requires an external unit".to_owned()
        )));
    }
    let mut entries = unit.entries();
    let mut stack: Vec<usize> = Vec::new();
    let mut root = false;
    while let Some(entry) = entries.next_dfs()? {
        let depth = usize::try_from(entry.depth())
            .map_err(|e| int_context(e, "negative DWARF DIE depth"))?;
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
            return Ok(Parsed::Unsupported(format!(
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
            return Ok(Parsed::Unsupported(format!(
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
            namespace: tag == gimli::DW_TAG_namespace,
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
                        return Ok(Parsed::Unsupported(format!(
                            "CU {:#x}: {}",
                            requested.offset,
                            "unsupported external flag form".to_owned()
                        )));
                    };
                    node.external = value;
                }
                gimli::DW_AT_enum_class if tag == gimli::DW_TAG_enumeration_type => {
                    let AttributeValue::Flag(value) = attr.value() else {
                        return Ok(Parsed::Unsupported(format!(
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
                            return Ok(Parsed::Unsupported(format!(
                                "CU {:#x}: {}",
                                requested.offset,
                                "unsupported origin reference form".to_owned()
                            )));
                        }
                    };
                    if node.origin.replace(offset).is_some() {
                        return Ok(Parsed::Unsupported(format!(
                            "CU {:#x}: {}",
                            requested.offset,
                            "multiple specification/origin attributes".to_owned()
                        )));
                    }
                }
                gimli::DW_AT_signature | gimli::DW_AT_dwo_name | gimli::DW_AT_GNU_dwo_name => {
                    return Ok(Parsed::Unsupported(format!(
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
                return Ok(Parsed::Unsupported(format!(
                    "CU {:#x}: {}",
                    requested.offset,
                    "uncovered compilation unit is not Rust".to_owned()
                )));
            }
            node.name = None; // A compilation unit's name is a filename.
            root = true;
        }
        node.external |= matches!(tag, gimli::DW_TAG_namespace | gimli::DW_TAG_module);
        if node.namespace && node.name.is_some_and(|name| name.is_empty()) {
            return Ok(Parsed::Unsupported(format!(
                "CU {:#x}: empty namespace name",
                requested.offset
            )));
        }
        stack.push(nodes.len());
        nodes.push(node);
    }
    if !root {
        return Ok(Parsed::Unsupported(format!(
            "CU {:#x}: {}",
            requested.offset,
            "compilation unit has no root DIE".to_owned()
        )));
    }
    Ok(Parsed::Nodes(nodes))
}
