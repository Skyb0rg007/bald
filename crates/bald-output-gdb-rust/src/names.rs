use super::{Contribution, Discovery, Node};
use anyhow::{Context, Result};
use bald_binary_read::endian::Endian;
use bald_output_gdb_units::Unit;
use gimli::DwTag;
use rustc_hash::FxHashMap;

/// GDB name-index kind; `Some(None)` is a known non-indexed DIE.
pub(super) fn kind(tag: DwTag) -> Option<Option<u8>> {
    Some(match tag {
        gimli::DW_TAG_array_type
        | gimli::DW_TAG_class_type
        | gimli::DW_TAG_enumeration_type
        | gimli::DW_TAG_pointer_type
        | gimli::DW_TAG_reference_type
        | gimli::DW_TAG_string_type
        | gimli::DW_TAG_structure_type
        | gimli::DW_TAG_subroutine_type
        | gimli::DW_TAG_typedef
        | gimli::DW_TAG_union_type
        | gimli::DW_TAG_ptr_to_member_type
        | gimli::DW_TAG_set_type
        | gimli::DW_TAG_subrange_type
        | gimli::DW_TAG_base_type
        | gimli::DW_TAG_const_type
        | gimli::DW_TAG_file_type
        | gimli::DW_TAG_packed_type
        | gimli::DW_TAG_thrown_type
        | gimli::DW_TAG_volatile_type
        | gimli::DW_TAG_restrict_type
        | gimli::DW_TAG_interface_type
        | gimli::DW_TAG_unspecified_type
        | gimli::DW_TAG_shared_type
        | gimli::DW_TAG_rvalue_reference_type
        | gimli::DW_TAG_coarray_type
        | gimli::DW_TAG_dynamic_type
        | gimli::DW_TAG_atomic_type
        | gimli::DW_TAG_immutable_type => Some(1),
        gimli::DW_TAG_variable
        | gimli::DW_TAG_member
        | gimli::DW_TAG_constant
        | gimli::DW_TAG_enumerator => Some(2),
        gimli::DW_TAG_subprogram | gimli::DW_TAG_entry_point => Some(3),
        // GDB treats namespaces as types, with global scope independent of
        // DW_AT_external. Modules use the other kind with the same visibility.
        gimli::DW_TAG_namespace => Some(1),
        gimli::DW_TAG_module => Some(4),
        gimli::DW_TAG_compile_unit
        | gimli::DW_TAG_formal_parameter
        | gimli::DW_TAG_label
        | gimli::DW_TAG_lexical_block
        | gimli::DW_TAG_unspecified_parameters
        | gimli::DW_TAG_inlined_subroutine
        | gimli::DW_TAG_variant
        | gimli::DW_TAG_variant_part
        | gimli::DW_TAG_template_type_parameter
        | gimli::DW_TAG_template_value_parameter
        | gimli::DW_TAG_call_site
        | gimli::DW_TAG_call_site_parameter => None,
        _ => return None,
    })
}

#[derive(Clone, Copy)]
struct Effective<'a> {
    name: Option<&'a [u8]>,
    linkage: Option<&'a [u8]>,
    parent: Option<usize>,
    external: bool,
}

fn resolve<'a>(
    nodes: &[Node<'a>],
    offsets: &FxHashMap<u64, usize>,
    index: usize,
    chain: &mut Vec<usize>,
    cache: &mut [Option<Effective<'a>>],
) -> Option<Effective<'a>> {
    if let Some(found) = cache[index] {
        return Some(found);
    }
    // A proof budget, not a restriction on otherwise accepted DWARF links.
    if chain.len() == 128 || chain.contains(&index) {
        return None;
    }
    chain.push(index);
    let node = &nodes[index];
    let inherited = match node.origin {
        Some(origin) => Some(resolve(
            nodes,
            offsets,
            *offsets.get(&origin)?,
            chain,
            cache,
        )?),
        None => None,
    };
    chain.pop();
    let effective = Effective {
        name: node.name.or(inherited.and_then(|value| value.name)),
        linkage: node.linkage.or(inherited.and_then(|value| value.linkage)),
        parent: inherited.map_or(node.parent, |value| value.parent),
        external: node.external || inherited.is_some_and(|value| value.external),
    };
    cache[index] = Some(effective);
    Some(effective)
}

fn prefix(
    nodes: &[Node<'_>],
    effective: &[Effective<'_>],
    parent: Option<usize>,
    chain: &mut Vec<usize>,
    name: &mut Vec<u8>,
) -> Option<()> {
    let Some(index) = parent else { return Some(()) };
    if chain.len() == 128 || chain.contains(&index) || name.len() > 65_536 {
        return None;
    }
    chain.push(index);
    let value = effective[index];
    prefix(nodes, effective, value.parent, chain, name)?;
    if nodes[index].scope
        && let Some(part) = value.name.filter(|name| !name.is_empty())
    {
        name.extend_from_slice(part);
        name.extend_from_slice(b"::");
    }
    chain.pop();
    Some(())
}

fn word(output: &mut Vec<u8>, value: u64, size: usize, endian: Endian) {
    match endian {
        Endian::Little => output.extend_from_slice(&value.to_le_bytes()[..size]),
        Endian::Big => output.extend_from_slice(&value.to_be_bytes()[8 - size..]),
    }
}

fn header(unit: &Unit, endian: Endian) -> Vec<u8> {
    let mut output = Vec::new();
    word(&mut output, u64::from(u32::MAX), 4, endian);
    word(&mut output, 0, 8, endian);
    word(&mut output, 2, 2, endian);
    word(&mut output, unit.offset, 8, endian);
    word(&mut output, unit.length, 8, endian);
    output
}

fn entry(output: &mut Vec<u8>, die: u64, flags: u8, name: &[u8], endian: Endian) {
    if name.is_empty() {
        return;
    }
    word(output, die, 8, endian);
    output.push(flags);
    output.extend_from_slice(name);
    output.push(0);
}

fn finish(output: &mut Vec<u8>, endian: Endian) {
    word(output, 0, 8, endian);
    let length = (output.len() - 12) as u64;
    let encoded = match endian {
        Endian::Little => length.to_le_bytes(),
        Endian::Big => length.to_be_bytes(),
    };
    output[4..12].copy_from_slice(&encoded);
}

pub(super) fn encode(
    nodes: &[Node<'_>],
    offsets: &FxHashMap<u64, usize>,
    missing: &[Unit],
    endian: Endian,
) -> Result<Discovery> {
    let mut cache = vec![None; nodes.len()];
    let mut effective = Vec::with_capacity(nodes.len());
    for index in 0..nodes.len() {
        let Some(value) = resolve(nodes, offsets, index, &mut Vec::new(), &mut cache) else {
            return Ok(Discovery::Unsupported(format!(
                "Rust DIE {:#x}: unresolved or cyclic name origin {:?}",
                nodes[index].offset, nodes[index].origin
            )));
        };
        effective.push(value);
    }
    let mut contributions: Vec<_> = missing
        .iter()
        .map(|unit| Contribution {
            unit_offset: unit.offset,
            names: header(unit, endian),
            types: header(unit, endian),
        })
        .collect();
    let units: FxHashMap<_, _> = missing
        .iter()
        .enumerate()
        .map(|(index, unit)| (unit.offset, index))
        .collect();
    for (node, value) in nodes.iter().zip(&effective) {
        let Some(kind) = node.kind else { continue };
        let unit = *units.get(&node.unit).context("missing Rust name unit")?;
        let output = if kind == 1 {
            &mut contributions[unit].types
        } else {
            &mut contributions[unit].names
        };
        let flags = kind << 4 | if value.external { 0 } else { 0x80 };
        let die = node
            .offset
            .checked_sub(node.unit)
            .filter(|&offset| offset != 0)
            .context("invalid Rust DIE offset")?;
        if let Some(name) = value.name {
            let mut qualified = Vec::new();
            if prefix(
                nodes,
                &effective,
                value.parent,
                &mut Vec::new(),
                &mut qualified,
            )
            .is_none()
            {
                return Ok(Discovery::Unsupported(format!(
                    "Rust DIE {:#x}: cyclic or over-budget scope",
                    node.offset
                )));
            }
            qualified.extend_from_slice(name);
            entry(output, die, flags, &qualified, endian);
            // Extra unqualified hints can select additional CUs; full DWARF
            // lookup still decides lexical scope after a CU is selected.
            if qualified != name {
                entry(output, die, flags, name, endian)
            }
        }
        if let Some(linkage) = value.linkage {
            entry(output, die, flags, linkage, endian)
        }
    }
    for unit in &mut contributions {
        finish(&mut unit.names, endian);
        finish(&mut unit.types, endian);
    }
    Ok(Discovery::Complete(contributions))
}
