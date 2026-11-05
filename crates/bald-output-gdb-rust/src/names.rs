use super::{Contribution, Discovery, Forest};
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
        gimli::DW_TAG_variable | gimli::DW_TAG_member | gimli::DW_TAG_constant | gimli::DW_TAG_enumerator => Some(2),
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

/// Resolved DIEs: dense for the serial pass, sparse for one unit's pass.
enum Cache<'a> {
    Dense(Vec<Option<Effective<'a>>>),
    Sparse(FxHashMap<usize, Effective<'a>>),
}

impl<'a> Cache<'a> {
    fn get(&self, index: usize) -> Option<Effective<'a>> {
        match self {
            Cache::Dense(cache) => cache[index],
            Cache::Sparse(cache) => cache.get(&index).copied(),
        }
    }
    fn set(&mut self, index: usize, value: Effective<'a>) {
        match self {
            Cache::Dense(cache) => cache[index] = Some(value),
            Cache::Sparse(cache) => {
                cache.insert(index, value);
            }
        }
    }
}

fn resolve<'a>(
    nodes: &Forest<'a>,
    index: usize,
    chain: &mut Vec<usize>,
    cache: &mut Cache<'a>,
) -> Option<Effective<'a>> {
    if let Some(found) = cache.get(index) {
        return Some(found);
    }
    // A proof budget, not a restriction on otherwise accepted DWARF links.
    if chain.len() == 128 || chain.contains(&index) {
        return None;
    }
    chain.push(index);
    let node = nodes.node(index);
    let inherited = match node.origin {
        Some(origin) => Some(resolve(nodes, nodes.index_of(origin)?, chain, cache)?),
        None => None,
    };
    chain.pop();
    let effective = Effective {
        name: node
            .name
            .or(inherited.and_then(|value| value.name))
            .or_else(|| node.namespace.then_some(b"(anonymous namespace)".as_slice())),
        linkage: node.linkage.or(inherited.and_then(|value| value.linkage)),
        parent: inherited.map_or(node.parent, |value| value.parent),
        external: node.external || inherited.is_some_and(|value| value.external),
    };
    cache.set(index, effective);
    Some(effective)
}

struct Resolver<'nodes, 'data> {
    nodes: &'nodes Forest<'data>,
    cache: Cache<'data>,
    origins: Vec<usize>,
}

impl<'data> Resolver<'_, 'data> {
    fn get(&mut self, index: usize) -> Option<Effective<'data>> {
        resolve(self.nodes, index, &mut self.origins, &mut self.cache)
    }

    fn prefix(&mut self, parent: Option<usize>, chain: &mut Vec<usize>, name: &mut Vec<u8>) -> Option<()> {
        let Some(index) = parent else { return Some(()) };
        if chain.len() == 128 || chain.contains(&index) || name.len() > 65_536 {
            return None;
        }
        chain.push(index);
        let value = self.get(index)?;
        self.prefix(value.parent, chain, name)?;
        if self.nodes.node(index).scope
            && let Some(part) = value.name.filter(|name| !name.is_empty())
        {
            name.extend_from_slice(part);
            name.extend_from_slice(b"::");
        }
        chain.pop();
        Some(())
    }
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

pub(super) fn encode(nodes: &Forest<'_>, missing: &[Unit], endian: Endian) -> Result<Discovery> {
    let units: FxHashMap<_, _> = missing.iter().enumerate().map(|(index, unit)| (unit.offset, index)).collect();
    // Units encode independently, each resolving with its own cache. A
    // colder cache only lengthens origin chains, so a unit that completes
    // writes what the serial pass would; any decline, error or foreign DIE
    // reruns the serial pass, which reports exactly as before.
    if nodes.batches.len() == missing.len() {
        use rayon::prelude::*;
        let parallel: Option<Vec<Contribution>> = (missing.par_iter().enumerate())
            .map(|(index, unit)| encode_unit(nodes, &units, (index, unit), endian))
            .collect();
        if let Some(contributions) = parallel {
            return Ok(Discovery::Complete(contributions));
        }
    }
    encode_serial(nodes, &units, missing, endian)
}

/// One unit's contribution from its own DIEs, or `None` for the serial pass.
fn encode_unit(
    nodes: &Forest<'_>,
    units: &FxHashMap<u64, usize>,
    (unit_index, unit): (usize, &Unit),
    endian: Endian,
) -> Option<Contribution> {
    let mut resolver = Resolver { nodes, cache: Cache::Sparse(FxHashMap::default()), origins: Vec::new() };
    let (mut scopes, mut qualified) = (Vec::new(), Vec::new());
    let mut contribution =
        Contribution { unit_offset: unit.offset, names: header(unit, endian), types: header(unit, endian), main: None };
    let start = nodes.starts[unit_index];
    for (local, node) in nodes.batches[unit_index].iter().enumerate() {
        let Some(kind) = node.kind else { continue };
        let value = resolver.get(start + local)?;
        if units.get(&node.unit) != Some(&unit_index) {
            return None;
        }
        let flags = kind << 4 | if value.external { 0 } else { 0x80 };
        let die = node.offset.checked_sub(node.unit).filter(|&offset| offset != 0)?;
        if let Some(name) = value.name {
            qualified.clear();
            resolver.prefix(value.parent, &mut scopes, &mut qualified)?;
            qualified.extend_from_slice(name);
            if node.main {
                contribution.main = Some(qualified.clone());
            }
            let output = if kind == 1 { &mut contribution.types } else { &mut contribution.names };
            entry(output, die, flags, &qualified, endian);
        }
        if let Some(linkage) = value.linkage {
            let output = if kind == 1 { &mut contribution.types } else { &mut contribution.names };
            entry(output, die, flags, linkage, endian)
        }
    }
    finish(&mut contribution.names, endian);
    finish(&mut contribution.types, endian);
    Some(contribution)
}

fn encode_serial(
    nodes: &Forest<'_>,
    units: &FxHashMap<u64, usize>,
    missing: &[Unit],
    endian: Endian,
) -> Result<Discovery> {
    // Resolve only names that can enter the index and their referenced
    // ancestors/origins. Function-local graphs need no global analysis unless
    // an indexed DIE explicitly reaches them. Reuse traversal/name buffers.
    let mut resolver = Resolver { nodes, cache: Cache::Dense(vec![None; nodes.len()]), origins: Vec::new() };
    let mut scopes = Vec::new();
    let mut qualified = Vec::new();
    let mut contributions: Vec<_> = missing
        .iter()
        .map(|unit| Contribution {
            unit_offset: unit.offset,
            names: header(unit, endian),
            types: header(unit, endian),
            main: None,
        })
        .collect();
    for index in 0..nodes.len() {
        let node = nodes.node(index);
        let Some(kind) = node.kind else { continue };
        let Some(value) = resolver.get(index) else {
            return Ok(Discovery::Unsupported(format!(
                "Rust DIE {:#x}: unresolved or cyclic name origin {:?}",
                node.offset, node.origin
            )));
        };
        let unit = *units.get(&node.unit).context("missing Rust name unit")?;
        let flags = kind << 4 | if value.external { 0 } else { 0x80 };
        let die =
            node.offset.checked_sub(node.unit).filter(|&offset| offset != 0).context("invalid Rust DIE offset")?;
        if let Some(name) = value.name {
            qualified.clear();
            if resolver.prefix(value.parent, &mut scopes, &mut qualified).is_none() {
                return Ok(Discovery::Unsupported(format!("Rust DIE {:#x}: cyclic or over-budget scope", node.offset)));
            }
            qualified.extend_from_slice(name);
            if node.main {
                contributions[unit].main = Some(qualified.clone());
            }
            let output = if kind == 1 { &mut contributions[unit].types } else { &mut contributions[unit].names };
            entry(output, die, flags, &qualified, endian);
            // Rust namespace members have only their qualified source name.
            // An unqualified `main` entry makes GDB select the C shim rather
            // than the Rust main when resolving `start`.
        }
        if let Some(linkage) = value.linkage {
            let output = if kind == 1 { &mut contributions[unit].types } else { &mut contributions[unit].names };
            entry(output, die, flags, linkage, endian)
        }
    }
    for unit in &mut contributions {
        finish(&mut unit.names, endian);
        finish(&mut unit.types, endian);
    }
    Ok(Discovery::Complete(contributions))
}
