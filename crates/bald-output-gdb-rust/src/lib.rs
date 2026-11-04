//! Complete name discovery for otherwise unindexed Rust compilation units.
//!
//! These transient GNU-format contributions feed the existing index builder.
//! Unsupported languages, split units, imports and unresolved origin chains
//! decline the entire supplement, never publish a partial symbol index.

use anyhow::{Context, Result, bail};
use bald_binary_read::endian::Endian;
use bald_output_gdb_units::{DebugSections, Unit};
use gimli::{Dwarf, EndianSlice, RunTimeEndian};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

mod names;
#[cfg(test)]
mod tests;
mod units;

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
    /// Qualified DW_AT_main_subprogram name for GDB's version-9 shortcut.
    pub main: Option<Vec<u8>>,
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
    main: bool,
    scope: bool,
    namespace: bool,
    kind: Option<u8>,
    index_children: bool,
}

type Read<'a> = EndianSlice<'a, RunTimeEndian>;

/// Decline unless every requested unit can be indexed completely.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn discover(sections: &DebugSections<'_>, strings: &Strings<'_>, missing: &[Unit]) -> Result<Discovery> {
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
    // Indexed collection preserves CU order and chooses the first unsupported
    // unit deterministically. Local parent indices are rebased only after the
    // independent parsers join; absolute origin offsets never change.
    let parsed: Vec<_> = missing.par_iter().with_max_len(1).map(|unit| units::decode(&dwarf, unit)).collect();
    let mut batches = Vec::with_capacity(parsed.len());
    for batch in parsed {
        match batch? {
            units::Parsed::Nodes(nodes) => batches.push(nodes),
            units::Parsed::Unsupported(reason) => return Ok(Discovery::Unsupported(reason)),
        }
    }
    let count = batches
        .iter()
        .try_fold(0usize, |count, batch| count.checked_add(batch.len()))
        .context("Rust DIE count overflows usize")?;
    let mut nodes = Vec::with_capacity(count);
    for mut batch in batches {
        let base = nodes.len();
        for node in &mut batch {
            node.parent = node.parent.map(|parent| base + parent);
        }
        nodes.append(&mut batch);
    }
    let by_offset: FxHashMap<_, _> = nodes.iter().enumerate().map(|(i, node)| (node.offset, i)).collect();
    if by_offset.len() != nodes.len() {
        bail!("duplicate Rust DIE offsets")
    }
    names::encode(&nodes, &by_offset, missing, sections.endian)
}
